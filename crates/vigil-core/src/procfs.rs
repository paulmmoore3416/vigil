//! Minimal, allocation-conscious `/proc` reader.
//!
//! Everything here is *best effort*: processes can exit between any two reads,
//! and unprivileged callers cannot read other users' `exe`/`cwd`/`fd`. Functions
//! therefore return `Option`/empty values rather than errors for the common
//! "vanished or forbidden" cases.
//!
//! All functions take a `root` so tests can point them at a fake procfs tree;
//! the [`Proc`] handle defaults to `/proc`.

use crate::event::ProcessInfo;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Parsed subset of `/proc/<pid>/stat`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Stat {
    pub pid: i32,
    pub comm: String,
    pub state: char,
    pub ppid: i32,
    pub pgrp: i32,
    pub session: i32,
    pub tty_nr: i32,
    pub utime: u64,
    pub stime: u64,
    pub priority: i64,
    pub nice: i64,
    pub num_threads: i64,
    /// Start time in clock ticks since boot.
    pub starttime: u64,
    pub vsize: u64,
    /// Resident set size in pages.
    pub rss_pages: i64,
}

/// Parsed subset of `/proc/<pid>/status`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Status {
    pub ruid: u32,
    pub euid: u32,
    pub rgid: u32,
    pub egid: u32,
    pub vm_rss_kb: u64,
    pub vm_swap_kb: u64,
    pub cap_eff: u64,
    pub seccomp: u8,
    pub no_new_privs: bool,
}

/// An open file descriptor.
#[derive(Debug, Clone, PartialEq)]
pub struct Fd {
    pub fd: i32,
    pub target: String,
}

impl Fd {
    /// Socket inode if this fd is `socket:[N]`.
    pub fn socket_inode(&self) -> Option<u64> {
        self.target
            .strip_prefix("socket:[")
            .and_then(|s| s.strip_suffix(']'))
            .and_then(|s| s.parse().ok())
    }
}

/// System-wide counters for dashboards.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SysStat {
    /// Sum of all cpu jiffies (user+nice+system+idle+iowait+irq+softirq+steal).
    pub cpu_total: u64,
    pub cpu_idle: u64,
    pub ncpu: usize,
    pub mem_total_kb: u64,
    pub mem_available_kb: u64,
    pub swap_total_kb: u64,
    pub swap_free_kb: u64,
    pub load: [f64; 3],
    pub uptime_secs: f64,
    pub procs_running: u64,
}

/// Handle to a procfs mount (normally `/proc`).
#[derive(Debug, Clone)]
pub struct Proc {
    root: PathBuf,
}

impl Default for Proc {
    fn default() -> Self {
        Proc {
            root: PathBuf::from("/proc"),
        }
    }
}

impl Proc {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Proc { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn p(&self, pid: i32, leaf: &str) -> PathBuf {
        self.root.join(pid.to_string()).join(leaf)
    }

    /// All numeric entries in the proc root (thread-group leaders).
    pub fn pids(&self) -> Vec<i32> {
        let mut out: Vec<i32> = fs::read_dir(&self.root)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter_map(|e| e.file_name().to_str().and_then(|s| s.parse().ok()))
                    .collect()
            })
            .unwrap_or_default();
        out.sort_unstable();
        out
    }

    pub fn exists(&self, pid: i32) -> bool {
        self.root.join(pid.to_string()).exists()
    }

    pub fn stat(&self, pid: i32) -> Option<Stat> {
        parse_stat(&fs::read_to_string(self.p(pid, "stat")).ok()?)
    }

    pub fn status(&self, pid: i32) -> Option<Status> {
        Some(parse_status(
            &fs::read_to_string(self.p(pid, "status")).ok()?,
        ))
    }

    /// Command line with NUL separators replaced by spaces.
    pub fn cmdline(&self, pid: i32) -> String {
        fs::read(self.p(pid, "cmdline"))
            .map(|b| cmdline_from_bytes(&b))
            .unwrap_or_default()
    }

    /// argv as a vector.
    pub fn argv(&self, pid: i32) -> Vec<String> {
        fs::read(self.p(pid, "cmdline"))
            .map(|b| {
                b.split(|c| *c == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn exe(&self, pid: i32) -> String {
        fs::read_link(self.p(pid, "exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    pub fn cwd(&self, pid: i32) -> String {
        fs::read_link(self.p(pid, "cwd"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    /// Environment variables (requires same uid or root). Sensitive: only used on demand.
    pub fn environ(&self, pid: i32) -> Vec<String> {
        fs::read(self.p(pid, "environ"))
            .map(|b| {
                b.split(|c| *c == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Container/unit label derived from `/proc/<pid>/cgroup`.
    pub fn cgroup(&self, pid: i32) -> Option<String> {
        let raw = fs::read_to_string(self.p(pid, "cgroup")).ok()?;
        cgroup_label(&raw)
    }

    pub fn fds(&self, pid: i32) -> Vec<Fd> {
        let mut out: Vec<Fd> = fs::read_dir(self.p(pid, "fd"))
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter_map(|e| {
                        let fd: i32 = e.file_name().to_str()?.parse().ok()?;
                        let target = fs::read_link(e.path()).ok()?.to_string_lossy().into_owned();
                        Some(Fd { fd, target })
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.sort_by_key(|f| f.fd);
        out
    }

    /// Unique file-backed mappings (shared libraries etc.).
    pub fn mapped_files(&self, pid: i32) -> Vec<String> {
        let raw = fs::read_to_string(self.p(pid, "maps")).unwrap_or_default();
        let mut seen: Vec<String> = Vec::new();
        for line in raw.lines() {
            if let Some(path) = line.split_whitespace().nth(5) {
                if path.starts_with('/') && !seen.iter().any(|s| s == path) {
                    seen.push(path.to_string());
                }
            }
        }
        seen
    }

    /// (read_bytes, write_bytes) from `/proc/<pid>/io` – needs same uid or root.
    pub fn io(&self, pid: i32) -> Option<(u64, u64)> {
        let raw = fs::read_to_string(self.p(pid, "io")).ok()?;
        let mut r = None;
        let mut w = None;
        for l in raw.lines() {
            if let Some(v) = l.strip_prefix("read_bytes: ") {
                r = v.trim().parse().ok();
            } else if let Some(v) = l.strip_prefix("write_bytes: ") {
                w = v.trim().parse().ok();
            }
        }
        Some((r?, w?))
    }

    /// Map of socket inode -> pid by walking every `/proc/<pid>/fd`.
    /// Unprivileged callers only see their own processes.
    pub fn socket_owners(&self) -> HashMap<u64, i32> {
        let mut map = HashMap::new();
        for pid in self.pids() {
            if let Ok(rd) = fs::read_dir(self.p(pid, "fd")) {
                for e in rd.flatten() {
                    if let Ok(t) = fs::read_link(e.path()) {
                        let t = t.to_string_lossy();
                        if let Some(ino) = t
                            .strip_prefix("socket:[")
                            .and_then(|s| s.strip_suffix(']'))
                            .and_then(|s| s.parse::<u64>().ok())
                        {
                            map.entry(ino).or_insert(pid);
                        }
                    }
                }
            }
        }
        map
    }

    /// Build a [`ProcessInfo`] snapshot. Returns `None` if the process is gone.
    pub fn process_info(&self, pid: i32) -> Option<ProcessInfo> {
        let st = self.stat(pid)?;
        let status = self.status(pid).unwrap_or_default();
        let tty = tty_name(st.tty_nr);
        Some(ProcessInfo {
            pid,
            ppid: st.ppid,
            uid: status.ruid,
            user: crate::users::name(status.ruid),
            comm: st.comm.clone(),
            exe: self.exe(pid),
            cmdline: self.cmdline(pid),
            cwd: self.cwd(pid),
            sha256: None,
            start_ticks: st.starttime,
            cgroup: self.cgroup(pid),
            tty,
        })
    }

    /// Chain of ancestors (closest first), at most `max` deep.
    pub fn ancestors(&self, pid: i32, max: usize) -> Vec<Stat> {
        let mut out = Vec::new();
        let mut cur = pid;
        for _ in 0..max {
            let Some(st) = self.stat(cur) else { break };
            if st.ppid <= 0 || st.ppid == cur {
                break;
            }
            let Some(parent) = self.stat(st.ppid) else {
                break;
            };
            cur = parent.pid;
            out.push(parent);
        }
        out
    }

    /// System counters.
    pub fn sysstat(&self) -> SysStat {
        let mut s = SysStat::default();
        if let Ok(raw) = fs::read_to_string(self.root.join("stat")) {
            for l in raw.lines() {
                if let Some(rest) = l.strip_prefix("cpu ") {
                    let v: Vec<u64> = rest
                        .split_whitespace()
                        .filter_map(|x| x.parse().ok())
                        .collect();
                    s.cpu_total = v.iter().take(8).sum();
                    s.cpu_idle = v.get(3).copied().unwrap_or(0) + v.get(4).copied().unwrap_or(0);
                } else if l.starts_with("cpu") {
                    s.ncpu += 1;
                } else if let Some(r) = l.strip_prefix("procs_running ") {
                    s.procs_running = r.trim().parse().unwrap_or(0);
                }
            }
        }
        if let Ok(raw) = fs::read_to_string(self.root.join("meminfo")) {
            for l in raw.lines() {
                let mut it = l.split_whitespace();
                let (Some(k), Some(v)) = (it.next(), it.next()) else {
                    continue;
                };
                let v: u64 = v.parse().unwrap_or(0);
                match k {
                    "MemTotal:" => s.mem_total_kb = v,
                    "MemAvailable:" => s.mem_available_kb = v,
                    "SwapTotal:" => s.swap_total_kb = v,
                    "SwapFree:" => s.swap_free_kb = v,
                    _ => {}
                }
            }
        }
        if let Ok(raw) = fs::read_to_string(self.root.join("loadavg")) {
            let v: Vec<f64> = raw
                .split_whitespace()
                .take(3)
                .filter_map(|x| x.parse().ok())
                .collect();
            for (i, x) in v.into_iter().enumerate() {
                s.load[i] = x;
            }
        }
        if let Ok(raw) = fs::read_to_string(self.root.join("uptime")) {
            s.uptime_secs = raw
                .split_whitespace()
                .next()
                .and_then(|x| x.parse().ok())
                .unwrap_or(0.0);
        }
        s
    }

    /// Loaded kernel modules (name list) from `/proc/modules`.
    pub fn modules(&self) -> Vec<String> {
        fs::read_to_string(self.root.join("modules"))
            .map(|raw| {
                raw.lines()
                    .filter_map(|l| l.split_whitespace().next().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Parse `/proc/<pid>/stat`. The comm field may contain spaces and parentheses,
/// so we split on the *last* `)`.
pub fn parse_stat(raw: &str) -> Option<Stat> {
    let open = raw.find('(')?;
    let close = raw.rfind(')')?;
    let pid = raw[..open].trim().parse().ok()?;
    let comm = raw[open + 1..close].to_string();
    let rest: Vec<&str> = raw[close + 1..].split_whitespace().collect();
    // rest[0] is field 3 (state).
    let f = |i: usize| rest.get(i - 3).copied().unwrap_or("0");
    Some(Stat {
        pid,
        comm,
        state: f(3).chars().next().unwrap_or('?'),
        ppid: f(4).parse().unwrap_or(0),
        pgrp: f(5).parse().unwrap_or(0),
        session: f(6).parse().unwrap_or(0),
        tty_nr: f(7).parse().unwrap_or(0),
        utime: f(14).parse().unwrap_or(0),
        stime: f(15).parse().unwrap_or(0),
        priority: f(18).parse().unwrap_or(0),
        nice: f(19).parse().unwrap_or(0),
        num_threads: f(20).parse().unwrap_or(0),
        starttime: f(22).parse().unwrap_or(0),
        vsize: f(23).parse().unwrap_or(0),
        rss_pages: f(24).parse().unwrap_or(0),
    })
}

pub fn parse_status(raw: &str) -> Status {
    let mut s = Status::default();
    for l in raw.lines() {
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        let v = v.trim();
        let nums = || {
            v.split_whitespace()
                .map(|x| x.parse::<u32>().unwrap_or(0))
                .collect::<Vec<_>>()
        };
        match k {
            "Uid" => {
                let n = nums();
                s.ruid = n.first().copied().unwrap_or(0);
                s.euid = n.get(1).copied().unwrap_or(0);
            }
            "Gid" => {
                let n = nums();
                s.rgid = n.first().copied().unwrap_or(0);
                s.egid = n.get(1).copied().unwrap_or(0);
            }
            "VmRSS" => {
                s.vm_rss_kb = v
                    .split_whitespace()
                    .next()
                    .and_then(|x| x.parse().ok())
                    .unwrap_or(0)
            }
            "VmSwap" => {
                s.vm_swap_kb = v
                    .split_whitespace()
                    .next()
                    .and_then(|x| x.parse().ok())
                    .unwrap_or(0)
            }
            "CapEff" => s.cap_eff = u64::from_str_radix(v, 16).unwrap_or(0),
            "Seccomp" => s.seccomp = v.parse().unwrap_or(0),
            "NoNewPrivs" => s.no_new_privs = v == "1",
            _ => {}
        }
    }
    s
}

pub fn cmdline_from_bytes(b: &[u8]) -> String {
    let mut s = String::from_utf8_lossy(b).replace('\0', " ");
    while s.ends_with(' ') {
        s.pop();
    }
    s
}

/// Turn a cgroup v2 path into a short label: `docker:<id12>`, `podman:<id12>`,
/// `system:<unit>`, `user:<unit>` or the raw path.
pub fn cgroup_label(raw: &str) -> Option<String> {
    let path = raw
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .or_else(|| raw.lines().next().and_then(|l| l.rsplit(':').next()))?
        .trim();
    if path.is_empty() || path == "/" {
        return None;
    }
    let last = path.rsplit('/').find(|s| !s.is_empty()).unwrap_or(path);
    let id12 = |s: &str| s.chars().take(12).collect::<String>();
    if let Some(id) = last
        .strip_prefix("docker-")
        .and_then(|s| s.strip_suffix(".scope"))
    {
        return Some(format!("docker:{}", id12(id)));
    }
    if let Some(id) = last
        .strip_prefix("libpod-")
        .and_then(|s| s.strip_suffix(".scope"))
    {
        return Some(format!("podman:{}", id12(id)));
    }
    if path.contains("/docker/") {
        return Some(format!("docker:{}", id12(last)));
    }
    if path.starts_with("/system.slice/") {
        return Some(format!("system:{last}"));
    }
    if path.starts_with("/user.slice/") {
        return Some(format!("user:{last}"));
    }
    Some(path.to_string())
}

/// Decode a `tty_nr` into a device name such as `pts/3` or `tty1`.
pub fn tty_name(tty_nr: i32) -> Option<String> {
    if tty_nr == 0 {
        return None;
    }
    let major = (tty_nr >> 8) & 0xfff;
    let minor = (tty_nr & 0xff) | ((tty_nr >> 12) & 0xfff00);
    Some(match major {
        4 => format!("tty{minor}"),
        136..=143 => format!("pts/{}", minor + (major - 136) * 256),
        _ => format!("{major}:{minor}"),
    })
}

/// Clock ticks per second (`sysconf(_SC_CLK_TCK)`), usually 100.
pub fn clk_tck() -> u64 {
    // SAFETY: sysconf has no preconditions.
    let v = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if v > 0 {
        v as u64
    } else {
        100
    }
}

/// Page size in bytes.
pub fn page_size() -> u64 {
    // SAFETY: sysconf has no preconditions.
    let v = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if v > 0 {
        v as u64
    } else {
        4096
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_with_weird_comm() {
        let raw = "1234 (my (evil) proc) S 1 1234 1234 34817 1234 4194560 100 0 0 0 7 3 0 0 20 0 2 0 98765 1000000 250 18446744073709551615";
        let s = parse_stat(raw).unwrap();
        assert_eq!(s.pid, 1234);
        assert_eq!(s.comm, "my (evil) proc");
        assert_eq!(s.state, 'S');
        assert_eq!(s.ppid, 1);
        assert_eq!(s.utime, 7);
        assert_eq!(s.stime, 3);
        assert_eq!(s.num_threads, 2);
        assert_eq!(s.starttime, 98765);
        assert_eq!(s.rss_pages, 250);
        assert_eq!(tty_name(s.tty_nr).as_deref(), Some("pts/1"));
    }

    #[test]
    fn status_fields() {
        let raw = "Name:\tbash\nUid:\t1000\t0\t0\t0\nGid:\t1000\t1000\t1000\t1000\nVmRSS:\t  5120 kB\nCapEff:\t000001ffffffffff\nNoNewPrivs:\t1\n";
        let s = parse_status(raw);
        assert_eq!((s.ruid, s.euid), (1000, 0));
        assert_eq!(s.vm_rss_kb, 5120);
        assert!(s.no_new_privs);
        assert_eq!(s.cap_eff, 0x1ffffffffff);
    }

    #[test]
    fn cgroup_labels() {
        assert_eq!(
            cgroup_label("0::/system.slice/docker-0123456789abcdef.scope\n").unwrap(),
            "docker:0123456789ab"
        );
        assert_eq!(cgroup_label("0::/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-aabbccddeeff0011.scope").unwrap(), "podman:aabbccddeeff");
        assert_eq!(
            cgroup_label("0::/system.slice/sshd.service").unwrap(),
            "system:sshd.service"
        );
        assert_eq!(cgroup_label("0::/"), None);
    }

    #[test]
    fn fd_socket_inode() {
        let f = Fd {
            fd: 3,
            target: "socket:[98765]".into(),
        };
        assert_eq!(f.socket_inode(), Some(98765));
        let f = Fd {
            fd: 4,
            target: "/etc/passwd".into(),
        };
        assert_eq!(f.socket_inode(), None);
    }

    #[test]
    fn live_self() {
        let p = Proc::default();
        let me = std::process::id() as i32;
        let info = p.process_info(me).expect("self visible");
        assert_eq!(info.pid, me);
        assert!(!info.exe.is_empty());
        assert!(p.pids().contains(&me));
        assert!(p.sysstat().mem_total_kb > 0);
    }
}

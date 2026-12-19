//! Data model for vigil-top: periodic snapshots, CPU deltas, tree building,
//! sorting, filtering and suspicion heuristics. Pure logic – no terminal code –
//! so it is unit-testable and reused by `--json` snapshot mode.

use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use vigil_core::net::{self, Socket};
use vigil_core::procfs::{self, Proc};

/// One row in the process table.
#[derive(Debug, Clone, Serialize)]
pub struct ProcRow {
    pub pid: i32,
    pub ppid: i32,
    pub comm: String,
    pub exe: String,
    pub cmdline: String,
    pub user: String,
    pub uid: u32,
    pub euid: u32,
    pub state: char,
    pub threads: i64,
    pub rss_kb: u64,
    pub cpu_pct: f64,
    /// Cumulative CPU seconds.
    pub cpu_time: f64,
    pub start_ticks: u64,
    pub cgroup: Option<String>,
    pub tty: Option<String>,
    pub kernel_thread: bool,
    /// Human-readable reasons this process looks suspicious (empty = fine).
    pub flags: Vec<String>,
    /// Tree depth when displayed as a tree.
    #[serde(skip)]
    pub depth: usize,
    #[serde(skip)]
    pub last_child: bool,
}

/// Socket row with owning process.
#[derive(Debug, Clone, Serialize)]
pub struct SockRow {
    pub proto: String,
    pub local: String,
    pub remote: String,
    pub state: String,
    pub pid: Option<i32>,
    pub comm: String,
    pub uid: u32,
    pub inode: u64,
    pub public_remote: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortKey {
    Cpu,
    Mem,
    Pid,
    Name,
    User,
}

impl SortKey {
    pub fn next(self) -> Self {
        match self {
            SortKey::Cpu => SortKey::Mem,
            SortKey::Mem => SortKey::Pid,
            SortKey::Pid => SortKey::Name,
            SortKey::Name => SortKey::User,
            SortKey::User => SortKey::Cpu,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            SortKey::Cpu => "CPU",
            SortKey::Mem => "MEM",
            SortKey::Pid => "PID",
            SortKey::Name => "NAME",
            SortKey::User => "USER",
        }
    }
}

/// Snapshot of the whole system.
#[derive(Debug, Default, Clone, Serialize)]
pub struct Snapshot {
    pub procs: Vec<ProcRow>,
    pub sockets: Vec<SockRow>,
    pub cpu_pct: f64,
    pub mem_total_kb: u64,
    pub mem_used_kb: u64,
    pub swap_total_kb: u64,
    pub swap_used_kb: u64,
    pub load: [f64; 3],
    pub uptime_secs: f64,
    pub ncpu: usize,
    pub privileged: bool,
}

/// Collects snapshots and remembers previous CPU counters for deltas.
pub struct Collector {
    proc: Proc,
    prev_cpu: HashMap<(i32, u64), u64>,
    prev_total: u64,
    prev_idle: u64,
    tck: f64,
    page_kb: u64,
}

impl Collector {
    pub fn new(proc: Proc) -> Self {
        Collector {
            proc,
            prev_cpu: HashMap::new(),
            prev_total: 0,
            prev_idle: 0,
            tck: procfs::clk_tck() as f64,
            page_kb: procfs::page_size() / 1024,
        }
    }

    pub fn proc(&self) -> &Proc {
        &self.proc
    }

    pub fn collect(&mut self, with_sockets: bool) -> Snapshot {
        let sys = self.proc.sysstat();
        let dt = sys.cpu_total.saturating_sub(self.prev_total);
        let didle = sys.cpu_idle.saturating_sub(self.prev_idle);
        let cpu_pct = if dt > 0 && self.prev_total > 0 {
            100.0 * (dt - didle.min(dt)) as f64 / dt as f64
        } else {
            0.0
        };
        let ncpu = sys.ncpu.max(1);

        let mut procs = Vec::new();
        let mut cur_cpu = HashMap::new();
        for pid in self.proc.pids() {
            let Some(st) = self.proc.stat(pid) else {
                continue;
            };
            let status = self.proc.status(pid).unwrap_or_default();
            let ticks = st.utime + st.stime;
            cur_cpu.insert((pid, st.starttime), ticks);
            let cpu = match self.prev_cpu.get(&(pid, st.starttime)) {
                Some(prev) if dt > 0 => {
                    100.0 * ncpu as f64 * ticks.saturating_sub(*prev) as f64 / dt as f64
                }
                _ => 0.0,
            };
            let exe = self.proc.exe(pid);
            let cmdline = self.proc.cmdline(pid);
            // Kernel threads have no cmdline and are children of kthreadd (pid 2).
            let kernel_thread = pid == 2 || st.ppid == 2;
            let mut row = ProcRow {
                pid,
                ppid: st.ppid,
                comm: st.comm.clone(),
                exe,
                cmdline,
                user: vigil_core::users::name(status.ruid)
                    .unwrap_or_else(|| status.ruid.to_string()),
                uid: status.ruid,
                euid: status.euid,
                state: st.state,
                threads: st.num_threads,
                rss_kb: st.rss_pages.max(0) as u64 * self.page_kb,
                cpu_pct: cpu,
                cpu_time: ticks as f64 / self.tck,
                start_ticks: st.starttime,
                cgroup: self.proc.cgroup(pid),
                tty: procfs::tty_name(st.tty_nr),
                kernel_thread,
                flags: Vec::new(),
                depth: 0,
                last_child: false,
            };
            row.flags = suspicion(&row);
            procs.push(row);
        }
        self.prev_cpu = cur_cpu;
        self.prev_total = sys.cpu_total;
        self.prev_idle = sys.cpu_idle;

        let sockets = if with_sockets {
            self.sockets(&procs)
        } else {
            Vec::new()
        };
        Snapshot {
            procs,
            sockets,
            cpu_pct,
            mem_total_kb: sys.mem_total_kb,
            mem_used_kb: sys.mem_total_kb.saturating_sub(sys.mem_available_kb),
            swap_total_kb: sys.swap_total_kb,
            swap_used_kb: sys.swap_total_kb.saturating_sub(sys.swap_free_kb),
            load: sys.load,
            uptime_secs: sys.uptime_secs,
            ncpu,
            privileged: vigil_core::is_root(),
        }
    }

    fn sockets(&self, procs: &[ProcRow]) -> Vec<SockRow> {
        let owners = self.proc.socket_owners();
        let comm: HashMap<i32, &str> = procs.iter().map(|p| (p.pid, p.comm.as_str())).collect();
        let mut rows: Vec<SockRow> = net::sockets(self.proc.root())
            .into_iter()
            .map(|s: Socket| {
                let pid = owners.get(&s.inode).copied();
                SockRow {
                    proto: s.proto.to_string(),
                    local: fmt_ep(s.local, s.local_port),
                    remote: if s.is_listen() {
                        "*".into()
                    } else {
                        fmt_ep(s.remote, s.remote_port)
                    },
                    state: if s.proto.starts_with("udp") {
                        if s.is_listen() {
                            "BOUND".into()
                        } else {
                            "CONNECTED".into()
                        }
                    } else {
                        s.state.as_str().to_string()
                    },
                    pid,
                    comm: pid
                        .and_then(|p| comm.get(&p).map(|c| c.to_string()))
                        .unwrap_or_default(),
                    uid: s.uid,
                    inode: s.inode,
                    public_remote: !s.is_listen() && !net::is_private(s.remote),
                }
            })
            .collect();
        rows.sort_by(|a, b| a.state.cmp(&b.state).then(a.local.cmp(&b.local)));
        rows
    }
}

fn fmt_ep(ip: std::net::IpAddr, port: u16) -> String {
    match net::unmap(ip) {
        std::net::IpAddr::V6(v6) => format!("[{v6}]:{port}"),
        v4 => format!("{v4}:{port}"),
    }
}

/// Heuristics that make a process worth a second look. Mirrors classic
/// Process Explorer "purple/red" highlighting and common Linux malware tells.
pub fn suspicion(p: &ProcRow) -> Vec<String> {
    let mut f = Vec::new();
    if p.kernel_thread {
        return f;
    }
    if p.exe.ends_with(" (deleted)") {
        f.push("binary deleted from disk while running".into());
    }
    let exe = p.exe.trim_end_matches(" (deleted)");
    for dir in ["/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/"] {
        if exe.starts_with(dir) {
            f.push(format!("running from world/user-writable {dir}"));
        }
    }
    if exe.starts_with("/memfd:") {
        f.push("fileless: executing from memfd".into());
    }
    if !exe.is_empty() {
        let base = exe.rsplit('/').next().unwrap_or(exe);
        // comm is truncated to 15 chars; compare the prefix only.
        let c: String = p.comm.chars().take(15).collect();
        let b: String = base.chars().take(15).collect();
        if !c.is_empty() && !b.is_empty() && c != b && !is_benign_rename(&p.comm, base) {
            f.push(format!("name '{}' differs from binary '{}'", p.comm, base));
        }
    }
    let system_dir = ["/usr/", "/bin/", "/sbin/", "/opt/"]
        .iter()
        .any(|d| exe.starts_with(d));
    if p.uid != p.euid && p.euid == 0 && !exe.is_empty() && !system_dir {
        f.push("setuid root binary outside system directories".into());
    }
    if exe.starts_with("/home/") && p.uid == 0 {
        f.push("root running a binary from /home".into());
    }
    f
}

/// Interpreters and launchers legitimately set comm to the script name, and many
/// apps rename their threads/processes.
fn is_benign_rename(comm: &str, base: &str) -> bool {
    const LAUNCHERS: &[&str] = &[
        "python",
        "python3",
        "perl",
        "ruby",
        "node",
        "bash",
        "sh",
        "dash",
        "zsh",
        "java",
        "electron",
        "bwrap",
        "systemd",
        "busybox",
        "mono",
        "dotnet",
        "wine",
        "wine64",
        "wine64-preloader",
        "qemu",
        "env",
        "flatpak-spawn",
        "ld-linux-x86-64.so.2",
        "chromium",
        "chrome",
        "firefox",
        "code",
        "electron36",
        "dockerd",
        "containerd-shim-runc-v2",
        "podman",
        "conmon",
        "crun",
        "runc",
        "sudo",
        "su",
    ];
    let b = base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    LAUNCHERS.iter().any(|l| base.starts_with(l) || b == *l)
        || comm.starts_with(b)
        || base.starts_with(comm)
        || comm == "exe" // re-exec via /proc/self/exe (podman, runc, docker)
        || comm.contains(':')
        || comm.starts_with('(')
        || comm.contains('/')
}

/// Filter by case-insensitive substring over pid / comm / exe / cmdline / user,
/// or `!` to show only flagged processes.
pub fn filter<'a>(procs: &'a [ProcRow], q: &str, show_kernel: bool) -> Vec<&'a ProcRow> {
    let q = q.trim().to_lowercase();
    procs
        .iter()
        .filter(|p| show_kernel || !p.kernel_thread)
        .filter(|p| {
            if q.is_empty() {
                true
            } else if q == "!" {
                !p.flags.is_empty()
            } else {
                p.pid.to_string() == q
                    || p.comm.to_lowercase().contains(&q)
                    || p.exe.to_lowercase().contains(&q)
                    || p.cmdline.to_lowercase().contains(&q)
                    || p.user.to_lowercase() == q
            }
        })
        .collect()
}

pub fn sort(rows: &mut [ProcRow], key: SortKey, desc: bool) {
    rows.sort_by(|a, b| {
        let o = match key {
            SortKey::Cpu => a
                .cpu_pct
                .partial_cmp(&b.cpu_pct)
                .unwrap_or(std::cmp::Ordering::Equal),
            SortKey::Mem => a.rss_kb.cmp(&b.rss_kb),
            SortKey::Pid => a.pid.cmp(&b.pid),
            SortKey::Name => a.comm.to_lowercase().cmp(&b.comm.to_lowercase()),
            SortKey::User => a.user.cmp(&b.user),
        };
        let o = o.then(a.pid.cmp(&b.pid));
        if desc {
            o.reverse()
        } else {
            o
        }
    });
}

/// Arrange rows as a tree (DFS order, children sorted by `key`). Rows whose
/// parent is filtered out become roots, so a filtered tree still shows matches.
pub fn tree(rows: Vec<ProcRow>, key: SortKey, desc: bool) -> Vec<ProcRow> {
    let pids: std::collections::HashSet<i32> = rows.iter().map(|r| r.pid).collect();
    let mut children: BTreeMap<i32, Vec<ProcRow>> = BTreeMap::new();
    let mut roots = Vec::new();
    for r in rows {
        if r.ppid != r.pid && pids.contains(&r.ppid) {
            children.entry(r.ppid).or_default().push(r);
        } else {
            roots.push(r);
        }
    }
    for v in children.values_mut() {
        sort(v, key, desc);
    }
    sort(&mut roots, key, desc);
    let mut out = Vec::new();
    fn walk(
        r: ProcRow,
        depth: usize,
        last: bool,
        ch: &mut BTreeMap<i32, Vec<ProcRow>>,
        out: &mut Vec<ProcRow>,
    ) {
        let pid = r.pid;
        let mut r = r;
        r.depth = depth;
        r.last_child = last;
        out.push(r);
        if let Some(kids) = ch.remove(&pid) {
            let n = kids.len();
            for (i, k) in kids.into_iter().enumerate() {
                walk(k, depth + 1, i + 1 == n, ch, out);
            }
        }
    }
    let n = roots.len();
    for (i, r) in roots.into_iter().enumerate() {
        walk(r, 0, i + 1 == n, &mut children, &mut out);
    }
    out
}

pub fn human_kb(kb: u64) -> String {
    let kb = kb as f64;
    if kb >= 1024.0 * 1024.0 {
        format!("{:.1}G", kb / 1024.0 / 1024.0)
    } else if kb >= 1024.0 {
        format!("{:.1}M", kb / 1024.0)
    } else {
        format!("{kb:.0}K")
    }
}

pub fn human_secs(s: f64) -> String {
    let s = s as u64;
    let (d, h, m, sec) = (s / 86400, s / 3600 % 24, s / 60 % 60, s % 60);
    if d > 0 {
        format!("{d}d{h:02}h")
    } else if h > 0 {
        format!("{h}:{m:02}:{sec:02}")
    } else {
        format!("{m}:{sec:02}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(pid: i32, ppid: i32, comm: &str, exe: &str) -> ProcRow {
        ProcRow {
            pid,
            ppid,
            comm: comm.into(),
            exe: exe.into(),
            cmdline: comm.into(),
            user: "u".into(),
            uid: 1000,
            euid: 1000,
            state: 'S',
            threads: 1,
            rss_kb: pid as u64,
            cpu_pct: 0.0,
            cpu_time: 0.0,
            start_ticks: 0,
            cgroup: None,
            tty: None,
            kernel_thread: false,
            flags: vec![],
            depth: 0,
            last_child: false,
        }
    }

    #[test]
    fn suspicion_rules() {
        assert!(suspicion(&row(5, 1, "bash", "/usr/bin/bash")).is_empty());
        let r = row(5, 1, "x", "/tmp/x");
        assert!(suspicion(&r).iter().any(|f| f.contains("/tmp/")));
        let r = row(5, 1, "kworker", "/home/u/.cache/miner (deleted)");
        let f = suspicion(&r);
        assert!(f.iter().any(|x| x.contains("deleted")));
        assert!(f.iter().any(|x| x.contains("differs")));
        let r = row(5, 1, "my-script.py", "/usr/bin/python3.13");
        assert!(suspicion(&r).is_empty());
        let mut r = row(5, 1, "passwd", "/usr/bin/passwd");
        r.euid = 0;
        assert!(suspicion(&r).is_empty(), "system setuid helpers are normal");
        let mut r = row(5, 1, "helper", "/opt2/helper");
        r.euid = 0;
        assert!(suspicion(&r).iter().any(|x| x.contains("setuid")));
    }

    #[test]
    fn tree_order_and_orphans() {
        let rows = vec![
            row(1, 0, "init", ""),
            row(10, 1, "a", ""),
            row(11, 10, "b", ""),
            row(12, 1, "c", ""),
            row(50, 999, "orphan", ""),
        ];
        let t = tree(rows, SortKey::Pid, false);
        let order: Vec<(i32, usize)> = t.iter().map(|r| (r.pid, r.depth)).collect();
        assert_eq!(order, vec![(1, 0), (10, 1), (11, 2), (12, 1), (50, 0)]);
        assert!(t[3].last_child);
    }

    #[test]
    fn filtering() {
        let mut rows = vec![
            row(1, 0, "init", "/sbin/init"),
            row(2, 1, "evil", "/tmp/evil"),
        ];
        rows[1].flags = suspicion(&rows[1]);
        assert_eq!(filter(&rows, "EVIL", true).len(), 1);
        assert_eq!(filter(&rows, "!", true).len(), 1);
        assert_eq!(filter(&rows, "1", true).len(), 1);
        assert_eq!(filter(&rows, "", true).len(), 2);
    }

    #[test]
    fn live_collect() {
        let mut c = Collector::new(Proc::default());
        c.collect(false);
        let s = c.collect(true);
        let me = std::process::id() as i32;
        assert!(s.procs.iter().any(|p| p.pid == me));
        assert!(s.mem_total_kb > 0);
    }

    #[test]
    fn humanize() {
        assert_eq!(human_kb(2048), "2.0M");
        assert_eq!(human_secs(3725.0), "1:02:05");
    }
}

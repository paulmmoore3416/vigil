//! fanotify exec-permission loop.
//!
//! Safety properties:
//! * Every permission event gets a response, on every code path (fail-open).
//! * If the daemon dies, the kernel closes the group fd and allows anything pending.
//! * Our own pid is always allowed.
//! * A break-glass file disables all denials within one second.

use crate::config::GuardConfig;
use crate::decide::{Engine, Request, Verdict};
use anyhow::{bail, Result};
use std::collections::HashSet;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::time::{Duration, Instant};
use vigil_core::event::ProcessInfo;
use vigil_core::procfs::Proc;

pub struct Fan {
    fd: i32,
}

impl Drop for Fan {
    fn drop(&mut self) {
        // SAFETY: fd is owned by Fan.
        unsafe { libc::close(self.fd) };
    }
}

impl Fan {
    /// Create the group and mark each configured filesystem.
    pub fn open(cfg: &GuardConfig) -> Result<(Self, Vec<String>)> {
        // SAFETY: fanotify_init takes no pointers.
        let fd = unsafe {
            libc::fanotify_init(
                libc::FAN_CLASS_CONTENT | libc::FAN_CLOEXEC,
                (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as u32,
            )
        };
        if fd < 0 {
            bail!(
                "fanotify_init: {} (vigil-guard needs root / CAP_SYS_ADMIN)",
                std::io::Error::last_os_error()
            );
        }
        let fan = Fan { fd };
        let mut marked = Vec::new();
        let mut seen = HashSet::new();
        for fs in &cfg.filesystems {
            let Ok(c) = CString::new(fs.as_os_str().as_bytes()) else {
                continue;
            };
            // statfs fsid identifies the superblock (btrfs subvolumes share it).
            // SAFETY: zeroed statfs is valid; c is NUL-terminated.
            let mut st: libc::statfs = unsafe { std::mem::zeroed() };
            if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
                continue;
            }
            // SAFETY: f_fsid is plain data.
            let fsid: [i32; 2] = unsafe { std::mem::transmute(st.f_fsid) };
            if !seen.insert(fsid) {
                continue;
            }
            // SAFETY: valid group fd and path.
            let rc = unsafe {
                libc::fanotify_mark(
                    fan.fd,
                    libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM,
                    libc::FAN_OPEN_EXEC_PERM,
                    libc::AT_FDCWD,
                    c.as_ptr(),
                )
            };
            if rc == 0 {
                marked.push(fs.display().to_string());
            } else {
                tracing::warn!(
                    "cannot guard {}: {}",
                    fs.display(),
                    std::io::Error::last_os_error()
                );
            }
        }
        if marked.is_empty() {
            bail!("no filesystem could be marked");
        }
        Ok((fan, marked))
    }

    fn respond(&self, fd: i32, allow: bool) {
        let r = libc::fanotify_response {
            fd,
            response: if allow {
                libc::FAN_ALLOW
            } else {
                libc::FAN_DENY
            },
        };
        // SAFETY: r is a valid fanotify_response.
        let n = unsafe {
            libc::write(
                self.fd,
                &r as *const _ as *const _,
                std::mem::size_of::<libc::fanotify_response>(),
            )
        };
        if n < 0 {
            tracing::error!(
                "fanotify response failed: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}

/// Lightweight actor snapshot (must be fast: the exec is blocked meanwhile).
pub fn actor(proc: &Proc, pid: i32) -> ProcessInfo {
    let st = proc.stat(pid);
    let status = proc.status(pid).unwrap_or_default();
    ProcessInfo {
        pid,
        ppid: st.as_ref().map(|s| s.ppid).unwrap_or(0),
        uid: status.ruid,
        user: vigil_core::users::name(status.ruid),
        comm: st.map(|s| s.comm).unwrap_or_default(),
        exe: proc.exe(pid),
        cmdline: vigil_core::event::truncate(&proc.cmdline(pid), 512),
        cgroup: proc.cgroup(pid),
        ..Default::default()
    }
}

fn is_script(fd: i32) -> bool {
    let mut b = [0u8; 2];
    // SAFETY: pread into a 2-byte stack buffer.
    let n = unsafe { libc::pread(fd, b.as_mut_ptr() as *mut _, 2, 0) };
    n == 2 && &b == b"#!"
}

/// Run until `stop()` returns true. `on_outcome` receives every logged event.
pub fn run(
    fan: &Fan,
    engine: &mut Engine,
    cfg: &GuardConfig,
    mut on_event: impl FnMut(&vigil_core::Event),
    stop: impl Fn() -> bool,
) {
    let proc = Proc::default();
    let me = std::process::id() as i32;
    let meta = std::mem::size_of::<libc::fanotify_event_metadata>();
    let mut buf = vec![0u8; 64 * 1024];
    let mut disabled = false;
    let mut disabled_checked = Instant::now() - Duration::from_secs(5);
    while !stop() {
        let mut p = libc::pollfd {
            fd: fan.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: p is a valid pollfd.
        if unsafe { libc::poll(&mut p, 1, 500) } <= 0 {
            continue;
        }
        // SAFETY: buf valid for its length.
        let n = unsafe { libc::read(fan.fd, buf.as_mut_ptr() as *mut _, buf.len()) };
        if n <= 0 {
            continue;
        }
        if disabled_checked.elapsed() > Duration::from_secs(1) {
            disabled = cfg.disable_file.exists();
            disabled_checked = Instant::now();
        }
        let mut off = 0usize;
        while off + meta <= n as usize {
            // SAFETY: kernel writes whole metadata records; read unaligned.
            let m: libc::fanotify_event_metadata =
                unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off) as *const _) };
            if (m.event_len as usize) < meta {
                break;
            }
            off += m.event_len as usize;
            if m.fd < 0 {
                continue;
            }
            if m.mask & libc::FAN_OPEN_EXEC_PERM == 0 {
                // SAFETY: we own m.fd.
                unsafe { libc::close(m.fd) };
                continue;
            }
            let mut allow = true;
            let mut event = None;
            if m.pid != me && !disabled {
                let target = std::fs::read_link(format!("/proc/self/fd/{}", m.fd))
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if !target.is_empty() {
                    let req = Request {
                        actor: actor(&proc, m.pid),
                        target,
                        is_script: is_script(m.fd),
                    };
                    // catch_unwind is moot with panic=abort; the kernel then fails open.
                    let o = engine.decide(&req, Instant::now());
                    allow = o.verdict != Verdict::Deny;
                    event = o.event;
                }
            }
            fan.respond(m.fd, allow);
            // SAFETY: we own m.fd; response already written.
            unsafe { libc::close(m.fd) };
            if let Some(e) = event {
                on_event(&e);
            }
        }
    }
}

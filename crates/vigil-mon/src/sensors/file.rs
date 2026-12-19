//! File sensor.
//!
//! * **inotify** (always): create / delete / rename (and close-write when
//!   fanotify is unavailable) under directories derived from the `watch` globs.
//!   inotify does not tell us *who* did it.
//! * **fanotify** (root): `FAN_CLOSE_WRITE` on every filesystem that contains a
//!   watched path, filtered against the same globs, which *does* report the pid.

use super::{Ctx, Raw};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use vigil_core::event::{Event, EventKind, FileInfo, ProcessInfo, Severity};

#[derive(Debug, Clone)]
pub struct FileCfg {
    pub watch: Vec<String>,
    pub ignore: Vec<String>,
    pub fanotify: bool,
    pub max_watches: usize,
}

pub fn globset(patterns: &[String]) -> anyhow::Result<GlobSet> {
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        b.add(GlobBuilder::new(p).literal_separator(true).build()?);
    }
    Ok(b.build()?)
}

fn has_wild(s: &str) -> bool {
    s.contains(['*', '?', '['])
}

/// Turn path globs into the set of directories to watch: `(dir, recursive)`.
pub fn expand(pattern: &str) -> Vec<(PathBuf, bool)> {
    let comps: Vec<&str> = pattern.split('/').filter(|c| !c.is_empty()).collect();
    let mut cur = vec![PathBuf::from("/")];
    let mut out = Vec::new();
    for (i, comp) in comps.iter().enumerate() {
        let last = i + 1 == comps.len();
        if *comp == "**" {
            out.extend(cur.into_iter().map(|d| (d, true)));
            return out;
        }
        if last {
            for d in &cur {
                out.push((d.clone(), false));
                if !has_wild(comp) && d.join(comp).is_dir() {
                    out.push((d.join(comp), false));
                }
            }
            return out;
        }
        let mut next = Vec::new();
        if has_wild(comp) {
            let Ok(g) = GlobBuilder::new(comp).literal_separator(true).build() else {
                return out;
            };
            let m = g.compile_matcher();
            for d in &cur {
                if let Ok(rd) = std::fs::read_dir(d) {
                    for e in rd.flatten() {
                        if e.file_type().is_ok_and(|t| t.is_dir()) && m.is_match(e.file_name()) {
                            next.push(e.path());
                        }
                    }
                }
            }
        } else {
            next = cur
                .iter()
                .map(|d| d.join(comp))
                .filter(|p| p.is_dir())
                .collect();
        }
        cur = next;
        if cur.is_empty() {
            break;
        }
    }
    out
}

struct Inotify {
    fd: i32,
    wd: HashMap<i32, (PathBuf, bool)>,
    paths: HashSet<PathBuf>,
    mask: u32,
    max: usize,
    pub full: bool,
}

impl Inotify {
    fn new(mask: u32, max: usize) -> std::io::Result<Self> {
        // SAFETY: inotify_init1 has no pointer arguments.
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Inotify {
            fd,
            wd: HashMap::new(),
            paths: HashSet::new(),
            mask,
            max,
            full: false,
        })
    }

    fn add(&mut self, dir: &Path, recursive: bool, depth: usize) {
        if self.wd.len() >= self.max {
            self.full = true;
            return;
        }
        if !self.paths.contains(dir) {
            let Ok(c) = CString::new(dir.as_os_str().as_bytes()) else {
                return;
            };
            // SAFETY: c is a valid NUL-terminated path.
            let wd = unsafe {
                libc::inotify_add_watch(
                    self.fd,
                    c.as_ptr(),
                    self.mask | libc::IN_ONLYDIR | libc::IN_DONT_FOLLOW,
                )
            };
            if wd < 0 {
                return;
            }
            self.wd.insert(wd, (dir.to_path_buf(), recursive));
            self.paths.insert(dir.to_path_buf());
        }
        if recursive && depth < 12 {
            if let Ok(rd) = std::fs::read_dir(dir) {
                for e in rd.flatten() {
                    if e.file_type().is_ok_and(|t| t.is_dir() && !t.is_symlink()) {
                        self.add(&e.path(), true, depth + 1);
                    }
                }
            }
        }
    }
}

impl Drop for Inotify {
    fn drop(&mut self) {
        // SAFETY: fd is owned by this struct.
        unsafe { libc::close(self.fd) };
    }
}

fn file_event(kind: EventKind, path: String, target: Option<String>, pid: Option<i32>) -> Event {
    let mut e = Event::new("vigil-mon", kind);
    e.file = Some(FileInfo {
        path,
        target,
        sha256: None,
    });
    e.process = pid.map(|pid| ProcessInfo {
        pid,
        ..Default::default()
    });
    e
}

fn wait_readable(fd: i32, ms: i32) -> bool {
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: p is a valid pollfd array of length 1.
    unsafe { libc::poll(&mut p, 1, ms) > 0 }
}

pub fn run_inotify(ctx: Ctx, cfg: FileCfg, with_close_write: bool) {
    let watch = match globset(&cfg.watch) {
        Ok(g) => g,
        Err(e) => {
            return ctx.status(
                "file",
                Severity::Medium,
                format!("bad file.watch glob: {e}"),
            )
        }
    };
    let ignore = globset(&cfg.ignore).unwrap_or_else(|_| GlobSet::empty());
    let mut mask = libc::IN_CREATE | libc::IN_DELETE | libc::IN_MOVED_FROM | libc::IN_MOVED_TO;
    if with_close_write {
        mask |= libc::IN_CLOSE_WRITE;
    }
    let mut ino = match Inotify::new(mask, cfg.max_watches) {
        Ok(i) => i,
        Err(e) => {
            return ctx.status(
                "file",
                Severity::Medium,
                format!("inotify unavailable: {e}"),
            )
        }
    };
    for p in &cfg.watch {
        for (d, rec) in expand(p) {
            ino.add(&d, rec, 0);
        }
    }
    ctx.status(
        "file",
        if ino.full {
            Severity::Low
        } else {
            Severity::Info
        },
        format!(
            "file sensor: inotify watching {} directories{}",
            ino.wd.len(),
            if ino.full {
                " (max_watches reached)"
            } else {
                ""
            }
        ),
    );
    let mut buf = vec![0u8; 64 * 1024];
    let mut pending_move: HashMap<u32, String> = HashMap::new();
    let hdr = std::mem::size_of::<libc::inotify_event>();
    while !ctx.stopped() {
        if !wait_readable(ino.fd, 500) {
            // Unpaired MOVED_FROM = moved out of watched area → report as delete.
            for (_, p) in pending_move.drain() {
                ctx.send(Raw::Ready(file_event(EventKind::FileDelete, p, None, None)));
            }
            continue;
        }
        // SAFETY: buf is valid for buf.len() bytes.
        let n = unsafe { libc::read(ino.fd, buf.as_mut_ptr() as *mut _, buf.len()) };
        if n <= 0 {
            continue;
        }
        let mut off = 0usize;
        while off + hdr <= n as usize {
            // SAFETY: the kernel guarantees a full inotify_event header at off; read unaligned.
            let ev: libc::inotify_event =
                unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off) as *const _) };
            let name_bytes = &buf[off + hdr..off + hdr + ev.len as usize];
            let name = String::from_utf8_lossy(name_bytes.split(|b| *b == 0).next().unwrap_or(&[]))
                .into_owned();
            off += hdr + ev.len as usize;
            if ev.mask & libc::IN_Q_OVERFLOW != 0 {
                ctx.status("file", Severity::Low, "inotify queue overflow: events lost");
                continue;
            }
            let Some((dir, rec)) = ino.wd.get(&ev.wd).cloned() else {
                continue;
            };
            if ev.mask & libc::IN_IGNORED != 0 {
                ino.wd.remove(&ev.wd);
                ino.paths.remove(&dir);
                continue;
            }
            let full = dir.join(&name);
            let is_dir = ev.mask & libc::IN_ISDIR != 0;
            if is_dir && rec && ev.mask & (libc::IN_CREATE | libc::IN_MOVED_TO) != 0 {
                ino.add(&full, true, 0);
            }
            let fs = full.to_string_lossy().into_owned();
            let interesting = watch.is_match(&full) && !ignore.is_match(&full);
            if ev.mask & libc::IN_MOVED_FROM != 0 {
                if interesting {
                    pending_move.insert(ev.cookie, fs);
                }
                continue;
            }
            if ev.mask & libc::IN_MOVED_TO != 0 {
                match pending_move.remove(&ev.cookie) {
                    Some(from) => ctx.send(Raw::Ready(file_event(
                        EventKind::FileRename,
                        from,
                        Some(fs),
                        None,
                    ))),
                    None if interesting => ctx.send(Raw::Ready(file_event(
                        EventKind::FileCreate,
                        fs,
                        None,
                        None,
                    ))),
                    None => {}
                }
                continue;
            }
            if !interesting {
                continue;
            }
            let kind = if ev.mask & libc::IN_CREATE != 0 {
                EventKind::FileCreate
            } else if ev.mask & libc::IN_DELETE != 0 {
                EventKind::FileDelete
            } else {
                EventKind::FileModify
            };
            ctx.send(Raw::Ready(file_event(kind, fs, None, None)));
        }
    }
}

/// Try to start fanotify. Returns `false` if unavailable (not root, old kernel …).
pub fn start_fanotify(ctx: &Ctx, cfg: &FileCfg) -> Option<i32> {
    if !cfg.fanotify {
        return None;
    }
    // SAFETY: fanotify_init has no pointer arguments.
    let fd = unsafe {
        libc::fanotify_init(
            libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK,
            (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as u32,
        )
    };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        ctx.status(
            "file",
            Severity::Low,
            format!("fanotify unavailable ({e}); file modifications will not name the process"),
        );
        return None;
    }
    let mut devs = HashSet::new();
    let mut marked = 0;
    for p in &cfg.watch {
        for (d, _) in expand(p) {
            let Ok(md) = std::fs::metadata(&d) else {
                continue;
            };
            if !devs.insert(md.dev()) {
                continue;
            }
            let Ok(c) = CString::new(d.as_os_str().as_bytes()) else {
                continue;
            };
            // SAFETY: valid fd and NUL-terminated path.
            let rc = unsafe {
                libc::fanotify_mark(
                    fd,
                    libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM,
                    libc::FAN_CLOSE_WRITE,
                    libc::AT_FDCWD,
                    c.as_ptr(),
                )
            };
            if rc == 0 {
                marked += 1;
            }
        }
    }
    if marked == 0 {
        // SAFETY: fd is ours.
        unsafe { libc::close(fd) };
        ctx.status(
            "file",
            Severity::Low,
            "fanotify: could not mark any filesystem",
        );
        return None;
    }
    Some(fd)
}

pub fn run_fanotify(ctx: Ctx, cfg: FileCfg, fd: i32) {
    let watch = globset(&cfg.watch).unwrap_or_else(|_| GlobSet::empty());
    let ignore = globset(&cfg.ignore).unwrap_or_else(|_| GlobSet::empty());
    let me = std::process::id() as i32;
    ctx.status(
        "file",
        Severity::Info,
        "file sensor: fanotify close-write tracking active (process attribution on)",
    );
    let meta = std::mem::size_of::<libc::fanotify_event_metadata>();
    let mut buf = vec![0u8; 64 * 1024];
    while !ctx.stopped() {
        if !wait_readable(fd, 500) {
            continue;
        }
        // SAFETY: buf is valid for its length.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut _, buf.len()) };
        if n <= 0 {
            continue;
        }
        let mut off = 0usize;
        while off + meta <= n as usize {
            // SAFETY: kernel writes whole fanotify_event_metadata records; read unaligned.
            let m: libc::fanotify_event_metadata =
                unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off) as *const _) };
            if m.event_len < meta as u32 {
                break;
            }
            off += m.event_len as usize;
            if m.mask & libc::FAN_Q_OVERFLOW != 0 {
                ctx.status(
                    "file",
                    Severity::Low,
                    "fanotify queue overflow: events lost",
                );
                continue;
            }
            if m.fd < 0 {
                continue;
            }
            let path = std::fs::read_link(format!("/proc/self/fd/{}", m.fd)).ok();
            // SAFETY: the kernel handed us this fd; we own it now.
            unsafe { libc::close(m.fd) };
            let Some(path) = path else { continue };
            if m.pid == me || !watch.is_match(&path) || ignore.is_match(&path) {
                continue;
            }
            ctx.send(Raw::Ready(file_event(
                EventKind::FileModify,
                path.to_string_lossy().into_owned(),
                None,
                Some(m.pid),
            )));
        }
    }
    // SAFETY: fd is ours.
    unsafe { libc::close(fd) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_patterns() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::create_dir_all(root.join("home/alice/.ssh")).unwrap();
        std::fs::create_dir_all(root.join("home/bob/.ssh")).unwrap();
        std::fs::create_dir_all(root.join("etc/systemd/system")).unwrap();
        let r = root.display();
        let mut got = expand(&format!("{r}/home/*/.ssh/authorized_keys"));
        got.sort();
        assert_eq!(
            got,
            vec![
                (root.join("home/alice/.ssh"), false),
                (root.join("home/bob/.ssh"), false)
            ]
        );
        assert_eq!(
            expand(&format!("{r}/etc/**")),
            vec![(root.join("etc"), true)]
        );
        assert_eq!(
            expand(&format!("{r}/etc/ld.so.preload")),
            vec![(root.join("etc"), false)]
        );
        assert!(expand(&format!("{r}/nope/*/x")).is_empty());
    }

    #[test]
    fn globs_respect_separators() {
        let g = globset(&["/home/*/.ssh/**".to_string(), "/etc/passwd".to_string()]).unwrap();
        assert!(g.is_match("/home/a/.ssh/authorized_keys"));
        assert!(!g.is_match("/home/a/b/.ssh/x"));
        assert!(g.is_match("/etc/passwd"));
    }

    #[test]
    fn inotify_reports_create_rename_delete() {
        use std::sync::atomic::{AtomicBool, AtomicU64};
        use std::sync::{mpsc, Arc};
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().to_path_buf();
        let (tx, rx) = mpsc::sync_channel(100);
        let ctx = Ctx {
            tx,
            stop: Arc::new(AtomicBool::new(false)),
            dropped: Arc::new(AtomicU64::new(0)),
        };
        let cfg = FileCfg {
            watch: vec![format!("{}/**", dir.display())],
            ignore: vec!["**/*.swp".into()],
            fanotify: false,
            max_watches: 100,
        };
        let c2 = ctx.clone();
        let h = std::thread::spawn(move || run_inotify(c2, cfg, true));
        // wait for status
        let _ = rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
        std::fs::write(dir.join("a"), b"x").unwrap();
        std::fs::write(dir.join("ignored.swp"), b"x").unwrap();
        std::fs::rename(dir.join("a"), dir.join("b")).unwrap();
        std::fs::create_dir(dir.join("sub")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        std::fs::write(dir.join("sub/c"), b"x").unwrap();
        std::fs::remove_file(dir.join("b")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(700));
        ctx.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        h.join().unwrap();
        let evs: Vec<(EventKind, String)> = rx
            .try_iter()
            .filter_map(|r| match r {
                Raw::Ready(e) => Some((e.kind, e.file.unwrap().path)),
                _ => None,
            })
            .collect();
        let has =
            |k: EventKind, suffix: &str| evs.iter().any(|(kk, p)| *kk == k && p.ends_with(suffix));
        assert!(has(EventKind::FileCreate, "/a"), "{evs:?}");
        assert!(has(EventKind::FileModify, "/a"), "{evs:?}");
        assert!(has(EventKind::FileRename, "/a"), "{evs:?}");
        assert!(has(EventKind::FileCreate, "sub/c"), "{evs:?}");
        assert!(has(EventKind::FileDelete, "/b"), "{evs:?}");
        assert!(!evs.iter().any(|(_, p)| p.ends_with(".swp")));
    }
}

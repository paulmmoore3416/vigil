//! The privileged operations. Every target may be attacker-controlled, so:
//!
//! * processes are pinned with a pidfd and re-identified by start time, which
//!   makes pid reuse harmless;
//! * files are handled through descriptors opened without following symlinks;
//! * addresses reach `nft` only after parsing, on stdin, never through a shell.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use vigil_core::procfs::Proc;

// ---------------------------------------------------------------- processes

/// Signal exactly the process that had `start_ticks`, or nothing.
pub fn signal(pid: i32, start_ticks: u64, sig: i32) -> Result<()> {
    // SAFETY: pidfd_open takes two integers; a non-negative result is a new fd we own.
    let fd = unsafe {
        let r = libc::syscall(libc::SYS_pidfd_open, pid, 0);
        if r < 0 {
            bail!("process {pid} is gone: {}", std::io::Error::last_os_error());
        }
        OwnedFd::from_raw_fd(r as i32)
    };
    // The pidfd now pins one process; check that it is the one we mean.
    match Proc::new("/proc").stat(pid) {
        Some(s) if s.starttime == start_ticks => {}
        _ => bail!("pid {pid} now belongs to a different process"),
    }
    // SAFETY: valid pidfd, null siginfo and zero flags are allowed.
    let r = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            sig,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if r != 0 {
        bail!("signalling {pid}: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

// ---------------------------------------------------------------- files

/// Identity of a file at the time containment was requested.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileId {
    /// Resolved path (no symlinks).
    pub path: PathBuf,
    pub sha256: String,
    pub size: u64,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

fn copy_hash(from: &mut File, to: Option<&mut File>, max: u64) -> Result<(String, u64)> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut n = 0u64;
    let mut to = to;
    loop {
        let k = from.read(&mut buf)?;
        if k == 0 {
            break;
        }
        n += k as u64;
        if n > max {
            bail!("file is larger than max_file_mb");
        }
        h.update(&buf[..k]);
        if let Some(t) = to.as_deref_mut() {
            t.write_all(&buf[..k])?;
        }
    }
    Ok((hex::encode(h.finalize()), n))
}

fn open_regular(path: &Path) -> Result<(File, PathBuf)> {
    if !path.is_absolute() {
        bail!("path must be absolute");
    }
    let f = OpenOptions::new()
        .read(true)
        // NONBLOCK: opening a FIFO must not hang the daemon.
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    if !f.metadata()?.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    // Where the descriptor really points, whatever symlinks led there.
    let real = fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd()))?;
    Ok((f, real))
}

pub fn inspect(path: &Path, max: u64) -> Result<FileId> {
    let (mut f, real) = open_regular(path)?;
    let md = f.metadata()?;
    let (sha256, size) = copy_hash(&mut f, None, max)?;
    Ok(FileId {
        path: real,
        sha256,
        size,
        uid: md.uid(),
        gid: md.gid(),
        mode: md.mode() & 0o7777,
    })
}

/// Open a directory, refusing symlinks in every path component.
fn open_dir(path: &Path) -> Result<OwnedFd> {
    let c = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: open_how is plain data; the pointer and size describe it exactly.
    unsafe {
        let mut how: libc::open_how = std::mem::zeroed();
        how.flags = (libc::O_DIRECTORY | libc::O_RDONLY | libc::O_CLOEXEC) as u64;
        how.resolve = libc::RESOLVE_NO_SYMLINKS;
        let r = libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            c.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of::<libc::open_how>(),
        );
        if r < 0 {
            bail!(
                "opening directory {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            );
        }
        Ok(OwnedFd::from_raw_fd(r as i32))
    }
}

fn split(path: &Path) -> Result<(OwnedFd, CString)> {
    let dir = path.parent().context("no parent directory")?;
    let name = path.file_name().context("no file name")?;
    Ok((open_dir(dir)?, CString::new(name.as_bytes())?))
}

/// Copy `id` into `vault` (mode 0400), then unlink the original. The content
/// must still be what was approved.
pub fn quarantine(id: &FileId, vault: &Path, max: u64) -> Result<()> {
    let (mut f, real) = open_regular(&id.path)?;
    if real != id.path {
        bail!("{} moved since the request", id.path.display());
    }
    let dir = vault.parent().context("quarantine directory")?;
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(vault)
        .with_context(|| format!("creating {}", vault.display()))?;
    let res = (|| {
        let (sha, _) = copy_hash(&mut f, Some(&mut out), max)?;
        if sha != id.sha256 {
            bail!("{} changed since the request", id.path.display());
        }
        out.sync_all()?;
        let (dirfd, name) = split(&id.path)?;
        let md = f.metadata()?;
        // SAFETY: valid directory fd, NUL-terminated name and an out-pointer to a stat.
        unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            if libc::fstatat(
                dirfd.as_raw_fd(),
                name.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            ) != 0
                || st.st_ino != md.ino()
                || st.st_dev != md.dev()
            {
                bail!("{} was replaced during quarantine", id.path.display());
            }
            if libc::unlinkat(dirfd.as_raw_fd(), name.as_ptr(), 0) != 0 {
                bail!(
                    "removing {}: {}",
                    id.path.display(),
                    std::io::Error::last_os_error()
                );
            }
        }
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(vault);
    }
    res
}

/// Put a quarantined file back. Never overwrites and never restores setuid bits.
pub fn restore(id: &FileId, vault: &Path) -> Result<()> {
    let mut from = File::open(vault).with_context(|| format!("opening {}", vault.display()))?;
    let (dirfd, name) = split(&id.path)?;
    // SAFETY: valid directory fd and NUL-terminated name; the result is a new fd we own.
    let mut out = unsafe {
        let r = libc::openat(
            dirfd.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        );
        if r < 0 {
            bail!(
                "restoring {}: {}",
                id.path.display(),
                std::io::Error::last_os_error()
            );
        }
        File::from_raw_fd(r)
    };
    let res = (|| {
        let (sha, _) = copy_hash(&mut from, Some(&mut out), u64::MAX)?;
        if sha != id.sha256 {
            bail!("quarantined copy is damaged (hash mismatch)");
        }
        std::os::unix::fs::fchown(&out, Some(id.uid), Some(id.gid))?;
        out.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(
            id.mode & 0o777,
        ))?;
        out.sync_all()?;
        Ok(())
    })();
    if res.is_err() {
        // SAFETY: same directory fd and name as the file created above.
        unsafe { libc::unlinkat(dirfd.as_raw_fd(), name.as_ptr(), 0) };
        return res;
    }
    fs::remove_file(vault).ok();
    Ok(())
}

// ---------------------------------------------------------------- firewall

const TABLE: &str = "inet vigil_respond";

fn nft(bin: &Path, script: &str) -> Result<()> {
    let mut c = Command::new(bin)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("running {}", bin.display()))?;
    c.stdin
        .take()
        .context("nft stdin")?
        .write_all(script.as_bytes())?;
    let o = c.wait_with_output()?;
    if !o.status.success() {
        bail!("nft: {}", String::from_utf8_lossy(&o.stderr).trim());
    }
    Ok(())
}

/// Create our own table; other tables (ufw, Docker, CrowdSec) are untouched.
fn table_script() -> String {
    let mut s = format!(
        "add table {TABLE}\n\
         add set {TABLE} blocked4 {{ type ipv4_addr; flags timeout; }}\n\
         add set {TABLE} blocked6 {{ type ipv6_addr; flags timeout; }}\n"
    );
    for hook in ["input", "forward", "output"] {
        s += &format!(
            "add chain {TABLE} {hook} {{ type filter hook {hook} priority -10; policy accept; }}\n\
             flush chain {TABLE} {hook}\n"
        );
        for dir in ["saddr", "daddr"] {
            if (hook, dir) == ("input", "daddr") || (hook, dir) == ("output", "saddr") {
                continue;
            }
            s += &format!(
                "add rule {TABLE} {hook} ip {dir} @blocked4 counter drop\n\
                 add rule {TABLE} {hook} ip6 {dir} @blocked6 counter drop\n"
            );
        }
    }
    s
}

fn set(ip: IpAddr) -> &'static str {
    if ip.is_ipv4() {
        "blocked4"
    } else {
        "blocked6"
    }
}

pub fn block(bin: &Path, ip: IpAddr, secs: u64) -> Result<()> {
    nft(
        bin,
        &format!(
            "{}add element {TABLE} {} {{ {ip} timeout {secs}s }}\n",
            table_script(),
            set(ip)
        ),
    )
}

pub fn unblock(bin: &Path, ip: IpAddr) -> Result<()> {
    nft(
        bin,
        &format!("delete element {TABLE} {} {{ {ip} }}\n", set(ip)),
    )
}

//! # vigil-core
//!
//! Shared building blocks for every Vigil component:
//!
//! * [`event`] – the canonical, versioned event schema written as JSON Lines.
//! * [`procfs`] – a small, dependency-free reader for `/proc` (processes, sockets, fds).
//! * [`rules`] – the declarative TOML rule engine used by `vigil-mon`, `vigil-guard`
//!   and `vigil-sentinel`.
//! * [`output`] – rotating JSONL sinks and the NetGuard alert bridge.
//! * [`hash`] – cached SHA-256 of executables.
//! * [`users`] – uid → user-name resolution.
//! * [`respond`] – client side of the `vigil-respond` socket.
//! * [`signals`] – SIGTERM/SIGHUP flags for daemons.
//! * [`config`] – TOML config loading helpers and well-known paths.

pub mod assets;
pub mod config;
pub mod event;
pub mod hash;
pub mod net;
pub mod output;
pub mod procfs;
pub mod respond;
pub mod rules;
pub mod signals;
pub mod users;

pub use event::{Event, EventKind, Severity};

/// Schema version stamped on every event (`"v"` field). Bump on breaking changes.
pub const SCHEMA_VERSION: u32 = 1;

/// Returns this machine's hostname (falls back to `"localhost"`).
pub fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".into())
}

/// True when running with effective uid 0.
pub fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

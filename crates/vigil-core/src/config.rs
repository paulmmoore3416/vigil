//! Well-known paths and TOML config loading.
//!
//! Paths can be relocated with environment variables, which is how the test
//! suite and unprivileged "dev mode" runs avoid touching `/etc` and `/var`:
//!
//! | Variable      | Default          |
//! |---------------|------------------|
//! | `VIGIL_ETC`   | `/etc/vigil`     |
//! | `VIGIL_LOG`   | `/var/log/vigil` |
//! | `VIGIL_STATE` | `/var/lib/vigil` |
//! | `VIGIL_RUN`   | `/run/vigil`     |

use anyhow::{Context, Result};
use serde::de::DeserializeOwned;
use std::path::{Path, PathBuf};

fn env_path(var: &str, default: &str) -> PathBuf {
    std::env::var_os(var)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

/// Configuration directory (`/etc/vigil`).
pub fn etc_dir() -> PathBuf {
    env_path("VIGIL_ETC", "/etc/vigil")
}
/// Log directory (`/var/log/vigil`).
pub fn log_dir() -> PathBuf {
    env_path("VIGIL_LOG", "/var/log/vigil")
}
/// Persistent state (`/var/lib/vigil`).
pub fn state_dir() -> PathBuf {
    env_path("VIGIL_STATE", "/var/lib/vigil")
}
/// Runtime state: heartbeats, sockets (`/run/vigil`).
pub fn run_dir() -> PathBuf {
    env_path("VIGIL_RUN", "/run/vigil")
}

/// The shared event stream written by vigil-mon and vigil-guard.
pub fn events_path() -> PathBuf {
    log_dir().join("events.jsonl")
}
/// NetGuard-format alert stream tailed by `netguard-alertd`.
pub fn alerts_path() -> PathBuf {
    log_dir().join("alerts.jsonl")
}

/// Load a TOML config file into `T`; a missing file yields `T::default()`.
pub fn load_or_default<T: DeserializeOwned + Default>(path: &Path) -> Result<T> {
    match std::fs::read_to_string(path) {
        Ok(s) => toml::from_str(&s).with_context(|| format!("parsing {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Write a heartbeat file (`<run>/<name>.heartbeat`) containing the unix time.
/// Watchdogs consider a component dead if this is older than a few intervals.
pub fn heartbeat(name: &str) {
    let dir = run_dir();
    let _ = std::fs::create_dir_all(&dir);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let _ = std::fs::write(dir.join(format!("{name}.heartbeat")), now.to_string());
}

/// Age in seconds of a component's heartbeat, if any.
pub fn heartbeat_age(name: &str) -> Option<u64> {
    let raw = std::fs::read_to_string(run_dir().join(format!("{name}.heartbeat"))).ok()?;
    let then: u64 = raw.trim().parse().ok()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    Some(now.saturating_sub(then))
}

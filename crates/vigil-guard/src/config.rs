//! `/etc/vigil/guard.toml`.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use vigil_core::config as paths;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Never block; record what *would* have been blocked.
    Audit,
    /// Block executions matched by `deny` rules.
    Enforce,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GuardConfig {
    pub mode: Mode,
    /// Mount points whose *filesystems* are guarded (each superblock is marked once).
    pub filesystems: Vec<PathBuf>,
    /// Rule files / directories.
    pub rules: Vec<PathBuf>,
    /// Safety valve: executions requested by root processes are never denied,
    /// only audited. Turn off only after a long, quiet audit period.
    pub never_deny_root: bool,
    /// Paths that are always allowed, checked before any rule (globs).
    pub always_allow: Vec<String>,
    /// Record every decision, not only rule matches (very verbose).
    pub log_all: bool,
    /// If this file exists, everything is allowed (break-glass).
    pub disable_file: PathBuf,
    /// Window in which an interpreter exec is treated as part of the preceding script exec.
    pub script_window_ms: u64,
    pub output: Output,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Output {
    pub events: PathBuf,
    pub alerts: PathBuf,
    pub max_mb: u64,
    pub keep: usize,
    pub alert_dedup_secs: u64,
}

impl Default for GuardConfig {
    fn default() -> Self {
        GuardConfig {
            mode: Mode::Audit,
            filesystems: ["/", "/home", "/tmp", "/dev/shm", "/var/tmp"]
                .iter()
                .map(PathBuf::from)
                .collect(),
            rules: vec![paths::etc_dir().join("guard.d")],
            never_deny_root: true,
            always_allow: vec![
                "/usr/lib/systemd/**".into(),
                "/usr/bin/systemd*".into(),
                "/usr/bin/sudo".into(),
                "/usr/bin/su".into(),
                "/usr/bin/pacman".into(),
                "/usr/bin/vigil-*".into(),
                "/usr/local/bin/vigil-*".into(),
            ],
            log_all: false,
            disable_file: paths::run_dir().join("guard.disable"),
            script_window_ms: 250,
            output: Output::default(),
        }
    }
}

impl Default for Output {
    fn default() -> Self {
        Output {
            events: paths::log_dir().join("guard.jsonl"),
            alerts: paths::alerts_path(),
            max_mb: 50,
            keep: 5,
            alert_dedup_secs: 300,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn defaults_are_safe() {
        let c: GuardConfig = toml::from_str("").unwrap();
        assert_eq!(c.mode, Mode::Audit, "must default to audit");
        assert!(c.never_deny_root);
        let c: GuardConfig = toml::from_str("mode = \"enforce\"").unwrap();
        assert_eq!(c.mode, Mode::Enforce);
        assert!(toml::from_str::<GuardConfig>("mode = \"block\"").is_err());
    }
}

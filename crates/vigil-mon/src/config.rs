//! `/etc/vigil/mon.toml` schema. Every field has a default, so an empty or
//! missing file is a valid configuration.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use vigil_core::config as paths;
use vigil_core::Severity;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MonConfig {
    /// Rule files or directories, loaded in order.
    pub rules: Vec<PathBuf>,
    /// Also print every event summary to stdout (useful in a terminal).
    pub stdout: bool,
    pub output: OutputCfg,
    pub process: ProcessCfg,
    pub network: NetworkCfg,
    pub file: FileCfgToml,
    pub modules: ModulesCfg,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OutputCfg {
    pub events: PathBuf,
    pub alerts: PathBuf,
    /// Rotate events file at this size.
    pub max_mb: u64,
    /// Rotated generations to keep.
    pub keep: usize,
    /// Identical alerts within this window are suppressed.
    pub alert_dedup_secs: u64,
    /// Only rules at or above this severity raise NetGuard alerts.
    pub min_alert_severity: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProcessCfg {
    pub enabled: bool,
    /// `auto` (netlink, falling back to poll), `netlink` or `poll`.
    pub backend: String,
    pub poll_ms: u64,
    /// Emit `process_exit` events.
    pub emit_exit: bool,
    /// SHA-256 every executed binary (cached by inode+mtime).
    pub hash: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkCfg {
    pub enabled: bool,
    pub poll_ms: u64,
    /// Use conntrack events (root) to catch short-lived connections.
    pub conntrack: bool,
    /// Protocols taken from conntrack (`tcp`, `udp`, `icmp`, `sctp`).
    pub conntrack_protocols: Vec<String>,
    /// Ignore loopback-to-loopback traffic.
    pub ignore_loopback: bool,
    /// Emit `net_listen` when a new listening socket appears.
    pub emit_listen: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FileCfgToml {
    pub enabled: bool,
    /// Use fanotify (root) to attribute modifications to a process.
    pub fanotify: bool,
    pub max_watches: usize,
    /// Path globs to monitor. `*` stays within one directory, `**` recurses.
    pub watch: Vec<String>,
    /// Path globs to ignore even if watched.
    pub ignore: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ModulesCfg {
    pub enabled: bool,
    pub poll_secs: u64,
}

impl Default for MonConfig {
    fn default() -> Self {
        MonConfig {
            rules: vec![paths::etc_dir().join("rules.d")],
            stdout: false,
            output: OutputCfg::default(),
            process: ProcessCfg::default(),
            network: NetworkCfg::default(),
            file: FileCfgToml::default(),
            modules: ModulesCfg::default(),
        }
    }
}

impl Default for OutputCfg {
    fn default() -> Self {
        OutputCfg {
            events: paths::events_path(),
            alerts: paths::alerts_path(),
            max_mb: 100,
            keep: 5,
            alert_dedup_secs: 600,
            min_alert_severity: Severity::Low,
        }
    }
}

impl Default for ProcessCfg {
    fn default() -> Self {
        ProcessCfg {
            enabled: true,
            backend: "auto".into(),
            poll_ms: 250,
            emit_exit: true,
            hash: true,
        }
    }
}

impl Default for NetworkCfg {
    fn default() -> Self {
        NetworkCfg {
            enabled: true,
            poll_ms: 1000,
            conntrack: true,
            conntrack_protocols: vec!["tcp".into()],
            ignore_loopback: true,
            emit_listen: true,
        }
    }
}

impl Default for FileCfgToml {
    fn default() -> Self {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect();
        FileCfgToml {
            enabled: true,
            fanotify: true,
            max_watches: 8192,
            watch: s(&[
                "/etc/**",
                "/root/.ssh/**",
                "/home/*/.ssh/**",
                "/root/.bashrc",
                "/home/*/.bashrc",
                "/home/*/.zshrc",
                "/home/*/.profile",
                "/home/*/.bash_profile",
                "/home/*/.bash_history",
                "/home/*/.config/autostart/**",
                "/home/*/.config/systemd/user/**",
                "/home/*/.local/bin/*",
                "/usr/local/bin/*",
                "/usr/local/sbin/*",
                "/var/spool/cron/**",
                "/usr/lib/systemd/system/*",
            ]),
            ignore: s(&[
                "/etc/**/*.swp",
                "/etc/**/*~",
                "/etc/**/.#*",
                "/etc/pacman.d/gnupg/**",
                "/etc/ld.so.cache",
                "/etc/resolv.conf",
                "/etc/mtab",
                "/etc/adjtime",
                "/etc/cups/**",
                "/etc/NetworkManager/system-connections/**",
                "/etc/.updated",
                "/etc/.pwd.lock",
                "/etc/pihole/**",
            ]),
        }
    }
}

impl Default for ModulesCfg {
    fn default() -> Self {
        ModulesCfg {
            enabled: true,
            poll_secs: 5,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_and_partial_configs() {
        let c: MonConfig = toml::from_str("").unwrap();
        assert!(c.process.enabled);
        let c: MonConfig = toml::from_str("[network]\nconntrack = false\n").unwrap();
        assert!(!c.network.conntrack);
        assert_eq!(c.network.poll_ms, 1000);
        assert!(toml::from_str::<MonConfig>("[network]\nbogus = 1\n").is_err());
        // Default config round-trips.
        let s = toml::to_string_pretty(&MonConfig::default()).unwrap();
        let _: MonConfig = toml::from_str(&s).unwrap();
    }
}

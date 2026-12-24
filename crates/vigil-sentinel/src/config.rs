//! `/etc/vigil/sentinel.toml`.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use vigil_core::config as paths;
use vigil_core::Severity;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    /// Vigil JSONL events (vigil-mon, vigil-guard).
    Vigil,
    /// NetGuard `alerts.log` lines (`{ts,sev,source,title,detail}`).
    Netguard,
    /// Suricata EVE JSON (only `event_type = alert` is kept).
    Eve,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub name: String,
    pub format: Format,
    pub path: PathBuf,
    /// On first run (no saved cursor) read the whole file instead of only new lines.
    #[serde(default = "yes")]
    pub from_start: bool,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SentinelConfig {
    pub db: PathBuf,
    /// Web console address. Keep it on loopback unless you add a reverse proxy with auth.
    pub listen: String,
    pub retention_days: i64,
    /// Correlation rule files / directories.
    pub rules: Vec<PathBuf>,
    pub poll_ms: u64,
    /// Event kinds not stored (high-volume, low-value).
    pub store_exclude_kinds: Vec<String>,
    /// New incidents at or above this severity are written to the NetGuard alert stream.
    pub alert_min_severity: Severity,
    pub alerts: PathBuf,
    #[serde(rename = "source")]
    pub sources: Vec<Source>,
    /// Webhooks, syslog/CEF forwarding, CrowdSec active response.
    pub integrations: crate::integrations::IntegrationsConfig,
}

impl Default for SentinelConfig {
    fn default() -> Self {
        let home = std::env::var("SUDO_USER")
            .ok()
            .map(|u| format!("/home/{u}"))
            .or_else(|| std::env::var("HOME").ok())
            .unwrap_or_else(|| "/root".into());
        SentinelConfig {
            db: paths::state_dir().join("sentinel.db"),
            listen: "127.0.0.1:47190".into(),
            retention_days: 30,
            rules: vec![paths::etc_dir().join("sentinel.d")],
            poll_ms: 1000,
            store_exclude_kinds: vec!["process_exit".into()],
            alert_min_severity: Severity::Medium,
            alerts: paths::alerts_path(),
            sources: vec![
                Source {
                    name: "vigil-mon".into(),
                    format: Format::Vigil,
                    path: paths::events_path(),
                    from_start: true,
                    enabled: true,
                },
                Source {
                    name: "vigil-guard".into(),
                    format: Format::Vigil,
                    path: paths::log_dir().join("guard.jsonl"),
                    from_start: true,
                    enabled: true,
                },
                Source {
                    name: "vigil-respond".into(),
                    format: Format::Vigil,
                    path: paths::log_dir().join("respond.jsonl"),
                    from_start: true,
                    enabled: true,
                },
                Source {
                    name: "netguard".into(),
                    format: Format::Netguard,
                    path: "/var/log/netguard/alerts.log".into(),
                    from_start: true,
                    enabled: true,
                },
                Source {
                    name: "suricata-eve".into(),
                    format: Format::Eve,
                    path: PathBuf::from(home).join("security/suricata/log/eve.json"),
                    from_start: false,
                    enabled: false,
                },
            ],
            integrations: Default::default(),
        }
    }
}

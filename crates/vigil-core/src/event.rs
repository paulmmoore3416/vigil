//! Canonical Vigil event schema.
//!
//! Every sensor emits [`Event`]s, serialised as one JSON object per line
//! (JSON Lines). The schema is intentionally flat-ish so that rules can address
//! fields with dotted paths such as `process.exe` or `net.dst_port`.
//!
//! See `docs/reference/event-schema.md` for the full field reference.

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Event severity. Ordered: `Info < Low < Medium < High < Critical`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Map to the three-level vocabulary used by NetGuard's `alerts.log`.
    pub fn netguard(self) -> &'static str {
        match self {
            Severity::Info | Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High | Severity::Critical => "high",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for Severity {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.to_ascii_lowercase().as_str() {
            "info" => Severity::Info,
            "low" => Severity::Low,
            "medium" | "med" => Severity::Medium,
            "high" => Severity::High,
            "critical" | "crit" => Severity::Critical,
            other => return Err(format!("unknown severity '{other}'")),
        })
    }
}

/// What happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// A process called execve (new program image).
    ProcessExec,
    /// A process exited.
    ProcessExit,
    /// A process changed its uid/gid (setuid, su, sudo …).
    ProcessCredChange,
    /// A new outbound or inbound network connection was observed.
    NetConnect,
    /// A socket started listening.
    NetListen,
    /// A file was created.
    FileCreate,
    /// A file was written / modified.
    FileModify,
    /// A file was deleted.
    FileDelete,
    /// A file was renamed / moved.
    FileRename,
    /// A kernel module was loaded or unloaded.
    ModuleChange,
    /// `vigil-guard` decided on an exec permission request.
    ExecDecision,
    /// Sensor health / lifecycle message (start, stop, degraded mode …).
    SensorStatus,
    /// `vigil-respond` was asked for, or carried out, a containment action.
    ResponseAction,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::ProcessExec => "process_exec",
            EventKind::ProcessExit => "process_exit",
            EventKind::ProcessCredChange => "process_cred_change",
            EventKind::NetConnect => "net_connect",
            EventKind::NetListen => "net_listen",
            EventKind::FileCreate => "file_create",
            EventKind::FileModify => "file_modify",
            EventKind::FileDelete => "file_delete",
            EventKind::FileRename => "file_rename",
            EventKind::ModuleChange => "module_change",
            EventKind::ExecDecision => "exec_decision",
            EventKind::SensorStatus => "sensor_status",
            EventKind::ResponseAction => "response_action",
        }
    }

    pub const ALL: [EventKind; 13] = [
        EventKind::ProcessExec,
        EventKind::ProcessExit,
        EventKind::ProcessCredChange,
        EventKind::NetConnect,
        EventKind::NetListen,
        EventKind::FileCreate,
        EventKind::FileModify,
        EventKind::FileDelete,
        EventKind::FileRename,
        EventKind::ModuleChange,
        EventKind::ExecDecision,
        EventKind::SensorStatus,
        EventKind::ResponseAction,
    ];
}

impl fmt::Display for EventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Snapshot of a process at the moment of the event.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: i32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ppid: i32,
    #[serde(default)]
    pub uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comm: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exe: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cmdline: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cwd: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Process start time, seconds since boot (from `/proc/<pid>/stat` field 22).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub start_ticks: u64,
    /// Container / unit derived from the cgroup path (e.g. `docker:abc123`, `user@1000/app.slice`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tty: Option<String>,
}

fn is_zero(v: &i32) -> bool {
    *v == 0
}
fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Network details for `net_*` events.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NetInfo {
    /// `tcp` / `udp` / `tcp6` / `udp6` …
    pub proto: String,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    /// `outbound`, `inbound`, `listen` or `unknown`.
    pub direction: String,
    /// Socket inode when known (useful for correlation with `/proc`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inode: Option<u64>,
}

/// File details for `file_*` events.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FileInfo {
    pub path: String,
    /// For renames: the destination path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// The verdict `vigil-guard` reached for an exec request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Decision {
    /// `allow`, `deny` or `audit` (would have denied, but running in audit mode).
    pub verdict: String,
    /// Wall-clock latency of the decision in microseconds.
    pub latency_us: u64,
}

/// Which rule produced / annotated this event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleHit {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mitre: Vec<String>,
}

/// One Vigil event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// Schema version, see [`crate::SCHEMA_VERSION`].
    #[serde(default = "default_v")]
    pub v: u32,
    pub ts: DateTime<Local>,
    pub host: String,
    /// Component that produced the event (`vigil-mon`, `vigil-guard`, …).
    pub sensor: String,
    pub kind: EventKind,
    #[serde(default)]
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<ProcessInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net: Option<NetInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<Decision>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<RuleHit>,
    /// Free-form human readable text (used by `sensor_status` and `response_action`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

fn default_v() -> u32 {
    crate::SCHEMA_VERSION
}

impl Event {
    /// Create an empty event of `kind` stamped with now / hostname.
    pub fn new(sensor: &str, kind: EventKind) -> Self {
        Event {
            v: crate::SCHEMA_VERSION,
            ts: Local::now(),
            host: crate::hostname(),
            sensor: sensor.to_string(),
            kind,
            severity: Severity::Info,
            process: None,
            parent: None,
            net: None,
            file: None,
            decision: None,
            rules: Vec::new(),
            message: None,
        }
    }

    /// Attach a rule hit and raise the event severity to at least the rule's.
    pub fn add_rule(&mut self, hit: RuleHit) {
        if hit.severity > self.severity {
            self.severity = hit.severity;
        }
        if !self.rules.iter().any(|r| r.id == hit.id) {
            self.rules.push(hit);
        }
    }

    /// One-line human summary, used for alerts and the TUI.
    pub fn summary(&self) -> String {
        let who = self
            .process
            .as_ref()
            .map(|p| {
                let name = if p.exe.is_empty() {
                    p.comm.as_str()
                } else {
                    p.exe.as_str()
                };
                format!("{name}[{}]", p.pid)
            })
            .unwrap_or_else(|| "?".into());
        match self.kind {
            EventKind::ProcessExec => {
                let cmd = self
                    .process
                    .as_ref()
                    .map(|p| p.cmdline.as_str())
                    .unwrap_or("");
                let par = self
                    .parent
                    .as_ref()
                    .map(|p| format!(" by {}[{}]", p.comm, p.pid))
                    .unwrap_or_default();
                format!("exec {who}{par}: {}", truncate(cmd, 160))
            }
            EventKind::ProcessExit => format!("exit {who}"),
            EventKind::ProcessCredChange => format!("credential change {who}"),
            EventKind::NetConnect | EventKind::NetListen => {
                let n = self.net.clone().unwrap_or_default();
                if self.kind == EventKind::NetListen {
                    format!("{who} listening on {}/{}:{}", n.proto, n.src_ip, n.src_port)
                } else {
                    format!(
                        "{who} {} {}:{} -> {}:{} ({})",
                        n.proto, n.src_ip, n.src_port, n.dst_ip, n.dst_port, n.direction
                    )
                }
            }
            EventKind::FileCreate
            | EventKind::FileModify
            | EventKind::FileDelete
            | EventKind::FileRename => {
                let f = self.file.clone().unwrap_or_default();
                let verb = match self.kind {
                    EventKind::FileCreate => "created",
                    EventKind::FileModify => "modified",
                    EventKind::FileDelete => "deleted",
                    _ => "renamed",
                };
                match f.target {
                    Some(t) => format!("{who} {verb} {} -> {t}", f.path),
                    None => format!("{who} {verb} {}", f.path),
                }
            }
            EventKind::ModuleChange => format!(
                "kernel module change: {}",
                self.message.clone().unwrap_or_default()
            ),
            EventKind::ExecDecision => {
                let v = self
                    .decision
                    .as_ref()
                    .map(|d| d.verdict.as_str())
                    .unwrap_or("?");
                let par = self
                    .parent
                    .as_ref()
                    .map(|p| format!("{}[{}]", p.comm, p.pid))
                    .unwrap_or_else(|| "?".into());
                let target = self.file.as_ref().map(|f| f.path.as_str()).unwrap_or("?");
                format!("{v}: {par} exec {target}")
            }
            EventKind::SensorStatus | EventKind::ResponseAction => {
                self.message.clone().unwrap_or_default()
            }
        }
    }

    /// Convert to a `serde_json::Value` (used by the rule engine for dotted-path lookups).
    pub fn to_value(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

/// Truncate `s` to at most `max` chars, appending `…` when cut.
pub fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_json() {
        let mut e = Event::new("test", EventKind::ProcessExec);
        e.process = Some(ProcessInfo {
            pid: 42,
            exe: "/usr/bin/bash".into(),
            ..Default::default()
        });
        let s = serde_json::to_string(&e).unwrap();
        assert!(s.contains("\"kind\":\"process_exec\""));
        let back: Event = serde_json::from_str(&s).unwrap();
        assert_eq!(back.process.unwrap().pid, 42);
    }

    #[test]
    fn add_rule_raises_severity_and_dedups() {
        let mut e = Event::new("t", EventKind::NetConnect);
        let hit = RuleHit {
            id: "X".into(),
            title: "x".into(),
            severity: Severity::High,
            mitre: vec![],
        };
        e.add_rule(hit.clone());
        e.add_rule(hit);
        assert_eq!(e.severity, Severity::High);
        assert_eq!(e.rules.len(), 1);
    }

    #[test]
    fn severity_order_and_parse() {
        assert!(Severity::Critical > Severity::High);
        assert_eq!("MED".parse::<Severity>().unwrap(), Severity::Medium);
        assert_eq!(Severity::Critical.netguard(), "high");
    }

    #[test]
    fn truncate_unicode() {
        assert_eq!(truncate("héllo", 3), "hé…");
        assert_eq!(truncate("hi", 3), "hi");
    }
}

//! The normalized [`Record`]: every source (Vigil events, NetGuard alerts,
//! Suricata EVE) is flattened into this shape before storage and correlation.

use chrono::DateTime;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use vigil_core::event::{Event, EventKind};
use vigil_core::Severity;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Record {
    #[serde(default)]
    pub id: i64,
    /// Unix milliseconds.
    pub ts: i64,
    /// `vigil-mon`, `vigil-guard`, `suricata`, `crowdsec`, `pihole`, `honeypot`, `wifi`, `devices`, …
    pub source: String,
    /// Event kind (`process_exec`, `net_connect`, …) or `alert` for third-party alerts.
    pub kind: String,
    pub severity: Severity,
    pub title: String,
    pub summary: String,
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ppid: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_comm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_port: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mitre: Vec<String>,
    /// Original JSON line.
    #[serde(default)]
    pub raw: serde_json::Value,
}

impl Record {
    pub fn to_value(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or_default()
    }

    /// Value of a top-level field as a string (used for join / group keys).
    pub fn field(&self, name: &str) -> Option<String> {
        match self.to_value().get(name)? {
            serde_json::Value::Null => None,
            serde_json::Value::String(s) => Some(s.clone()),
            other => Some(other.to_string()),
        }
    }

    /// Direction-independent connection key for 5-tuple joins.
    pub fn tuple_key(&self) -> Option<String> {
        let (a, ap, b, bp) = (
            self.src_ip.as_ref()?,
            self.src_port?,
            self.dst_ip.as_ref()?,
            self.dst_port?,
        );
        let proto = self.proto.clone().unwrap_or_default().to_lowercase();
        let x = (a.as_str(), ap);
        let y = (b.as_str(), bp);
        let (lo, hi) = if x <= y { (x, y) } else { (y, x) };
        Some(format!(
            "{}|{}|{}|{}|{}",
            proto.trim_end_matches('6'),
            lo.0,
            lo.1,
            hi.0,
            hi.1
        ))
    }
}

/// From a Vigil [`Event`] line.
pub fn from_vigil(line: &str) -> Option<Record> {
    let e: Event = serde_json::from_str(line).ok()?;
    let raw: serde_json::Value = serde_json::from_str(line).ok()?;
    let mut r = Record {
        ts: e.ts.timestamp_millis(),
        source: e.sensor.clone(),
        kind: e.kind.as_str().to_string(),
        severity: e.severity,
        title: e
            .rules
            .first()
            .map(|h| h.title.clone())
            .unwrap_or_else(|| e.kind.as_str().replace('_', " ")),
        summary: e.summary(),
        host: e.host.clone(),
        rule_ids: e.rules.iter().map(|h| h.id.clone()).collect(),
        mitre: e.rules.iter().flat_map(|h| h.mitre.clone()).collect(),
        raw,
        ..Default::default()
    };
    if let Some(p) = &e.process {
        r.pid = Some(p.pid as i64);
        r.ppid = (p.ppid != 0).then_some(p.ppid as i64);
        r.comm = (!p.comm.is_empty()).then(|| p.comm.clone());
        r.exe = (!p.exe.is_empty()).then(|| p.exe.clone());
        r.cmdline = (!p.cmdline.is_empty()).then(|| p.cmdline.clone());
        r.user = p.user.clone().or_else(|| Some(p.uid.to_string()));
        r.sha256 = p.sha256.clone();
    }
    if let Some(p) = &e.parent {
        r.parent_comm = (!p.comm.is_empty()).then(|| p.comm.clone());
        if r.ppid.is_none() {
            r.ppid = Some(p.pid as i64);
        }
    }
    if let Some(n) = &e.net {
        r.proto = Some(n.proto.clone());
        r.src_ip = Some(n.src_ip.clone());
        r.src_port = Some(n.src_port as i64);
        r.dst_ip = Some(n.dst_ip.clone());
        r.dst_port = Some(n.dst_port as i64);
        r.direction = Some(n.direction.clone());
    }
    if let Some(f) = &e.file {
        r.path = Some(
            f.target
                .clone()
                .map(|t| format!("{} -> {t}", f.path))
                .unwrap_or_else(|| f.path.clone()),
        );
    }
    if let Some(d) = &e.decision {
        r.verdict = Some(d.verdict.clone());
    }
    if e.kind == EventKind::SensorStatus {
        r.title = "sensor status".into();
    }
    Some(r)
}

fn re(s: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    s.get_or_init(|| Regex::new(pat).expect("static regex"))
}

/// From a NetGuard `alerts.log` line. Lines written by Vigil itself are skipped
/// (they are ingested from the richer Vigil event files instead).
pub fn from_netguard(line: &str) -> Option<Record> {
    #[derive(Deserialize)]
    struct A {
        ts: String,
        sev: String,
        source: String,
        title: String,
        #[serde(default)]
        detail: String,
    }
    let a: A = serde_json::from_str(line).ok()?;
    if a.source.starts_with("vigil-") {
        return None;
    }
    let ts = DateTime::parse_from_str(&a.ts, "%Y-%m-%dT%H:%M:%S%z")
        .ok()?
        .timestamp_millis();
    let severity = match a.sev.as_str() {
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    };
    let mut r = Record {
        ts,
        source: a.source.clone(),
        kind: "alert".into(),
        severity,
        title: a.title.clone(),
        summary: if a.detail.is_empty() {
            a.title.clone()
        } else {
            format!("{} — {}", a.title, a.detail)
        },
        host: vigil_core::hostname(),
        raw: serde_json::from_str(line).unwrap_or_default(),
        ..Default::default()
    };
    static TUPLE: OnceLock<Regex> = OnceLock::new();
    static ARROW: OnceLock<Regex> = OnceLock::new();
    static LOOKUP: OnceLock<Regex> = OnceLock::new();
    static IP: OnceLock<Regex> = OnceLock::new();
    let tuple = re(
        &TUPLE,
        r"(?P<s>[0-9a-fA-F.:]+?):(?P<sp>\d+) -> (?P<d>[0-9a-fA-F.:]+?):(?P<dp>\d+) (?P<p>[A-Za-z0-9-]+)",
    );
    if let Some(c) = tuple.captures(&a.detail) {
        r.src_ip = Some(c["s"].to_string());
        r.src_port = c["sp"].parse().ok();
        r.dst_ip = Some(c["d"].to_string());
        r.dst_port = c["dp"].parse().ok();
        r.proto = Some(c["p"].to_lowercase());
    } else if let Some(c) =
        re(&ARROW, r"(?P<s>\d+\.\d+\.\d+\.\d+) -> port (?P<dp>\d+)").captures(&a.title)
    {
        r.src_ip = Some(c["s"].to_string());
        r.dst_port = c["dp"].parse().ok();
    } else if let Some(c) = re(&LOOKUP, r"^(?P<s>\S+) looked up (?P<d>[^\s:]+)").captures(&a.detail)
    {
        r.src_ip = Some(c["s"].to_string());
        r.domain = Some(c["d"].to_string());
    } else if let Some(m) = re(&IP, r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
        .find(&format!("{} {}", a.title, a.detail))
    {
        r.src_ip = Some(m.as_str().to_string());
    }
    Some(r)
}

/// From a Suricata EVE line (only `alert` events are kept).
pub fn from_eve(line: &str) -> Option<Record> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    if v.get("event_type")?.as_str()? != "alert" {
        return None;
    }
    let ts = DateTime::parse_from_str(v.get("timestamp")?.as_str()?, "%Y-%m-%dT%H:%M:%S%.f%z")
        .ok()?
        .timestamp_millis();
    let a = v.get("alert")?;
    let sig = a
        .get("signature")
        .and_then(|s| s.as_str())
        .unwrap_or("suricata alert")
        .to_string();
    let severity = match a.get("severity").and_then(|s| s.as_i64()).unwrap_or(3) {
        1 => Severity::High,
        2 => Severity::Medium,
        _ => Severity::Low,
    };
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
    let n = |k: &str| v.get(k).and_then(|x| x.as_i64());
    let mut r = Record {
        ts,
        source: "suricata".into(),
        kind: "alert".into(),
        severity,
        title: sig.clone(),
        host: vigil_core::hostname(),
        src_ip: s("src_ip"),
        src_port: n("src_port"),
        dst_ip: s("dest_ip"),
        dst_port: n("dest_port"),
        proto: s("proto").map(|p| p.to_lowercase()),
        rule_ids: a
            .get("signature_id")
            .and_then(|x| x.as_i64())
            .map(|i| vec![format!("sid:{i}")])
            .unwrap_or_default(),
        raw: v.clone(),
        ..Default::default()
    };
    r.summary = format!(
        "{sig} — {}:{} -> {}:{} {}",
        r.src_ip.clone().unwrap_or_default(),
        r.src_port.unwrap_or(0),
        r.dst_ip.clone().unwrap_or_default(),
        r.dst_port.unwrap_or(0),
        r.proto.clone().unwrap_or_default()
    );
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netguard_suricata() {
        let r = from_netguard(r#"{"ts": "2026-12-18T19:09:22-0600", "sev": "medium", "source": "suricata", "title": "ET X", "detail": "192.168.1.20:41641 -> 198.51.100.104:3478 UDP on eth0 [Misc activity]"}"#).unwrap();
        assert_eq!(r.source, "suricata");
        assert_eq!(r.severity, Severity::Medium);
        assert_eq!(r.src_ip.as_deref(), Some("192.168.1.20"));
        assert_eq!(r.dst_port, Some(3478));
        assert_eq!(r.proto.as_deref(), Some("udp"));
        assert_eq!(
            r.tuple_key().unwrap(),
            "udp|192.168.1.20|41641|198.51.100.104|3478"
        );
    }

    #[test]
    fn netguard_other_shapes() {
        let h = from_netguard(r#"{"ts":"2026-12-13T05:47:14-0600","sev":"high","source":"honeypot","title":"Honeypot touched: 192.168.1.77 -> port 22","detail":"x"}"#).unwrap();
        assert_eq!(
            (h.src_ip.as_deref(), h.dst_port),
            (Some("192.168.1.77"), Some(22))
        );
        let p = from_netguard(r#"{"ts":"2026-12-13T05:48:12-0600","sev":"high","source":"pihole","title":"t","detail":"192.168.10.5 looked up evil.example: known malware"}"#).unwrap();
        assert_eq!(p.domain.as_deref(), Some("evil.example"));
        assert!(from_netguard(r#"{"ts":"2026-12-13T05:48:12-0600","sev":"high","source":"vigil-mon","title":"t","detail":"d"}"#).is_none());
        assert!(from_netguard("garbage").is_none());
    }

    #[test]
    fn eve_alert_only() {
        let line = r#"{"timestamp":"2026-12-18T06:59:57.934657+0000","event_type":"alert","src_ip":"10.0.0.1","src_port":1,"dest_ip":"10.0.0.2","dest_port":80,"proto":"TCP","alert":{"signature":"ET TEST","severity":1,"signature_id":42}}"#;
        let r = from_eve(line).unwrap();
        assert_eq!(r.severity, Severity::High);
        assert_eq!(r.rule_ids, vec!["sid:42"]);
        assert!(from_eve(&line.replace("\"alert\",", "\"flow\",")).is_none());
    }

    #[test]
    fn vigil_event() {
        let mut e = Event::new("vigil-mon", EventKind::NetConnect);
        e.process = Some(vigil_core::event::ProcessInfo {
            pid: 5,
            comm: "curl".into(),
            uid: 1000,
            ..Default::default()
        });
        e.net = Some(vigil_core::event::NetInfo {
            proto: "tcp".into(),
            src_ip: "1.1.1.1".into(),
            src_port: 2,
            dst_ip: "3.3.3.3".into(),
            dst_port: 4,
            direction: "outbound".into(),
            inode: None,
        });
        let r = from_vigil(&serde_json::to_string(&e).unwrap()).unwrap();
        assert_eq!(r.comm.as_deref(), Some("curl"));
        assert_eq!(r.field("dst_port").as_deref(), Some("4"));
        assert_eq!(r.field("pid").as_deref(), Some("5"));
        assert!(r.tuple_key().is_some());
    }
}

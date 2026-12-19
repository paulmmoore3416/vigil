//! Outbound integrations, run on their own thread so a slow endpoint never stalls ingest.
//!
//! * **webhook**  — ntfy, Discord, Slack or generic JSON, per new incident.
//! * **syslog**   — RFC 5424 or ArcSight CEF over UDP/TCP to an external SIEM
//!   (Wazuh, Splunk, Elastic, Graylog …), for incidents and high-severity records.
//! * **crowdsec** — active response: ban the remote IP of qualifying incidents with
//!   `cscli decisions add` (dry-run by default, private/allow-listed IPs never banned).
//!
//! Prometheus metrics live in `web.rs` (`GET /metrics`).

use crate::record::Record;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::io::Write;
use std::net::{IpAddr, TcpStream, UdpSocket};
use std::process::Command;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::time::Duration;
use vigil_core::net::Cidr;
use vigil_core::Severity;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HookFormat {
    Ntfy,
    Discord,
    Slack,
    Json,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Webhook {
    pub name: String,
    pub url: String,
    pub format: HookFormat,
    #[serde(default = "high")]
    pub min_severity: Severity,
    /// Only these rule ids (empty = all).
    #[serde(default)]
    pub rules: Vec<String>,
    /// Extra headers, e.g. `{ Authorization = "Bearer tk_…" }` for a protected ntfy topic.
    #[serde(default)]
    pub headers: std::collections::BTreeMap<String, String>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SyslogFormat {
    Rfc5424,
    Cef,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Syslog {
    /// `udp://host:514` or `tcp://host:514`.
    pub target: String,
    #[serde(default = "rfc")]
    pub format: SyslogFormat,
    /// Also forward individual records at or above this severity (incidents are always sent).
    #[serde(default = "high")]
    pub records_min_severity: Severity,
    #[serde(default = "yes")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrowdSec {
    #[serde(default)]
    pub enabled: bool,
    /// Log what would be banned without calling cscli.
    #[serde(default = "yes")]
    pub dry_run: bool,
    #[serde(default = "medium")]
    pub min_severity: Severity,
    /// Rules allowed to trigger a ban.
    #[serde(default = "ban_rules")]
    pub rules: Vec<String>,
    #[serde(default = "four_h")]
    pub duration: String,
    /// argv prefix; `--ip`, `--duration`, `--reason` are appended.
    /// For CrowdSec in Docker: `["docker", "exec", "crowdsec", "cscli", "decisions", "add"]`.
    #[serde(default = "cscli")]
    pub command: Vec<String>,
    /// Never banned, in addition to private / loopback / CGNAT ranges.
    #[serde(default)]
    pub allowlist: Vec<String>,
}

fn yes() -> bool {
    true
}
fn high() -> Severity {
    Severity::High
}
fn medium() -> Severity {
    Severity::Medium
}
fn rfc() -> SyslogFormat {
    SyslogFormat::Rfc5424
}
fn ban_rules() -> Vec<String> {
    vec!["VS-1004".into(), "VS-1006".into(), "VS-1011".into()]
}
fn four_h() -> String {
    "4h".into()
}
fn cscli() -> Vec<String> {
    vec!["cscli".into(), "decisions".into(), "add".into()]
}

impl Default for CrowdSec {
    fn default() -> Self {
        CrowdSec {
            enabled: false,
            dry_run: true,
            min_severity: medium(),
            rules: ban_rules(),
            duration: four_h(),
            command: cscli(),
            allowlist: vec![],
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IntegrationsConfig {
    #[serde(rename = "webhook")]
    pub webhooks: Vec<Webhook>,
    pub syslog: Option<Syslog>,
    pub crowdsec: CrowdSec,
}

impl IntegrationsConfig {
    pub fn any(&self) -> bool {
        self.webhooks.iter().any(|w| w.enabled)
            || self.syslog.as_ref().is_some_and(|s| s.enabled)
            || self.crowdsec.enabled
    }
    pub fn validate(&self) -> Result<()> {
        for w in &self.webhooks {
            if !(w.url.starts_with("https://") || w.url.starts_with("http://")) {
                bail!("webhook '{}': url must be http(s)", w.name);
            }
        }
        if let Some(s) = &self.syslog {
            parse_target(&s.target)?;
        }
        for a in &self.crowdsec.allowlist {
            a.parse::<Cidr>()
                .map_err(|e| anyhow::anyhow!("crowdsec allowlist '{a}': {e}"))?;
        }
        if self.crowdsec.command.is_empty() {
            bail!("crowdsec.command is empty");
        }
        Ok(())
    }
}

/// What the ingest thread hands over.
#[derive(Debug, Clone)]
pub enum Notice {
    Incident {
        id: i64,
        rule_id: String,
        title: String,
        severity: Severity,
        entity: String,
        summary: String,
        mitre: Vec<String>,
        ips: Vec<String>,
    },
    Record(Box<Record>),
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct IntegrationStats {
    pub webhook_sent: u64,
    pub webhook_failed: u64,
    pub syslog_sent: u64,
    pub syslog_failed: u64,
    pub crowdsec_bans: u64,
    pub crowdsec_dry_run: u64,
    pub crowdsec_skipped: u64,
    pub queue_dropped: u64,
}

pub type SharedStats = std::sync::Arc<std::sync::Mutex<IntegrationStats>>;

#[derive(Clone)]
pub struct Dispatcher {
    tx: SyncSender<Notice>,
    pub stats: SharedStats,
    syslog_min: Option<Severity>,
}

impl Dispatcher {
    pub fn start(cfg: IntegrationsConfig) -> Self {
        let (tx, rx) = sync_channel(1024);
        let stats: SharedStats = Default::default();
        let syslog_min = cfg
            .syslog
            .as_ref()
            .filter(|s| s.enabled)
            .map(|s| s.records_min_severity);
        let st = stats.clone();
        std::thread::Builder::new()
            .name("integrations".into())
            .spawn(move || worker(cfg, rx, st))
            .expect("spawn integrations");
        Dispatcher {
            tx,
            stats,
            syslog_min,
        }
    }

    pub fn send(&self, n: Notice) {
        if let Notice::Record(r) = &n {
            match self.syslog_min {
                Some(min) if r.severity >= min => {}
                _ => return,
            }
        }
        if let Err(TrySendError::Full(_)) = self.tx.try_send(n) {
            self.stats.lock().unwrap().queue_dropped += 1;
        }
    }
}

fn worker(cfg: IntegrationsConfig, rx: Receiver<Notice>, stats: SharedStats) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into();
    let mut syslog = cfg
        .syslog
        .clone()
        .filter(|s| s.enabled)
        .map(SyslogSink::new);
    while let Ok(n) = rx.recv() {
        if let Some(s) = syslog.as_mut() {
            let ok = s
                .send(&n)
                .map_err(|e| tracing::warn!("syslog: {e:#}"))
                .is_ok();
            let mut st = stats.lock().unwrap();
            if ok {
                st.syslog_sent += 1
            } else {
                st.syslog_failed += 1
            }
        }
        let Notice::Incident {
            rule_id,
            severity,
            ips,
            id,
            ..
        } = &n
        else {
            continue;
        };
        for w in cfg.webhooks.iter().filter(|w| {
            w.enabled
                && *severity >= w.min_severity
                && (w.rules.is_empty() || w.rules.contains(rule_id))
        }) {
            let ok = post_webhook(&agent, w, &n)
                .map_err(|e| tracing::warn!("webhook {}: {e:#}", w.name))
                .is_ok();
            let mut st = stats.lock().unwrap();
            if ok {
                st.webhook_sent += 1
            } else {
                st.webhook_failed += 1
            }
        }
        let cs = &cfg.crowdsec;
        if cs.enabled && *severity >= cs.min_severity && cs.rules.contains(rule_id) {
            for ip in ips {
                let outcome =
                    crowdsec_ban(cs, ip, &format!("vigil-sentinel {rule_id} incident #{id}"));
                let mut st = stats.lock().unwrap();
                match outcome {
                    Ok(Ban::Done) => st.crowdsec_bans += 1,
                    Ok(Ban::DryRun) => st.crowdsec_dry_run += 1,
                    Ok(Ban::Skipped(why)) => {
                        st.crowdsec_skipped += 1;
                        tracing::info!("crowdsec: not banning {ip}: {why}");
                    }
                    Err(e) => tracing::warn!("crowdsec ban {ip}: {e:#}"),
                }
            }
        }
    }
}

// ---------------------------------------------------------------- webhooks

pub fn webhook_body(f: HookFormat, n: &Notice) -> (Option<&'static str>, String) {
    let Notice::Incident {
        id,
        rule_id,
        title,
        severity,
        entity,
        summary,
        mitre,
        ..
    } = n
    else {
        return (None, String::new());
    };
    let host = vigil_core::hostname();
    let head = format!("[{}] {rule_id} {title}", severity.as_str().to_uppercase());
    let text = format!("{head}\nhost: {host}\nentity: {entity}\n{summary}\nincident #{id} · http://127.0.0.1:47190/#incident/{id}");
    match f {
        HookFormat::Ntfy => (Some("text/plain"), text),
        HookFormat::Slack => (Some("application/json"), json!({ "text": text }).to_string()),
        HookFormat::Discord => {
            let color = match severity {
                Severity::Critical => 0xE5_3935,
                Severity::High => 0xF4_6F7A,
                Severity::Medium => 0xE0_B060,
                _ => 0x5F_B4B0,
            };
            let body = json!({ "username": "Vigil Sentinel", "embeds": [{
                "title": head, "description": vigil_core::event::truncate(summary, 1800), "color": color,
                "fields": [{ "name": "host", "value": host, "inline": true }, { "name": "entity", "value": vigil_core::event::truncate(entity, 200), "inline": true },
                           { "name": "MITRE", "value": if mitre.is_empty() { "-".into() } else { mitre.join(", ") }, "inline": true }],
                "footer": { "text": format!("incident #{id}") } }] });
            (Some("application/json"), body.to_string())
        }
        HookFormat::Json => (
            Some("application/json"),
            json!({ "source": "vigil-sentinel", "host": host, "incident": id, "rule": rule_id, "title": title, "severity": severity, "entity": entity, "summary": summary, "mitre": mitre }).to_string(),
        ),
    }
}

fn post_webhook(agent: &ureq::Agent, w: &Webhook, n: &Notice) -> Result<()> {
    let (ctype, body) = webhook_body(w.format, n);
    let mut req = agent.post(&w.url);
    if let Some(c) = ctype {
        req = req.header("Content-Type", c);
    }
    if w.format == HookFormat::Ntfy {
        if let Notice::Incident {
            severity,
            rule_id,
            title,
            ..
        } = n
        {
            let prio = match severity {
                Severity::Critical => "5",
                Severity::High => "4",
                Severity::Medium => "3",
                _ => "2",
            };
            req = req
                .header("Title", format!("Vigil: {rule_id} {title}"))
                .header("Priority", prio)
                .header("Tags", "shield");
        }
    }
    for (k, v) in &w.headers {
        req = req.header(k, v);
    }
    req.send(body.as_bytes())
        .with_context(|| format!("POST {}", w.url))?;
    Ok(())
}

// ---------------------------------------------------------------- syslog

fn parse_target(t: &str) -> Result<(bool, String)> {
    if let Some(a) = t.strip_prefix("udp://") {
        Ok((false, a.to_string()))
    } else if let Some(a) = t.strip_prefix("tcp://") {
        Ok((true, a.to_string()))
    } else {
        bail!("syslog target must start with udp:// or tcp:// (got '{t}')")
    }
}

struct SyslogSink {
    cfg: Syslog,
    udp: Option<UdpSocket>,
    tcp: Option<TcpStream>,
}

fn pri(sev: Severity) -> u8 {
    // facility local4 (20) * 8 + syslog severity
    let s = match sev {
        Severity::Critical => 2,
        Severity::High => 3,
        Severity::Medium => 4,
        Severity::Low => 5,
        Severity::Info => 6,
    };
    20 * 8 + s
}

fn cef_esc(s: &str, header: bool) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '|' if header => o.push_str("\\|"),
            '=' if !header => o.push_str("\\="),
            '\n' | '\r' => o.push(' '),
            c => o.push(c),
        }
    }
    o
}

fn sd_esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace(']', "\\]")
        .replace('\n', " ")
}

pub fn syslog_line(f: SyslogFormat, n: &Notice) -> String {
    let host = vigil_core::hostname();
    let now = chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, false);
    let (sev, sig, name, kv): (Severity, String, String, Vec<(&str, String)>) = match n {
        Notice::Incident {
            id,
            rule_id,
            title,
            severity,
            entity,
            summary,
            mitre,
            ..
        } => (
            *severity,
            rule_id.clone(),
            title.clone(),
            vec![
                ("incident", id.to_string()),
                ("entity", entity.clone()),
                ("mitre", mitre.join(",")),
                ("msg", summary.clone()),
            ],
        ),
        Notice::Record(r) => {
            let mut kv = vec![
                ("source", r.source.clone()),
                ("kind", r.kind.clone()),
                ("msg", r.summary.clone()),
            ];
            for (k, v) in [
                ("src", &r.src_ip),
                ("dst", &r.dst_ip),
                ("comm", &r.comm),
                ("path", &r.path),
            ] {
                if let Some(v) = v {
                    kv.push((k, v.clone()));
                }
            }
            if let Some(p) = r.pid {
                kv.push(("pid", p.to_string()));
            }
            (
                r.severity,
                r.rule_ids
                    .first()
                    .cloned()
                    .unwrap_or_else(|| r.kind.clone()),
                r.title.clone(),
                kv,
            )
        }
    };
    match f {
        SyslogFormat::Rfc5424 => {
            let sd: String = kv
                .iter()
                .map(|(k, v)| format!(" {k}=\"{}\"", sd_esc(&vigil_core::event::truncate(v, 1000))))
                .collect();
            format!("<{}>1 {now} {host} vigil-sentinel - {sig} [vigil@32473 severity=\"{}\"{sd}] {name}", pri(sev), sev.as_str())
        }
        SyslogFormat::Cef => {
            let cef_sev = match sev {
                Severity::Critical => 10,
                Severity::High => 8,
                Severity::Medium => 5,
                Severity::Low => 3,
                Severity::Info => 1,
            };
            let ext: Vec<String> = kv
                .iter()
                .map(|(k, v)| {
                    let key = match *k {
                        "src" => "src",
                        "dst" => "dst",
                        "msg" => "msg",
                        "pid" => "spid",
                        "comm" => "sproc",
                        "path" => "filePath",
                        "entity" => "cs1",
                        "mitre" => "cs2",
                        "incident" => "cn1",
                        other => other,
                    };
                    format!(
                        "{key}={}",
                        cef_esc(&vigil_core::event::truncate(v, 1000), false)
                    )
                })
                .collect();
            format!(
                "<{}>{} {host} CEF:0|Vigil|Sentinel|{}|{}|{}|{cef_sev}|dvchost={host} {}",
                pri(sev),
                chrono::Local::now().format("%b %e %H:%M:%S"),
                env!("CARGO_PKG_VERSION"),
                cef_esc(&sig, true),
                cef_esc(&name, true),
                ext.join(" ")
            )
        }
    }
}

impl SyslogSink {
    fn new(cfg: Syslog) -> Self {
        SyslogSink {
            cfg,
            udp: None,
            tcp: None,
        }
    }
    fn send(&mut self, n: &Notice) -> Result<()> {
        let line = syslog_line(self.cfg.format, n);
        let (tcp, addr) = parse_target(&self.cfg.target)?;
        if tcp {
            if self.tcp.is_none() {
                let s = TcpStream::connect(&addr).with_context(|| format!("connect {addr}"))?;
                s.set_write_timeout(Some(Duration::from_secs(5)))?;
                self.tcp = Some(s);
            }
            // RFC 6587 octet counting.
            let framed = format!("{} {line}", line.len());
            if let Err(e) = self.tcp.as_mut().unwrap().write_all(framed.as_bytes()) {
                self.tcp = None;
                return Err(e.into());
            }
        } else {
            if self.udp.is_none() {
                let bind = if addr.starts_with('[') {
                    "[::]:0"
                } else {
                    "0.0.0.0:0"
                };
                self.udp = Some(UdpSocket::bind(bind)?);
            }
            let b = line.as_bytes();
            self.udp
                .as_ref()
                .unwrap()
                .send_to(&b[..b.len().min(8192)], &addr)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- crowdsec

#[derive(Debug, PartialEq)]
pub enum Ban {
    Done,
    DryRun,
    Skipped(String),
}

pub fn crowdsec_ban(cs: &CrowdSec, ip: &str, reason: &str) -> Result<Ban> {
    let Ok(addr) = ip.parse::<IpAddr>() else {
        return Ok(Ban::Skipped("not an IP address".into()));
    };
    let addr = vigil_core::net::unmap(addr);
    if vigil_core::net::is_private(addr) || addr.is_unspecified() || addr.is_multicast() {
        return Ok(Ban::Skipped("private/local address".into()));
    }
    for a in &cs.allowlist {
        if a.parse::<Cidr>().is_ok_and(|c| c.contains(addr)) {
            return Ok(Ban::Skipped(format!("allow-listed by {a}")));
        }
    }
    if cs.dry_run {
        tracing::info!(
            "crowdsec (dry-run): would ban {addr} for {} — {reason}",
            cs.duration
        );
        return Ok(Ban::DryRun);
    }
    let out = Command::new(&cs.command[0])
        .args(&cs.command[1..])
        .args([
            "--ip",
            &addr.to_string(),
            "--duration",
            &cs.duration,
            "--reason",
            reason,
        ])
        .output()
        .with_context(|| format!("running {}", cs.command[0]))?;
    if !out.status.success() {
        bail!(
            "{}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(Ban::Done)
}

/// Remote IPs an incident is about: `src_ip=` in the entity, else evidence records' public addresses.
pub fn incident_ips(entity: &str, evidence: &[Record]) -> Vec<String> {
    let mut out: Vec<String> = entity
        .split(',')
        .filter_map(|kv| kv.split_once('='))
        .filter(|(k, _)| matches!(*k, "src_ip" | "dst_ip" | "ip"))
        .map(|(_, v)| v.to_string())
        .collect();
    if out.is_empty() {
        for r in evidence {
            for ip in [&r.src_ip, &r.dst_ip].into_iter().flatten() {
                if ip
                    .parse::<IpAddr>()
                    .is_ok_and(|a| !vigil_core::net::is_private(vigil_core::net::unmap(a)))
                    && !out.contains(ip)
                {
                    out.push(ip.clone());
                }
            }
        }
    }
    out.truncate(16);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read};

    fn inc() -> Notice {
        Notice::Incident {
            id: 7,
            rule_id: "VS-1004".into(),
            title: "Inbound port scan".into(),
            severity: Severity::High,
            entity: "src_ip=203.0.113.9".into(),
            summary: "17 distinct ports in 60s | from \"x\"".into(),
            mitre: vec!["T1046".into()],
            ips: vec!["203.0.113.9".into()],
        }
    }

    #[test]
    fn bodies() {
        let (_, d) = webhook_body(HookFormat::Discord, &inc());
        let v: serde_json::Value = serde_json::from_str(&d).unwrap();
        assert_eq!(v["embeds"][0]["fields"][2]["value"], "T1046");
        let (_, s) = webhook_body(HookFormat::Slack, &inc());
        assert!(
            serde_json::from_str::<serde_json::Value>(&s).unwrap()["text"]
                .as_str()
                .unwrap()
                .contains("[HIGH] VS-1004")
        );
        let (_, j) = webhook_body(HookFormat::Json, &inc());
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&j).unwrap()["incident"],
            7
        );
    }

    #[test]
    fn syslog_formats() {
        let l = syslog_line(SyslogFormat::Rfc5424, &inc());
        assert!(l.starts_with("<163>1 "), "{l}");
        assert!(
            l.contains("msg=\"17 distinct ports in 60s | from \\\"x\\\"\""),
            "{l}"
        );
        let c = syslog_line(SyslogFormat::Cef, &inc());
        assert!(c.contains("CEF:0|Vigil|Sentinel|"), "{c}");
        assert!(c.contains("|VS-1004|Inbound port scan|8|"), "{c}");
        assert!(c.contains("cs1=src_ip\\=203.0.113.9"), "{c}");
        assert!(c.contains("cs2=T1046"));
    }

    #[test]
    fn crowdsec_safety_and_command() {
        let d = tempfile::tempdir().unwrap();
        let out = d.path().join("argv");
        let mut cs = CrowdSec {
            enabled: true,
            ..Default::default()
        };
        assert_eq!(
            crowdsec_ban(&cs, "192.168.1.9", "r").unwrap(),
            Ban::Skipped("private/local address".into())
        );
        assert_eq!(
            crowdsec_ban(&cs, "100.101.1.1", "r").unwrap(),
            Ban::Skipped("private/local address".into())
        );
        assert_eq!(crowdsec_ban(&cs, "203.0.113.9", "r").unwrap(), Ban::DryRun);
        cs.allowlist = vec!["203.0.113.0/24".into()];
        assert!(matches!(
            crowdsec_ban(&cs, "203.0.113.9", "r").unwrap(),
            Ban::Skipped(_)
        ));
        cs.allowlist.clear();
        cs.dry_run = false;
        cs.command = vec![
            "sh".into(),
            "-c".into(),
            format!("echo \"$@\" > {}", out.display()),
            "sh".into(),
        ];
        assert_eq!(
            crowdsec_ban(&cs, "203.0.113.9", "vigil VS-1004").unwrap(),
            Ban::Done
        );
        assert_eq!(
            std::fs::read_to_string(&out).unwrap().trim(),
            "--ip 203.0.113.9 --duration 4h --reason vigil VS-1004"
        );
        assert_eq!(
            incident_ips("src_ip=198.51.100.4", &[]),
            vec!["198.51.100.4"]
        );
    }

    #[test]
    fn dispatcher_end_to_end() {
        // webhook receiver
        let http = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let hook_url = format!("http://{}/topic", http.local_addr().unwrap());
        let srv = std::thread::spawn(move || {
            let (s, _) = http.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut head = String::new();
            let mut len = 0;
            loop {
                let mut l = String::new();
                r.read_line(&mut l).unwrap();
                if let Some(v) = l.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
                head.push_str(&l);
                if l == "\r\n" {
                    break;
                }
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body).unwrap();
            let mut w = s;
            w.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                .unwrap();
            (head, String::from_utf8(body).unwrap())
        });
        // syslog receiver
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let cfg = IntegrationsConfig {
            webhooks: vec![Webhook {
                name: "t".into(),
                url: hook_url,
                format: HookFormat::Ntfy,
                min_severity: Severity::Medium,
                rules: vec![],
                headers: Default::default(),
                enabled: true,
            }],
            syslog: Some(Syslog {
                target: format!("udp://{}", udp.local_addr().unwrap()),
                format: SyslogFormat::Rfc5424,
                records_min_severity: Severity::High,
                enabled: true,
            }),
            crowdsec: CrowdSec {
                enabled: true,
                ..Default::default()
            },
        };
        cfg.validate().unwrap();
        let d = Dispatcher::start(cfg);
        d.send(inc());
        let mut buf = [0u8; 4096];
        let n = udp.recv(&mut buf).unwrap();
        assert!(std::str::from_utf8(&buf[..n]).unwrap().contains("VS-1004"));
        let (head, body) = srv.join().unwrap();
        assert!(
            head.to_ascii_lowercase().contains("title: vigil: vs-1004"),
            "{head}"
        );
        assert!(body.contains("entity: src_ip=203.0.113.9"));
        std::thread::sleep(Duration::from_millis(100));
        let st = d.stats.lock().unwrap().clone();
        assert_eq!(
            (st.webhook_sent, st.syslog_sent, st.crowdsec_dry_run),
            (1, 1, 1)
        );
    }
}

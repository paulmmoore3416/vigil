//! Tails every configured source, normalizes, stores, enriches network alerts
//! with process attribution, runs correlation and raises incidents.

use crate::config::{Format, SentinelConfig, Source};
use crate::correlate::{Engine, Hit};
use crate::record::{self, Record};
use crate::store::Store;
use anyhow::Result;
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};
use vigil_core::output::{AlertSink, Tail};

/// How long a vigil-mon connection stays joinable with network alerts.
const TUPLE_TTL_MS: i64 = 30 * 60 * 1000;
/// How long an unattributed network alert waits for its connection to show up.
const PENDING_TTL: Duration = Duration::from_secs(120);

#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct IngestStats {
    pub ingested: HashMap<String, u64>,
    pub parse_errors: u64,
    pub enriched: u64,
    pub incidents_created: u64,
    pub incidents_updated: u64,
}

pub struct Ingestor {
    pub store: Store,
    pub engine: Engine,
    cfg: SentinelConfig,
    tails: Vec<(Source, Tail)>,
    tuples: HashMap<String, Record>,
    pending: VecDeque<(i64, String, Instant)>,
    alerts: Option<AlertSink>,
    dispatcher: Option<crate::integrations::Dispatcher>,
    pub stats: IngestStats,
    last_prune: Instant,
}

pub fn parse(format: Format, line: &str) -> Option<Record> {
    match format {
        Format::Vigil => record::from_vigil(line),
        Format::Netguard => record::from_netguard(line),
        Format::Eve => record::from_eve(line),
    }
}

impl Ingestor {
    pub fn new(
        cfg: SentinelConfig,
        store: Store,
        engine: Engine,
        with_alerts: bool,
    ) -> Result<Self> {
        let mut tails = Vec::new();
        for s in cfg.sources.iter().filter(|s| s.enabled) {
            let key = s.path.display().to_string();
            let t = match store.cursor(&key)? {
                Some((ino, pos)) => Tail::at(&s.path, ino, pos),
                None => Tail::new(&s.path, !s.from_start),
            };
            tails.push((s.clone(), t));
        }
        let alerts = if with_alerts {
            AlertSink::open(&cfg.alerts, "vigil-sentinel", Duration::from_secs(3600)).ok()
        } else {
            None
        };
        Ok(Ingestor {
            store,
            engine,
            cfg,
            tails,
            tuples: HashMap::new(),
            pending: VecDeque::new(),
            alerts,
            dispatcher: None,
            stats: IngestStats::default(),
            last_prune: Instant::now() - Duration::from_secs(86_400),
        })
    }

    pub fn set_dispatcher(&mut self, d: crate::integrations::Dispatcher) {
        self.dispatcher = Some(d);
    }

    /// Process one record: store → enrich → correlate.
    pub fn ingest(&mut self, mut r: Record) -> Result<Vec<Hit>> {
        if self.cfg.store_exclude_kinds.contains(&r.kind) {
            return Ok(Vec::new());
        }
        self.store.insert(&mut r)?;
        *self.stats.ingested.entry(r.source.clone()).or_default() += 1;
        if r.kind == "net_connect" && r.pid.is_some() {
            if let Some(k) = r.tuple_key() {
                if self.tuples.len() > 200_000 {
                    let cutoff = r.ts - TUPLE_TTL_MS;
                    self.tuples.retain(|_, v| v.ts >= cutoff);
                }
                self.tuples.insert(k, r.clone());
            }
        } else if r.kind == "alert" && r.pid.is_none() {
            if let Some(k) = r.tuple_key() {
                if let Some(src) = self.tuples.get(&k) {
                    self.store.enrich(r.id, src)?;
                    self.stats.enriched += 1;
                    if let Some(updated) = self.store.get(r.id)? {
                        r = updated;
                    }
                } else {
                    self.pending.push_back((r.id, k, Instant::now()));
                }
            }
        }
        if let Some(d) = &self.dispatcher {
            if r.source != "vigil-sentinel" {
                d.send(crate::integrations::Notice::Record(Box::new(r.clone())));
            }
        }
        let hits = self.engine.feed(&r);
        for h in &hits {
            self.raise(h)?;
        }
        Ok(hits)
    }

    fn raise(&mut self, h: &Hit) -> Result<()> {
        let (id, created) = self.store.upsert_incident(
            &h.rule_id,
            &h.title,
            h.severity,
            &h.entity,
            h.ts,
            &h.summary,
            &h.mitre,
            &h.evidence,
            h.suppress_ms,
        )?;
        if created {
            self.stats.incidents_created += 1;
            if h.notify && h.severity >= self.cfg.alert_min_severity {
                if let Some(a) = self.alerts.as_mut() {
                    let detail = format!(
                        "incident #{id} [{}] {}",
                        h.entity,
                        vigil_core::event::truncate(&h.summary, 300)
                    );
                    let _ = a.emit(h.severity, &format!("{} {}", h.rule_id, h.title), &detail);
                }
            }
            if let Some(d) = &self.dispatcher {
                let evidence = self.store.get_many(&h.evidence).unwrap_or_default();
                d.send(crate::integrations::Notice::Incident {
                    id,
                    rule_id: h.rule_id.clone(),
                    title: h.title.clone(),
                    severity: h.severity,
                    entity: h.entity.clone(),
                    summary: h.summary.clone(),
                    mitre: h.mitre.clone(),
                    ips: crate::integrations::incident_ips(&h.entity, &evidence),
                });
            }
        } else {
            self.stats.incidents_updated += 1;
        }
        Ok(())
    }

    fn retry_pending(&mut self) -> Result<()> {
        let mut keep = VecDeque::new();
        while let Some((id, k, at)) = self.pending.pop_front() {
            if let Some(src) = self.tuples.get(&k) {
                self.store.enrich(id, src)?;
                self.stats.enriched += 1;
            } else if at.elapsed() < PENDING_TTL {
                keep.push_back((id, k, at));
            }
        }
        self.pending = keep;
        Ok(())
    }

    /// One pass over all sources. Returns number of lines handled.
    pub fn step(&mut self, max_per_source: usize) -> Result<usize> {
        let mut total = 0;
        for i in 0..self.tails.len() {
            let lines = self.tails[i].1.lines(max_per_source);
            if lines.is_empty() {
                continue;
            }
            let fmt = self.tails[i].0.format;
            self.store.conn.execute_batch("BEGIN")?;
            for l in &lines {
                match parse(fmt, l) {
                    Some(r) => {
                        if let Err(e) = self.ingest(r) {
                            tracing::warn!("ingest: {e:#}");
                        }
                    }
                    None => {
                        if fmt != Format::Eve && fmt != Format::Netguard {
                            self.stats.parse_errors += 1;
                        }
                    }
                }
            }
            let (ino, pos) = self.tails[i].1.cursor();
            let key = self.tails[i].0.path.display().to_string();
            self.store.set_cursor(&key, ino, pos)?;
            self.store.conn.execute_batch("COMMIT")?;
            total += lines.len();
        }
        self.retry_pending()?;
        if self.last_prune.elapsed() > Duration::from_secs(6 * 3600) {
            self.last_prune = Instant::now();
            let n = self.store.prune(self.cfg.retention_days)?;
            if n > 0 {
                tracing::info!(
                    "pruned {n} records older than {} days",
                    self.cfg.retention_days
                );
            }
        }
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use vigil_core::event::{Event, EventKind, NetInfo, ProcessInfo};

    #[test]
    fn end_to_end_enrichment_and_incident() {
        let d = tempfile::tempdir().unwrap();
        let ev_path = d.path().join("events.jsonl");
        let ng_path = d.path().join("alerts.log");
        let mut cfg = SentinelConfig {
            alerts: d.path().join("out-alerts.jsonl"),
            ..Default::default()
        };
        cfg.sources = vec![
            Source {
                name: "mon".into(),
                format: Format::Vigil,
                path: ev_path.clone(),
                from_start: true,
                enabled: true,
            },
            Source {
                name: "ng".into(),
                format: Format::Netguard,
                path: ng_path.clone(),
                from_start: true,
                enabled: true,
            },
        ];
        let engine = Engine::from_toml(
            r#"
[[correlation]]
id = "VS-T"
title = "IDS alert on a process-attributed connection"
type = "single"
severity = "high"
[correlation.match]
"source" = { any = ["suricata"] }
"comm" = { exists = true }
"#,
        )
        .unwrap();
        let store = Store::open(&d.path().join("s.db")).unwrap();
        let mut ing = Ingestor::new(cfg.clone(), store, engine, true).unwrap();

        let mut e = Event::new("vigil-mon", EventKind::NetConnect);
        e.process = Some(ProcessInfo {
            pid: 77,
            comm: "curl".into(),
            exe: "/usr/bin/curl".into(),
            ..Default::default()
        });
        e.net = Some(NetInfo {
            proto: "tcp".into(),
            src_ip: "192.168.1.20".into(),
            src_port: 40000,
            dst_ip: "203.0.113.5".into(),
            dst_port: 80,
            direction: "outbound".into(),
            inode: None,
        });
        // The IDS alert arrives FIRST, the connection event later: pending retry must join them.
        writeln!(std::fs::File::create(&ng_path).unwrap(), r#"{{"ts": "2026-12-18T19:09:22-0600", "sev": "medium", "source": "suricata", "title": "ET MALWARE test", "detail": "203.0.113.5:80 -> 192.168.1.20:40000 TCP on eth0 [x]"}}"#).unwrap();
        assert_eq!(ing.step(100).unwrap(), 1);
        assert_eq!(ing.stats.enriched, 0);
        writeln!(
            std::fs::File::create(&ev_path).unwrap(),
            "{}",
            serde_json::to_string(&e).unwrap()
        )
        .unwrap();
        ing.step(100).unwrap();
        assert_eq!(ing.stats.enriched, 1);
        let alert = &ing.store.search("source:suricata", 1, 0).unwrap()[0];
        assert_eq!(alert.comm.as_deref(), Some("curl"));

        // Now the reverse order, which also fires the correlation immediately.
        let mut e2 = e.clone();
        e2.net.as_mut().unwrap().src_port = 40001;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&ev_path)
            .unwrap();
        writeln!(f, "{}", serde_json::to_string(&e2).unwrap()).unwrap();
        ing.step(100).unwrap();
        let mut g = std::fs::OpenOptions::new()
            .append(true)
            .open(&ng_path)
            .unwrap();
        writeln!(g, r#"{{"ts": "2026-12-18T19:09:25-0600", "sev": "medium", "source": "suricata", "title": "ET MALWARE test", "detail": "192.168.1.20:40001 -> 203.0.113.5:80 TCP on eth0 [x]"}}"#).unwrap();
        ing.step(100).unwrap();
        assert_eq!(ing.stats.enriched, 2);
        assert_eq!(ing.stats.incidents_created, 1);
        let out = std::fs::read_to_string(&cfg.alerts).unwrap();
        assert!(out.contains("VS-T") && out.contains("vigil-sentinel"));

        // Cursors persist: a new ingestor does not re-read.
        let store2 = Store::open(&d.path().join("s.db")).unwrap();
        let mut ing2 = Ingestor::new(cfg, store2, Engine::default(), false).unwrap();
        assert_eq!(ing2.step(100).unwrap(), 0);
    }
}

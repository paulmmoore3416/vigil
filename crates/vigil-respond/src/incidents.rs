//! Read-only view of Sentinel's database. Incidents are read from the
//! root-owned file rather than over HTTP: any local user could impersonate a
//! loopback port and feed the playbooks fake incidents.

use anyhow::Result;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use std::path::Path;
use vigil_core::Severity;

#[derive(Debug, Clone, Default)]
pub struct Evidence {
    pub source: String,
    pub pid: Option<i32>,
    pub start_ticks: Option<u64>,
    pub exe: Option<String>,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Incident {
    pub id: i64,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub first_ts: i64,
    pub last_ts: i64,
    pub evidence: Vec<Evidence>,
}

pub struct Reader(Connection);

impl Reader {
    pub fn open(path: &Path) -> Result<Self> {
        let c = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        c.busy_timeout(std::time::Duration::from_secs(2))?;
        Ok(Reader(c))
    }

    pub fn max_id(&self) -> Result<i64> {
        Ok(self
            .0
            .query_row("SELECT COALESCE(MAX(id), 0) FROM incidents", [], |r| {
                r.get(0)
            })?)
    }

    pub fn first_ts(&self, id: i64) -> Result<Option<i64>> {
        Ok(self
            .0
            .query_row("SELECT first_ts FROM incidents WHERE id=?", [id], |r| {
                r.get(0)
            })
            .optional()?)
    }

    pub fn after(&self, id: i64) -> Result<Vec<Incident>> {
        let mut st = self.0.prepare(
            "SELECT id, rule_id, title, severity, first_ts, last_ts, evidence
             FROM incidents WHERE id > ? ORDER BY id LIMIT 200",
        )?;
        let rows = st
            .query_map([id], |r| {
                Ok((
                    Incident {
                        id: r.get(0)?,
                        rule_id: r.get(1)?,
                        title: r.get(2)?,
                        severity: match r.get::<_, i64>(3)? {
                            4.. => Severity::Critical,
                            3 => Severity::High,
                            2 => Severity::Medium,
                            1 => Severity::Low,
                            _ => Severity::Info,
                        },
                        first_ts: r.get(4)?,
                        last_ts: r.get(5)?,
                        evidence: vec![],
                    },
                    r.get::<_, String>(6)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut ev = self
            .0
            .prepare("SELECT source, pid, exe, src_ip, dst_ip, raw FROM records WHERE id=?")?;
        let mut out = Vec::new();
        for (mut i, ids) in rows {
            for rid in serde_json::from_str::<Vec<i64>>(&ids).unwrap_or_default() {
                let e = ev
                    .query_row([rid], |r| {
                        let raw: Option<String> = r.get(5)?;
                        let raw: serde_json::Value = raw
                            .and_then(|s| serde_json::from_str(&s).ok())
                            .unwrap_or_default();
                        Ok(Evidence {
                            source: r.get(0)?,
                            pid: r.get(1)?,
                            start_ticks: raw["process"]["start_ticks"].as_u64(),
                            exe: r.get(2)?,
                            src_ip: r.get(3)?,
                            dst_ip: r.get(4)?,
                        })
                    })
                    .optional()?;
                i.evidence.extend(e);
            }
            out.push(i);
        }
        Ok(out)
    }
}

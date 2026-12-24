//! SQLite storage: records, incidents, tail cursors, plus the search query
//! language used by the CLI and web console.
//!
//! Query language (whitespace-separated terms, all ANDed):
//!
//! | Term                 | Meaning                                              |
//! |----------------------|------------------------------------------------------|
//! | `word`               | summary contains *word* (case-insensitive)           |
//! | `"two words"`        | summary contains the phrase                          |
//! | `field:value`        | field equals value; `*` is a wildcard                |
//! | `-field:value`       | negation                                             |
//! | `field>=N` `>` `<=` `<` | numeric compare (severity accepts names)          |
//! | `since:30m` `since:24h` `since:7d` | only recent records                    |
//! | `ip:X` / `port:N`    | either side of a connection                          |
//! | `rule:VM-1001` `mitre:T1059` | substring of the rule / technique lists      |

use crate::record::Record;
use anyhow::{bail, Context, Result};
use rusqlite::{params, params_from_iter, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;
use vigil_core::Severity;

pub const SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
CREATE TABLE IF NOT EXISTS records (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  source TEXT NOT NULL,
  kind TEXT NOT NULL,
  severity INTEGER NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  host TEXT,
  pid INTEGER, ppid INTEGER, comm TEXT, exe TEXT, cmdline TEXT, user TEXT, parent_comm TEXT,
  proto TEXT, src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER, direction TEXT,
  path TEXT, domain TEXT, sha256 TEXT, verdict TEXT,
  rule_ids TEXT, mitre TEXT,
  raw TEXT
);
CREATE INDEX IF NOT EXISTS records_ts ON records(ts);
CREATE INDEX IF NOT EXISTS records_src_ts ON records(source, ts);
CREATE INDEX IF NOT EXISTS records_sev_ts ON records(severity, ts);
CREATE INDEX IF NOT EXISTS records_pid ON records(pid, ts);
CREATE INDEX IF NOT EXISTS records_dst ON records(dst_ip, dst_port);
CREATE INDEX IF NOT EXISTS records_srcip ON records(src_ip);
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY,
  rule_id TEXT NOT NULL,
  title TEXT NOT NULL,
  severity INTEGER NOT NULL,
  entity TEXT NOT NULL,
  first_ts INTEGER NOT NULL,
  last_ts INTEGER NOT NULL,
  count INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  summary TEXT NOT NULL,
  mitre TEXT,
  evidence TEXT NOT NULL,
  note TEXT
);
CREATE INDEX IF NOT EXISTS incidents_open ON incidents(status, last_ts);
CREATE TABLE IF NOT EXISTS cursors (path TEXT PRIMARY KEY, ino INTEGER, pos INTEGER);
"#;

pub fn sev_int(s: Severity) -> i64 {
    match s {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

pub fn int_sev(i: i64) -> Severity {
    match i {
        4.. => Severity::Critical,
        3 => Severity::High,
        2 => Severity::Medium,
        1 => Severity::Low,
        _ => Severity::Info,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Incident {
    pub id: i64,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub entity: String,
    pub first_ts: i64,
    pub last_ts: i64,
    pub count: i64,
    pub status: String,
    pub summary: String,
    pub mitre: Vec<String>,
    pub evidence: Vec<i64>,
    pub note: Option<String>,
}

pub struct Store {
    pub conn: Connection,
}

const COLS: &str = "id, ts, source, kind, severity, title, summary, host, pid, ppid, comm, exe, cmdline, user, parent_comm, proto, src_ip, src_port, dst_ip, dst_port, direction, path, domain, sha256, verdict, rule_ids, mitre, raw";

fn row_to_record(r: &rusqlite::Row) -> rusqlite::Result<Record> {
    let split = |s: Option<String>| {
        s.map(|s| {
            s.split(',')
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
    };
    Ok(Record {
        id: r.get(0)?,
        ts: r.get(1)?,
        source: r.get(2)?,
        kind: r.get(3)?,
        severity: int_sev(r.get(4)?),
        title: r.get(5)?,
        summary: r.get(6)?,
        host: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
        pid: r.get(8)?,
        ppid: r.get(9)?,
        comm: r.get(10)?,
        exe: r.get(11)?,
        cmdline: r.get(12)?,
        user: r.get(13)?,
        parent_comm: r.get(14)?,
        proto: r.get(15)?,
        src_ip: r.get(16)?,
        src_port: r.get(17)?,
        dst_ip: r.get(18)?,
        dst_port: r.get(19)?,
        direction: r.get(20)?,
        path: r.get(21)?,
        domain: r.get(22)?,
        sha256: r.get(23)?,
        verdict: r.get(24)?,
        rule_ids: split(r.get(25)?),
        mitre: split(r.get(26)?),
        raw: r
            .get::<_, Option<String>>(27)?
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default(),
    })
}

fn row_to_incident(r: &rusqlite::Row) -> rusqlite::Result<Incident> {
    let ev: String = r.get(11)?;
    Ok(Incident {
        id: r.get(0)?,
        rule_id: r.get(1)?,
        title: r.get(2)?,
        severity: int_sev(r.get(3)?),
        entity: r.get(4)?,
        first_ts: r.get(5)?,
        last_ts: r.get(6)?,
        count: r.get(7)?,
        status: r.get(8)?,
        summary: r.get(9)?,
        mitre: r
            .get::<_, Option<String>>(10)?
            .map(|s| {
                s.split(',')
                    .filter(|x| !x.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default(),
        evidence: serde_json::from_str(&ev).unwrap_or_default(),
        note: r.get(12)?,
    })
}

const ICOLS: &str = "id, rule_id, title, severity, entity, first_ts, last_ts, count, status, summary, mitre, evidence, note";

/// Fields searchable with `field:value`.
fn column(field: &str) -> Option<&'static str> {
    Some(match field {
        "source" => "source",
        "kind" => "kind",
        "severity" | "sev" => "severity",
        "title" => "title",
        "summary" => "summary",
        "host" => "host",
        "pid" => "pid",
        "ppid" => "ppid",
        "comm" | "process" => "comm",
        "exe" | "image" => "exe",
        "cmdline" | "cmd" => "cmdline",
        "user" => "user",
        "parent" | "parent_comm" => "parent_comm",
        "proto" => "proto",
        "src_ip" | "src" => "src_ip",
        "src_port" | "sport" => "src_port",
        "dst_ip" | "dst" => "dst_ip",
        "dst_port" | "dport" => "dst_port",
        "direction" | "dir" => "direction",
        "path" | "file" => "path",
        "domain" => "domain",
        "sha256" | "hash" => "sha256",
        "verdict" => "verdict",
        _ => return None,
    })
}

/// Split a query into terms, honouring double quotes.
fn tokenize(q: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in q.chars() {
        match c {
            '"' => quoted = !quoted,
            c if c.is_whitespace() && !quoted => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub fn parse_duration_ms(s: &str) -> Option<i64> {
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit())?);
    let n: i64 = num.parse().ok()?;
    Some(
        n * match unit {
            "s" => 1_000,
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            "w" => 604_800_000,
            _ => return None,
        },
    )
}

/// Compile a query to `(WHERE clause, params)`.
pub fn compile_query(q: &str, now_ms: i64) -> Result<(String, Vec<rusqlite::types::Value>)> {
    use rusqlite::types::Value as V;
    let mut clauses = Vec::new();
    let mut params: Vec<V> = Vec::new();
    for tok in tokenize(q) {
        let (neg, t) = match tok.strip_prefix('-') {
            Some(rest) if !rest.is_empty() => (true, rest.to_string()),
            _ => (false, tok.clone()),
        };
        let clause: String;
        if let Some(pos) = t.find(['<', '>']) {
            let field = &t[..pos];
            let (op, val) = if t[pos..].starts_with(">=") || t[pos..].starts_with("<=") {
                (&t[pos..pos + 2], &t[pos + 2..])
            } else {
                (&t[pos..pos + 1], &t[pos + 1..])
            };
            let col = column(field).with_context(|| format!("unknown field '{field}'"))?;
            let n: i64 = if col == "severity" {
                sev_int(val.parse::<Severity>().map_err(anyhow::Error::msg)?)
            } else {
                val.parse()
                    .with_context(|| format!("'{val}' is not a number"))?
            };
            clause = format!("{col} {op} ?");
            params.push(V::Integer(n));
        } else if let Some((field, val)) = t.split_once(':') {
            match field {
                "since" => {
                    let ms = parse_duration_ms(val)
                        .with_context(|| format!("bad duration '{val}' (use 30m, 24h, 7d)"))?;
                    clause = "ts >= ?".into();
                    params.push(V::Integer(now_ms - ms));
                }
                "ip" => {
                    clause = "(src_ip = ? OR dst_ip = ?)".into();
                    params.push(V::Text(val.into()));
                    params.push(V::Text(val.into()));
                }
                "port" => {
                    let n: i64 = val.parse().context("port must be a number")?;
                    clause = "(src_port = ? OR dst_port = ?)".into();
                    params.push(V::Integer(n));
                    params.push(V::Integer(n));
                }
                "rule" | "mitre" => {
                    let col = if field == "rule" { "rule_ids" } else { "mitre" };
                    clause = format!("{col} LIKE ?");
                    params.push(V::Text(format!("%{}%", val.replace('*', "%"))));
                }
                _ => {
                    let col = column(field).with_context(|| format!("unknown field '{field}'"))?;
                    if col == "severity" {
                        clause = "severity = ?".into();
                        params.push(V::Integer(sev_int(
                            val.parse::<Severity>().map_err(anyhow::Error::msg)?,
                        )));
                    } else if val.contains('*') {
                        clause = format!("{col} LIKE ? ESCAPE '\\'");
                        params.push(V::Text(
                            val.replace('%', "\\%")
                                .replace('_', "\\_")
                                .replace('*', "%"),
                        ));
                    } else if matches!(col, "pid" | "ppid" | "src_port" | "dst_port") {
                        clause = format!("{col} = ?");
                        params.push(V::Integer(
                            val.parse()
                                .with_context(|| format!("{field} must be a number"))?,
                        ));
                    } else {
                        clause = format!("{col} = ?");
                        params.push(V::Text(val.into()));
                    }
                }
            }
        } else {
            clause = "summary LIKE ?".into();
            params.push(V::Text(format!("%{t}%")));
        }
        clauses.push(if neg {
            format!("NOT ({clause})")
        } else {
            clause
        });
    }
    Ok((
        if clauses.is_empty() {
            "1=1".into()
        } else {
            clauses.join(" AND ")
        },
        params,
    ))
}

#[derive(Debug, Default, Serialize)]
pub struct Summary {
    pub total_records: i64,
    pub last_24h: i64,
    pub by_source: Vec<(String, i64)>,
    pub by_severity: Vec<(String, i64)>,
    /// (hour start ms, [info, low, medium, high, critical])
    pub timeline: Vec<(i64, [i64; 5])>,
    pub open_incidents: Vec<(String, i64)>,
    pub top_processes_net: Vec<(String, i64)>,
    pub top_remote_ips: Vec<(String, i64)>,
    pub guard_verdicts: Vec<(String, i64)>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d).ok();
        }
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(SCHEMA)?;
        Ok(Store { conn })
    }

    #[cfg(test)]
    pub fn memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA)?;
        Ok(Store { conn })
    }

    pub fn insert(&self, r: &mut Record) -> Result<i64> {
        self.conn.execute(
            &format!("INSERT INTO records ({}) VALUES (NULL,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", COLS),
            params![
                r.ts, r.source, r.kind, sev_int(r.severity), r.title, r.summary, r.host, r.pid, r.ppid, r.comm, r.exe, r.cmdline,
                r.user, r.parent_comm, r.proto, r.src_ip, r.src_port, r.dst_ip, r.dst_port, r.direction, r.path, r.domain,
                r.sha256, r.verdict, r.rule_ids.join(","), r.mitre.join(","), r.raw.to_string()
            ],
        )?;
        r.id = self.conn.last_insert_rowid();
        Ok(r.id)
    }

    /// Attach process attribution to an existing record (network alert enrichment).
    pub fn enrich(&self, id: i64, from: &Record) -> Result<()> {
        let suffix = format!(
            " [process: {} pid {}]",
            from.comm.clone().unwrap_or_default(),
            from.pid.unwrap_or(0)
        );
        self.conn.execute(
            "UPDATE records SET pid=?, comm=?, exe=?, user=?, cmdline=?, summary = summary || ? WHERE id=? AND pid IS NULL",
            params![from.pid, from.comm, from.exe, from.user, from.cmdline, suffix, id],
        )?;
        Ok(())
    }

    pub fn search(&self, q: &str, limit: i64, offset: i64) -> Result<Vec<Record>> {
        let (w, p) = compile_query(q, chrono::Local::now().timestamp_millis())?;
        let mut st = self.conn.prepare(&format!("SELECT {COLS} FROM records WHERE {w} ORDER BY ts DESC, id DESC LIMIT {limit} OFFSET {offset}"))?;
        let rows = st.query_map(params_from_iter(p), row_to_record)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn count(&self, q: &str) -> Result<i64> {
        let (w, p) = compile_query(q, chrono::Local::now().timestamp_millis())?;
        Ok(self.conn.query_row(
            &format!("SELECT COUNT(*) FROM records WHERE {w}"),
            params_from_iter(p),
            |r| r.get(0),
        )?)
    }

    pub fn get(&self, id: i64) -> Result<Option<Record>> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {COLS} FROM records WHERE id=?"),
                [id],
                row_to_record,
            )
            .optional()?)
    }

    pub fn get_many(&self, ids: &[i64]) -> Result<Vec<Record>> {
        let mut out = Vec::new();
        for id in ids {
            if let Some(r) = self.get(*id)? {
                out.push(r);
            }
        }
        out.sort_by_key(|r| r.ts);
        Ok(out)
    }

    /// Everything a pid did around `ts` (± window), oldest first.
    pub fn process_story(&self, pid: i64, ts: i64, window_ms: i64) -> Result<Vec<Record>> {
        let mut st = self.conn.prepare(&format!(
            "SELECT {COLS} FROM records WHERE (pid=?1 OR ppid=?1) AND ts BETWEEN ?2 AND ?3 ORDER BY ts, id LIMIT 2000"
        ))?;
        let rows = st.query_map(params![pid, ts - window_ms, ts + window_ms], row_to_record)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Create or extend an incident. Returns `(id, created)`.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_incident(
        &self,
        rule_id: &str,
        title: &str,
        severity: Severity,
        entity: &str,
        ts: i64,
        summary: &str,
        mitre: &[String],
        evidence: &[i64],
        suppress_ms: i64,
    ) -> Result<(i64, bool)> {
        let existing: Option<(i64, String, i64)> = self
            .conn
            .query_row(
                "SELECT id, evidence, count FROM incidents WHERE rule_id=? AND entity=? AND status != 'closed' AND last_ts >= ? ORDER BY last_ts DESC LIMIT 1",
                params![rule_id, entity, ts - suppress_ms],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((id, ev, count)) = existing {
            let mut all: Vec<i64> = serde_json::from_str(&ev).unwrap_or_default();
            for e in evidence {
                if !all.contains(e) && all.len() < 200 {
                    all.push(*e);
                }
            }
            self.conn.execute(
                "UPDATE incidents SET last_ts=MAX(last_ts, ?), count=?, evidence=?, summary=?, severity=MAX(severity, ?) WHERE id=?",
                params![ts, count + 1, serde_json::to_string(&all)?, summary, sev_int(severity), id],
            )?;
            return Ok((id, false));
        }
        self.conn.execute(
            &format!(
                "INSERT INTO incidents ({ICOLS}) VALUES (NULL,?,?,?,?,?,?,1,'open',?,?,?,NULL)"
            ),
            params![
                rule_id,
                title,
                sev_int(severity),
                entity,
                ts,
                ts,
                summary,
                mitre.join(","),
                serde_json::to_string(evidence)?
            ],
        )?;
        Ok((self.conn.last_insert_rowid(), true))
    }

    pub fn incidents(&self, status: Option<&str>, limit: i64) -> Result<Vec<Incident>> {
        let (w, p): (&str, Vec<String>) = match status {
            Some("all") | None => ("1=1", vec![]),
            Some(s) => ("status = ?", vec![s.to_string()]),
        };
        let mut st = self.conn.prepare(&format!("SELECT {ICOLS} FROM incidents WHERE {w} ORDER BY status='open' DESC, severity DESC, last_ts DESC LIMIT {limit}"))?;
        let rows = st.query_map(params_from_iter(p), row_to_incident)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn incident(&self, id: i64) -> Result<Option<Incident>> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {ICOLS} FROM incidents WHERE id=?"),
                [id],
                row_to_incident,
            )
            .optional()?)
    }

    pub fn set_incident_status(&self, id: i64, status: &str, note: Option<&str>) -> Result<()> {
        if !matches!(status, "open" | "acknowledged" | "closed") {
            bail!("status must be open, acknowledged or closed");
        }
        let n = self.conn.execute(
            "UPDATE incidents SET status=?, note=COALESCE(?, note) WHERE id=?",
            params![status, note, id],
        )?;
        if n == 0 {
            bail!("no incident {id}");
        }
        Ok(())
    }

    /// Changes whenever records or incidents do; cheap enough to poll.
    pub fn version(&self) -> Result<String> {
        Ok(self.conn.query_row(
            "SELECT (SELECT COALESCE(MAX(id), 0) FROM records) || '.' ||
                    (SELECT COUNT(*) || '.' || COALESCE(SUM(count), 0) || '.' || COALESCE(SUM(length(status) + COALESCE(length(note), 0)), 0) FROM incidents)",
            [],
            |r| r.get(0),
        )?)
    }

    pub fn cursor(&self, path: &str) -> Result<Option<(u64, u64)>> {
        Ok(self
            .conn
            .query_row("SELECT ino, pos FROM cursors WHERE path=?", [path], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64))
            })
            .optional()?)
    }

    pub fn set_cursor(&self, path: &str, ino: u64, pos: u64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO cursors(path, ino, pos) VALUES(?,?,?) ON CONFLICT(path) DO UPDATE SET ino=excluded.ino, pos=excluded.pos",
            params![path, ino as i64, pos as i64],
        )?;
        Ok(())
    }

    /// Delete records older than `days`. Returns rows removed.
    pub fn prune(&self, days: i64) -> Result<usize> {
        let cutoff = chrono::Local::now().timestamp_millis() - days * 86_400_000;
        Ok(self
            .conn
            .execute("DELETE FROM records WHERE ts < ?", [cutoff])?)
    }

    pub fn summary(&self) -> Result<Summary> {
        let now = chrono::Local::now().timestamp_millis();
        let day = now - 86_400_000;
        let pairs = |sql: &str, p: &[&dyn rusqlite::ToSql]| -> Result<Vec<(String, i64)>> {
            let mut st = self.conn.prepare(sql)?;
            let rows = st.query_map(p, |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?.unwrap_or_else(|| "?".into()),
                    r.get::<_, i64>(1)?,
                ))
            })?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        };
        let mut s = Summary {
            total_records: self.conn.query_row("SELECT COUNT(*) FROM records", [], |r| r.get(0))?,
            last_24h: self.conn.query_row("SELECT COUNT(*) FROM records WHERE ts >= ?", [day], |r| r.get(0))?,
            by_source: pairs("SELECT source, COUNT(*) FROM records WHERE ts >= ? GROUP BY source ORDER BY 2 DESC", &[&day])?,
            open_incidents: Vec::new(),
            top_processes_net: pairs(
                "SELECT comm, COUNT(*) FROM records WHERE ts >= ? AND kind='net_connect' AND comm IS NOT NULL GROUP BY comm ORDER BY 2 DESC LIMIT 10",
                &[&day],
            )?,
            top_remote_ips: pairs(
                "SELECT dst_ip, COUNT(*) FROM records WHERE ts >= ? AND kind='net_connect' AND direction='outbound' GROUP BY dst_ip ORDER BY 2 DESC LIMIT 10",
                &[&day],
            )?,
            guard_verdicts: pairs("SELECT verdict, COUNT(*) FROM records WHERE ts >= ? AND verdict IS NOT NULL GROUP BY verdict", &[&day])?,
            ..Default::default()
        };
        let mut st = self.conn.prepare("SELECT severity, COUNT(*) FROM records WHERE ts >= ? GROUP BY severity ORDER BY 1 DESC")?;
        s.by_severity = st
            .query_map([day], |r| Ok((int_sev(r.get(0)?).to_string(), r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut st = self.conn.prepare("SELECT severity, COUNT(*) FROM incidents WHERE status='open' GROUP BY severity ORDER BY 1 DESC")?;
        s.open_incidents = st
            .query_map([], |r| Ok((int_sev(r.get(0)?).to_string(), r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let hour0 = (day / 3_600_000) * 3_600_000;
        let mut buckets: Vec<(i64, [i64; 5])> =
            (0..25).map(|i| (hour0 + i * 3_600_000, [0; 5])).collect();
        let mut st = self.conn.prepare("SELECT (ts / 3600000) * 3600000 AS h, severity, COUNT(*) FROM records WHERE ts >= ? GROUP BY h, severity")?;
        let rows = st.query_map([hour0], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        for row in rows {
            let (h, sev, n) = row?;
            if let Some(b) = buckets.iter_mut().find(|b| b.0 == h) {
                b.1[sev.clamp(0, 4) as usize] += n;
            }
        }
        s.timeline = buckets;
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(source: &str, kind: &str, sev: Severity, comm: &str, dport: i64) -> Record {
        Record {
            ts: chrono::Local::now().timestamp_millis(),
            source: source.into(),
            kind: kind.into(),
            severity: sev,
            title: format!("{kind} by {comm}"),
            summary: format!("{comm} did {kind}"),
            comm: Some(comm.into()),
            pid: Some(42),
            src_ip: Some("192.168.1.20".into()),
            src_port: Some(5555),
            dst_ip: Some("8.8.8.8".into()),
            dst_port: Some(dport),
            proto: Some("tcp".into()),
            rule_ids: vec!["VM-2001".into()],
            mitre: vec!["T1571".into()],
            ..Default::default()
        }
    }

    #[test]
    fn insert_search_count() {
        let s = Store::memory().unwrap();
        s.insert(&mut rec(
            "vigil-mon",
            "net_connect",
            Severity::High,
            "bash",
            4444,
        ))
        .unwrap();
        s.insert(&mut rec(
            "vigil-mon",
            "process_exec",
            Severity::Info,
            "ls",
            0,
        ))
        .unwrap();
        s.insert(&mut rec("suricata", "alert", Severity::Low, "x", 443))
            .unwrap();
        assert_eq!(s.count("").unwrap(), 3);
        assert_eq!(s.count("comm:bash").unwrap(), 1);
        assert_eq!(s.count("severity>=high").unwrap(), 1);
        assert_eq!(s.count("-source:suricata").unwrap(), 2);
        assert_eq!(s.count("port:4444").unwrap(), 1);
        assert_eq!(s.count("comm:b*").unwrap(), 1);
        assert_eq!(s.count("rule:VM-2001 since:1h").unwrap(), 3);
        assert_eq!(s.count("\"did net\"").unwrap(), 1);
        assert_eq!(s.count("dst_port>1000").unwrap(), 1);
        assert_eq!(s.count("rule:VM-20*").unwrap(), 3);
        assert_eq!(s.count("rule:VM-3*").unwrap(), 0);
        assert_eq!(s.count("-\"did net\"").unwrap(), 2);
        assert!(s.count("bogus:1").is_err());
        assert!(s.count("since:forever").is_err());
        let r = &s.search("comm:bash", 10, 0).unwrap()[0];
        assert_eq!(r.rule_ids, vec!["VM-2001"]);
        assert_eq!(r.severity, Severity::High);
    }

    #[test]
    fn enrichment_and_story() {
        let s = Store::memory().unwrap();
        let mut a = rec("suricata", "alert", Severity::Medium, "x", 80);
        a.pid = None;
        a.comm = None;
        let id = s.insert(&mut a).unwrap();
        let src = rec("vigil-mon", "net_connect", Severity::Info, "curl", 80);
        s.enrich(id, &src).unwrap();
        let got = s.get(id).unwrap().unwrap();
        assert_eq!(got.comm.as_deref(), Some("curl"));
        assert!(got.summary.contains("[process: curl pid 42]"));
        s.insert(&mut rec(
            "vigil-mon",
            "process_exec",
            Severity::Info,
            "curl",
            0,
        ))
        .unwrap();
        assert_eq!(s.process_story(42, got.ts, 60_000).unwrap().len(), 2);
    }

    #[test]
    fn incidents_dedupe_and_status() {
        let s = Store::memory().unwrap();
        let (a, created) = s
            .upsert_incident(
                "VS-1",
                "t",
                Severity::Medium,
                "pid:1",
                1000,
                "s",
                &[],
                &[1],
                60_000,
            )
            .unwrap();
        assert!(created);
        let (b, created) = s
            .upsert_incident(
                "VS-1",
                "t",
                Severity::High,
                "pid:1",
                2000,
                "s2",
                &[],
                &[2],
                60_000,
            )
            .unwrap();
        assert_eq!((a, created), (b, false));
        let i = s.incident(a).unwrap().unwrap();
        assert_eq!(
            (i.count, i.severity, i.evidence.clone()),
            (2, Severity::High, vec![1, 2])
        );
        s.set_incident_status(a, "closed", Some("benign")).unwrap();
        let (c, created) = s
            .upsert_incident(
                "VS-1",
                "t",
                Severity::Medium,
                "pid:1",
                3000,
                "s",
                &[],
                &[3],
                60_000,
            )
            .unwrap();
        assert!(created && c != a, "closed incidents are not reopened");
        assert!(s.set_incident_status(a, "bogus", None).is_err());
        assert_eq!(s.incidents(Some("open"), 10).unwrap().len(), 1);
    }

    #[test]
    fn summary_and_cursor_and_prune() {
        let s = Store::memory().unwrap();
        s.insert(&mut rec(
            "vigil-mon",
            "net_connect",
            Severity::High,
            "bash",
            4444,
        ))
        .unwrap();
        let mut old = rec("vigil-mon", "net_connect", Severity::High, "bash", 4444);
        old.ts -= 40 * 86_400_000;
        s.insert(&mut old).unwrap();
        let sum = s.summary().unwrap();
        assert_eq!(sum.total_records, 2);
        assert_eq!(sum.last_24h, 1);
        assert_eq!(sum.timeline.iter().map(|b| b.1[3]).sum::<i64>(), 1);
        assert_eq!(s.prune(30).unwrap(), 1);
        s.set_cursor("/x", 7, 99).unwrap();
        s.set_cursor("/x", 7, 100).unwrap();
        assert_eq!(s.cursor("/x").unwrap(), Some((7, 100)));
    }
}

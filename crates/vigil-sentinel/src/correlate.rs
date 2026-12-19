//! Correlation rules turn individual records into incidents.
//!
//! ```toml
//! [[correlation]]
//! id = "VS-2001"
//! title = "Dropped program phoned home"
//! severity = "high"
//! type = "sequence"          # single | threshold | sequence
//! window_secs = 300
//! join = ["pid"]             # fields that must be equal across steps
//! mitre = ["T1105"]
//!
//! [[correlation.step]]
//! [correlation.step.match]
//! "kind" = { any = ["process_exec"] }
//! "exe"  = { prefix = ["/tmp/"] }
//!
//! [[correlation.step]]
//! [correlation.step.match]
//! "kind" = { any = ["net_connect"] }
//! ```
//!
//! * **single** – every record matching `match` opens (or extends) an incident.
//! * **threshold** – `count` matching records (or `count` *distinct* values of
//!   `distinct`) with the same `group_by` key inside `window_secs`.
//! * **sequence** – `step`s matched in order, same `join` key, all within `window_secs`.
//!
//! Record time (not wall-clock) drives windows, so back-filled data correlates too.

use crate::record::Record;
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::Path;
use vigil_core::rules::{Cond, Matcher};
use vigil_core::Severity;

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct StepDef {
    #[serde(default, rename = "match")]
    pub matches: BTreeMap<String, Cond>,
    #[serde(default)]
    pub any_of: Vec<BTreeMap<String, Cond>>,
    #[serde(default)]
    pub exclude: Vec<BTreeMap<String, Cond>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Single,
    Threshold,
    Sequence,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrDef {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "med")]
    pub severity: Severity,
    #[serde(rename = "type")]
    pub kind: Kind,
    #[serde(default = "five_min")]
    pub window_secs: i64,
    /// Merge repeats of the same rule+entity into one incident for this long.
    #[serde(default = "hour")]
    pub suppress_secs: i64,
    #[serde(default)]
    pub mitre: Vec<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Write new incidents to the NetGuard alert stream (desktop pop-ups).
    /// Turn off for rules whose source already alerts on its own.
    #[serde(default = "yes")]
    pub notify: bool,
    // single / threshold
    #[serde(default, rename = "match")]
    pub matches: BTreeMap<String, Cond>,
    #[serde(default)]
    pub any_of: Vec<BTreeMap<String, Cond>>,
    #[serde(default)]
    pub exclude: Vec<BTreeMap<String, Cond>>,
    // threshold
    #[serde(default)]
    pub group_by: Vec<String>,
    #[serde(default)]
    pub count: usize,
    #[serde(default)]
    pub distinct: Option<String>,
    // sequence
    #[serde(default)]
    pub join: Vec<String>,
    #[serde(default)]
    pub step: Vec<StepDef>,
}

fn med() -> Severity {
    Severity::Medium
}
fn five_min() -> i64 {
    300
}
fn hour() -> i64 {
    3600
}
fn yes() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct File {
    #[serde(default)]
    correlation: Vec<CorrDef>,
}

struct Compiled {
    def: CorrDef,
    matcher: Matcher,
    steps: Vec<Matcher>,
}

/// A correlation hit to be stored as an incident.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub entity: String,
    pub ts: i64,
    pub summary: String,
    pub mitre: Vec<String>,
    pub evidence: Vec<i64>,
    pub suppress_ms: i64,
    pub notify: bool,
}

struct Partial {
    next: usize,
    start: i64,
    evidence: Vec<i64>,
    summaries: Vec<String>,
}

#[derive(Default)]
pub struct Engine {
    rules: Vec<Compiled>,
    /// (rule index, group key) → (ts, distinct value, record id) inside the window.
    #[allow(clippy::type_complexity)]
    windows: HashMap<(usize, String), VecDeque<(i64, String, i64)>>,
    partials: HashMap<(usize, String), Vec<Partial>>,
}

fn key(r: &Record, fields: &[String]) -> Option<String> {
    if fields.is_empty() {
        return Some(String::new());
    }
    let mut parts = Vec::new();
    for f in fields {
        parts.push(format!("{f}={}", r.field(f)?));
    }
    Some(parts.join(","))
}

impl Engine {
    #[cfg(test)]
    pub fn from_toml(src: &str) -> Result<Self> {
        let mut e = Engine::default();
        e.add_toml(src)?;
        Ok(e)
    }

    pub fn add_toml(&mut self, src: &str) -> Result<()> {
        let f: File = toml::from_str(src).context("parsing correlation TOML")?;
        for def in f.correlation {
            if self.rules.iter().any(|c| c.def.id == def.id) {
                bail!("duplicate correlation id {}", def.id);
            }
            let matcher = Matcher::compile(&def.matches, &def.any_of, &def.exclude)
                .with_context(|| def.id.clone())?;
            let steps = def
                .step
                .iter()
                .map(|s| Matcher::compile(&s.matches, &s.any_of, &s.exclude))
                .collect::<Result<Vec<_>>>()
                .with_context(|| def.id.clone())?;
            match def.kind {
                Kind::Threshold if def.count < 2 => {
                    bail!("{}: threshold rules need count >= 2", def.id)
                }
                Kind::Sequence if steps.len() < 2 => {
                    bail!("{}: sequence rules need at least 2 steps", def.id)
                }
                _ => {}
            }
            self.rules.push(Compiled {
                def,
                matcher,
                steps,
            });
        }
        Ok(())
    }

    /// Load a file or every `*.toml` in a directory.
    pub fn load_into(&mut self, path: &Path) -> Result<()> {
        let files: Vec<_> = if path.is_dir() {
            let mut v: Vec<_> = std::fs::read_dir(path)?
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "toml"))
                .collect();
            v.sort();
            v
        } else {
            vec![path.to_path_buf()]
        };
        for f in files {
            let src = std::fs::read_to_string(&f)?;
            self.add_toml(&src)
                .with_context(|| f.display().to_string())?;
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Rule catalogue for the web console.
    pub fn ids(&self) -> Vec<serde_json::Value> {
        self.rules
            .iter()
            .map(|c| {
                serde_json::json!({
                    "id": c.def.id, "title": c.def.title, "description": c.def.description,
                    "severity": c.def.severity, "type": format!("{:?}", c.def.kind).to_lowercase(),
                    "window_secs": c.def.window_secs, "mitre": c.def.mitre, "enabled": c.def.enabled,
                })
            })
            .collect()
    }

    /// Feed one stored record (must have its `id`). Returns new hits.
    pub fn feed(&mut self, r: &Record) -> Vec<Hit> {
        let v = r.to_value();
        let mut hits = Vec::new();
        for (i, c) in self.rules.iter().enumerate() {
            let d = &c.def;
            if !d.enabled {
                continue;
            }
            let win = d.window_secs * 1000;
            let base = |entity: String, summary: String, evidence: Vec<i64>| Hit {
                rule_id: d.id.clone(),
                title: d.title.clone(),
                severity: d.severity,
                entity,
                ts: r.ts,
                summary,
                mitre: d.mitre.clone(),
                evidence,
                suppress_ms: d.suppress_secs * 1000,
                notify: d.notify,
            };
            match d.kind {
                Kind::Single => {
                    if c.matcher.is_match(&v) {
                        let entity = key(r, &d.group_by).unwrap_or_default();
                        hits.push(base(
                            if entity.is_empty() {
                                r.source.clone()
                            } else {
                                entity
                            },
                            r.summary.clone(),
                            vec![r.id],
                        ));
                    }
                }
                Kind::Threshold => {
                    if !c.matcher.is_match(&v) {
                        continue;
                    }
                    let Some(k) = key(r, &d.group_by) else {
                        continue;
                    };
                    let dv = d
                        .distinct
                        .as_ref()
                        .map(|f| r.field(f).unwrap_or_default())
                        .unwrap_or_default();
                    let q = self.windows.entry((i, k.clone())).or_default();
                    q.push_back((r.ts, dv, r.id));
                    while q.front().is_some_and(|(t, _, _)| *t < r.ts - win) {
                        q.pop_front();
                    }
                    let n = if d.distinct.is_some() {
                        q.iter().map(|x| &x.1).collect::<HashSet<_>>().len()
                    } else {
                        q.len()
                    };
                    if n >= d.count {
                        let ev: Vec<i64> = q.iter().map(|x| x.2).collect();
                        let what = d
                            .distinct
                            .as_ref()
                            .map(|f| format!(" distinct {f}"))
                            .unwrap_or_default();
                        hits.push(base(
                            if k.is_empty() {
                                "host".into()
                            } else {
                                k.clone()
                            },
                            format!(
                                "{n}{what} within {}s ({k}) — latest: {}",
                                d.window_secs, r.summary
                            ),
                            ev,
                        ));
                        q.clear();
                    }
                }
                Kind::Sequence => {
                    let Some(k) = key(r, &d.join) else { continue };
                    let parts = self.partials.entry((i, k.clone())).or_default();
                    parts.retain(|p| r.ts - p.start <= win);
                    let mut completed = None;
                    // Advance existing partials (latest step first so one record advances once).
                    for p in parts.iter_mut() {
                        if p.next < c.steps.len()
                            && c.steps[p.next].is_match(&v)
                            && !p.evidence.contains(&r.id)
                        {
                            p.next += 1;
                            p.evidence.push(r.id);
                            p.summaries.push(r.summary.clone());
                            if p.next == c.steps.len() {
                                completed = Some((p.evidence.clone(), p.summaries.join("  ⟶  ")));
                                break;
                            }
                        }
                    }
                    if let Some((ev, s)) = completed {
                        parts.retain(|p| p.next < c.steps.len());
                        hits.push(base(
                            if k.is_empty() {
                                "host".into()
                            } else {
                                k.clone()
                            },
                            s,
                            ev,
                        ));
                    } else if c.steps[0].is_match(&v)
                        && !parts.iter().any(|p| p.evidence.first() == Some(&r.id))
                    {
                        if parts.len() >= 8 {
                            parts.remove(0);
                        }
                        parts.push(Partial {
                            next: 1,
                            start: r.ts,
                            evidence: vec![r.id],
                            summaries: vec![r.summary.clone()],
                        });
                    }
                }
            }
        }
        // Housekeeping: bound memory.
        if self.partials.len() > 50_000 {
            self.partials.retain(|_, v| !v.is_empty());
        }
        if self.windows.len() > 50_000 {
            self.windows.retain(|_, v| !v.is_empty());
        }
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULES: &str = r#"
[[correlation]]
id = "S"
title = "high sev"
type = "single"
severity = "high"
[correlation.match]
"severity" = { any = ["high", "critical"] }

[[correlation]]
id = "T"
title = "port scan"
type = "threshold"
group_by = ["src_ip"]
distinct = "dst_port"
count = 3
window_secs = 60
[correlation.match]
"kind" = { any = ["net_connect"] }

[[correlation]]
id = "Q"
title = "tmp exec then connect"
type = "sequence"
join = ["pid"]
window_secs = 60
[[correlation.step]]
[correlation.step.match]
"kind" = { any = ["process_exec"] }
"exe" = { prefix = ["/tmp/"] }
[[correlation.step]]
[correlation.step.match]
"kind" = { any = ["net_connect"] }
"#;

    fn r(id: i64, ts: i64, kind: &str) -> Record {
        Record {
            id,
            ts,
            kind: kind.into(),
            source: "vigil-mon".into(),
            summary: format!("{kind} {id}"),
            ..Default::default()
        }
    }

    #[test]
    fn single() {
        let mut e = Engine::from_toml(RULES).unwrap();
        let mut x = r(1, 0, "alert");
        x.severity = Severity::High;
        let h = e.feed(&x);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].rule_id, "S");
        assert!(e.feed(&r(2, 0, "alert")).is_empty());
    }

    #[test]
    fn threshold_distinct() {
        let mut e = Engine::from_toml(RULES).unwrap();
        let mk = |id, ts, port| {
            let mut x = r(id, ts, "net_connect");
            x.src_ip = Some("10.0.0.9".into());
            x.dst_port = Some(port);
            x
        };
        assert!(e.feed(&mk(1, 0, 22)).is_empty());
        assert!(
            e.feed(&mk(2, 1000, 22)).is_empty(),
            "same port does not count twice"
        );
        assert!(e.feed(&mk(3, 2000, 80)).is_empty());
        let h = e.feed(&mk(4, 3000, 443));
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].entity, "src_ip=10.0.0.9");
        assert_eq!(h[0].evidence, vec![1, 2, 3, 4]);
        // window expiry
        assert!(e.feed(&mk(5, 100_000, 1)).is_empty());
        assert!(e.feed(&mk(6, 100_001, 2)).is_empty());
        assert!(e.feed(&mk(7, 200_000, 3)).is_empty());
    }

    #[test]
    fn sequence_join_and_window() {
        let mut e = Engine::from_toml(RULES).unwrap();
        let mut a = r(1, 0, "process_exec");
        a.exe = Some("/tmp/x".into());
        a.pid = Some(10);
        let mut other = r(2, 1000, "net_connect");
        other.pid = Some(11);
        let mut b = r(3, 2000, "net_connect");
        b.pid = Some(10);
        assert!(e.feed(&a).is_empty());
        assert!(e.feed(&other).is_empty(), "different pid");
        let h = e.feed(&b);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].rule_id, "Q");
        assert_eq!(h[0].evidence, vec![1, 3]);
        assert_eq!(h[0].entity, "pid=10");
        // too late
        let mut a2 = a.clone();
        a2.id = 4;
        a2.ts = 10_000;
        e.feed(&a2);
        let mut late = b.clone();
        late.id = 5;
        late.ts = 100_000;
        assert!(e.feed(&late).is_empty());
    }

    #[test]
    fn validation() {
        assert!(
            Engine::from_toml("[[correlation]]\nid='x'\ntitle='t'\ntype='threshold'\ncount=1")
                .is_err()
        );
        assert!(Engine::from_toml("[[correlation]]\nid='x'\ntitle='t'\ntype='sequence'").is_err());
        assert!(Engine::from_toml("[[correlation]]\nid='x'\ntitle='t'\ntype='bogus'").is_err());
    }
}

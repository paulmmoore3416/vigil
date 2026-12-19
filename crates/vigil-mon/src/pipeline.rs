//! The pipeline turns [`Raw`] sensor observations into enriched [`Event`]s,
//! evaluates rules, and writes events and alerts.

use crate::sensors::Raw;
use anyhow::Result;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;
use vigil_core::event::{Event, EventKind, ProcessInfo, Severity};
use vigil_core::hash::HashCache;
use vigil_core::output::{AlertSink, JsonlWriter};
use vigil_core::procfs::Proc;
use vigil_core::rules::RuleSet;

/// Per-kind counters, exported to `/run/vigil/mon.stats.json`.
#[derive(Debug, Default, serde::Serialize)]
pub struct Stats {
    pub events: HashMap<String, u64>,
    pub dropped_by_rules: u64,
    pub alerts: u64,
    pub alerts_suppressed: u64,
    pub sensor_drops: u64,
    pub cache_size: usize,
    pub hash_hits: u64,
    pub hash_misses: u64,
    pub rules_loaded: usize,
}

/// Where events go. Separate trait so tests can capture output.
pub trait Sink {
    fn event(&mut self, e: &Event) -> Result<()>;
    fn alert(&mut self, e: &Event) -> Result<bool>;
}

pub struct FileSink {
    pub events: JsonlWriter,
    pub alerts: AlertSink,
    pub stdout: bool,
}

impl FileSink {
    pub fn open(
        events: PathBuf,
        alerts: PathBuf,
        max_mb: u64,
        keep: usize,
        dedup: Duration,
        stdout: bool,
    ) -> Result<Self> {
        Ok(FileSink {
            events: JsonlWriter::open(events, max_mb * 1024 * 1024, keep, 0o640)?,
            alerts: AlertSink::open(alerts, "vigil-mon", dedup)?,
            stdout,
        })
    }
}

impl Sink for FileSink {
    fn event(&mut self, e: &Event) -> Result<()> {
        if self.stdout {
            let tag = if e.rules.is_empty() {
                String::new()
            } else {
                format!(
                    " [{}]",
                    e.rules
                        .iter()
                        .map(|r| r.id.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                )
            };
            println!(
                "{} {:<8} {:<16} {}{}",
                e.ts.format("%H:%M:%S"),
                e.severity,
                e.kind.as_str(),
                e.summary(),
                tag
            );
        }
        self.events.write(e)
    }
    fn alert(&mut self, e: &Event) -> Result<bool> {
        self.alerts.emit_event(e)
    }
}

pub struct Pipeline<S: Sink> {
    pub proc: Proc,
    pub rules: RuleSet,
    pub sink: S,
    pub stats: Stats,
    cache: HashMap<i32, ProcessInfo>,
    forks: HashMap<i32, i32>,
    /// Pids that ran a program image we reported (exec seen, or running at start).
    /// Exits of plain forks (subshells) are not reported.
    images: std::collections::HashSet<i32>,
    hasher: HashCache,
    hash: bool,
    min_alert: Severity,
}

impl<S: Sink> Pipeline<S> {
    pub fn new(proc: Proc, rules: RuleSet, sink: S, hash: bool, min_alert: Severity) -> Self {
        let mut p = Pipeline {
            proc,
            rules,
            sink,
            stats: Stats::default(),
            cache: HashMap::new(),
            forks: HashMap::new(),
            images: Default::default(),
            hasher: HashCache::default(),
            hash,
            min_alert,
        };
        p.stats.rules_loaded = p.rules.len();
        p.prime();
        p
    }

    /// Seed the process cache with everything already running.
    fn prime(&mut self) {
        for pid in self.proc.pids() {
            if let Some(i) = self.proc.process_info(pid) {
                self.cache.insert(pid, i);
                self.images.insert(pid);
            }
        }
    }

    pub fn set_rules(&mut self, r: RuleSet) {
        self.stats.rules_loaded = r.len();
        self.rules = r;
    }

    fn lookup(&mut self, pid: i32) -> Option<ProcessInfo> {
        if pid <= 0 {
            return None;
        }
        if let Some(i) = self.cache.get(&pid) {
            return Some(i.clone());
        }
        let i = self.proc.process_info(pid)?;
        self.cache.insert(pid, i.clone());
        Some(i)
    }

    fn hash_exe(&mut self, info: &mut ProcessInfo) {
        if !self.hash || info.sha256.is_some() {
            return;
        }
        let via_proc = PathBuf::from(format!("{}/{}/exe", self.proc.root().display(), info.pid));
        info.sha256 = self.hasher.sha256(&via_proc).or_else(|| {
            let p = info.exe.trim_end_matches(" (deleted)");
            if p.starts_with('/') {
                self.hasher.sha256(std::path::Path::new(p))
            } else {
                None
            }
        });
    }

    /// Convert a raw observation into zero or one events.
    pub fn build(&mut self, raw: Raw) -> Option<Event> {
        match raw {
            Raw::Exec { pid, info } => {
                let mut info = info.unwrap_or(ProcessInfo {
                    pid,
                    ..Default::default()
                });
                if info.ppid == 0 {
                    info.ppid = self.forks.get(&pid).copied().unwrap_or(0);
                }
                self.forks.remove(&pid);
                self.hash_exe(&mut info);
                self.cache.insert(pid, info.clone());
                self.images.insert(pid);
                let mut e = Event::new("vigil-mon", EventKind::ProcessExec);
                e.parent = self.lookup(info.ppid);
                e.process = Some(info);
                Some(e)
            }
            Raw::Exit { pid, code } => {
                self.forks.remove(&pid);
                let info = self.cache.remove(&pid);
                let had_image = self.images.remove(&pid);
                if code == i32::MIN || !had_image {
                    return None;
                }
                let mut e = Event::new("vigil-mon", EventKind::ProcessExit);
                e.process = Some(info.unwrap_or(ProcessInfo {
                    pid,
                    ..Default::default()
                }));
                e.message = Some(format!("exit code {code}"));
                Some(e)
            }
            Raw::Fork { parent, child } => {
                if self.forks.len() > 100_000 {
                    self.forks.clear();
                }
                self.forks.insert(child, parent);
                // A forked child inherits the parent's image until it execs.
                if let Some(mut p) = self.cache.get(&parent).cloned() {
                    p.pid = child;
                    p.ppid = parent;
                    self.cache.insert(child, p);
                }
                None
            }
            Raw::Cred { pid, ruid, euid } => {
                let mut info = self.lookup(pid).unwrap_or(ProcessInfo {
                    pid,
                    ..Default::default()
                });
                let old = info.uid;
                if old == ruid && euid == ruid {
                    return None;
                }
                info.uid = ruid;
                info.user = vigil_core::users::name(ruid);
                self.cache.insert(pid, info.clone());
                let mut e = Event::new("vigil-mon", EventKind::ProcessCredChange);
                e.parent = self.lookup(info.ppid);
                e.process = Some(info);
                e.message = Some(format!("uid {old} -> ruid {ruid} euid {euid}"));
                Some(e)
            }
            Raw::Ready(mut e) => {
                if let Some(pid) = e.process.as_ref().map(|p| p.pid) {
                    if e.process
                        .as_ref()
                        .is_some_and(|p| p.comm.is_empty() && p.exe.is_empty())
                    {
                        if let Some(full) = self.lookup(pid) {
                            e.process = Some(full);
                        }
                    }
                    if e.parent.is_none() {
                        let ppid = e.process.as_ref().map(|p| p.ppid).unwrap_or(0);
                        e.parent = self.lookup(ppid);
                    }
                }
                Some(e)
            }
            Raw::Status { sensor, sev, msg } => {
                let mut e = Event::new("vigil-mon", EventKind::SensorStatus);
                e.severity = sev;
                e.message = Some(format!("[{sensor}] {msg}"));
                Some(e)
            }
        }
    }

    /// Build → rules → sinks.
    pub fn handle(&mut self, raw: Raw) -> Result<()> {
        let Some(mut e) = self.build(raw) else {
            return Ok(());
        };
        let (dropped, alert) = {
            let v = self.rules.apply(&mut e);
            (v.dropped(), v.alert())
        };
        if dropped {
            self.stats.dropped_by_rules += 1;
            return Ok(());
        }
        *self
            .stats
            .events
            .entry(e.kind.as_str().to_string())
            .or_default() += 1;
        self.sink.event(&e)?;
        if alert && e.severity >= self.min_alert {
            if self.sink.alert(&e)? {
                self.stats.alerts += 1;
            } else {
                self.stats.alerts_suppressed += 1;
            }
        }
        Ok(())
    }

    pub fn refresh_stats(&mut self) {
        self.stats.cache_size = self.cache.len();
        self.stats.hash_hits = self.hasher.hits;
        self.stats.hash_misses = self.hasher.misses;
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    #[derive(Default)]
    pub struct Mem {
        pub events: Vec<Event>,
        pub alerts: Vec<Event>,
    }
    impl Sink for Mem {
        fn event(&mut self, e: &Event) -> Result<()> {
            self.events.push(e.clone());
            Ok(())
        }
        fn alert(&mut self, e: &Event) -> Result<bool> {
            self.alerts.push(e.clone());
            Ok(true)
        }
    }

    const RULES: &str = r#"
[[rule]]
id = "R1"
title = "exec from tmp"
severity = "high"
kinds = ["process_exec"]
[rule.match]
"process.exe" = { prefix = ["/tmp/"] }

[[rule]]
id = "R2"
title = "drop exits"
action = "drop"
kinds = ["process_exit"]
"#;

    #[test]
    fn exec_fork_exit_flow() {
        let rules = RuleSet::from_toml(RULES).unwrap();
        let mut p = Pipeline::new(Proc::default(), rules, Mem::default(), true, Severity::Low);
        let me = std::process::id() as i32;
        // fork from us, then exec of a /tmp binary that has already exited
        p.handle(Raw::Fork {
            parent: me,
            child: 999_999,
        })
        .unwrap();
        let info = ProcessInfo {
            pid: 999_999,
            exe: "/tmp/evil".into(),
            comm: "evil".into(),
            ..Default::default()
        };
        p.handle(Raw::Exec {
            pid: 999_999,
            info: Some(info),
        })
        .unwrap();
        let e = &p.sink.events[0];
        assert_eq!(e.kind, EventKind::ProcessExec);
        assert_eq!(e.parent.as_ref().unwrap().pid, me, "ppid learned from fork");
        assert_eq!(e.rules[0].id, "R1");
        assert_eq!(p.sink.alerts.len(), 1);
        p.handle(Raw::Exit {
            pid: 999_999,
            code: 0,
        })
        .unwrap();
        assert_eq!(p.stats.dropped_by_rules, 1);
        // A fork that never execs produces no exit event.
        p.handle(Raw::Fork {
            parent: me,
            child: 888_888,
        })
        .unwrap();
        p.handle(Raw::Exit {
            pid: 888_888,
            code: 0,
        })
        .unwrap();
        assert_eq!(p.stats.dropped_by_rules, 1);
        assert_eq!(p.sink.events.len(), 1);
    }

    #[test]
    fn enriches_ready_events_and_hashes_self() {
        let mut p = Pipeline::new(
            Proc::default(),
            RuleSet::default(),
            Mem::default(),
            true,
            Severity::Low,
        );
        let me = std::process::id() as i32;
        let mut e = Event::new("vigil-mon", EventKind::NetConnect);
        e.process = Some(ProcessInfo {
            pid: me,
            ..Default::default()
        });
        p.handle(Raw::Ready(e)).unwrap();
        let got = &p.sink.events[0];
        assert!(!got.process.as_ref().unwrap().exe.is_empty());
        assert!(got.parent.is_some());
        p.handle(Raw::Exec {
            pid: me,
            info: p.proc.process_info(me),
        })
        .unwrap();
        assert!(p.sink.events[1]
            .process
            .as_ref()
            .unwrap()
            .sha256
            .as_ref()
            .is_some_and(|h| h.len() == 64));
    }

    #[test]
    fn cred_change_only_when_changed() {
        let mut p = Pipeline::new(
            Proc::default(),
            RuleSet::default(),
            Mem::default(),
            false,
            Severity::Low,
        );
        let me = std::process::id() as i32;
        let uid = p.proc.process_info(me).unwrap().uid;
        p.handle(Raw::Cred {
            pid: me,
            ruid: uid,
            euid: uid,
        })
        .unwrap();
        assert!(p.sink.events.is_empty());
        p.handle(Raw::Cred {
            pid: me,
            ruid: uid,
            euid: 0,
        })
        .unwrap();
        assert_eq!(p.sink.events[0].kind, EventKind::ProcessCredChange);
    }
}

//! The decision engine: pure logic, no fanotify, so it can be unit-tested,
//! driven by `vigil-guard simulate`, and replayed over vigil-mon history.
//!
//! Field mapping for rules (mirrors vigil-mon `process_exec` events so the
//! same mental model works for both):
//!
//! | Rule field        | Meaning at exec-permission time                         |
//! |-------------------|---------------------------------------------------------|
//! | `process.exe`     | the program about to run (full path)                    |
//! | `process.comm`    | basename of that program                                |
//! | `process.uid`     | uid of the process calling execve                       |
//! | `parent.*`        | the process calling execve (the *actor*, still its old image) |
//! | `file.path`       | same as `process.exe`                                   |
//!
//! The new program's argv is **not** available at this point.

use crate::config::{GuardConfig, Mode};
use globset::GlobSet;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use vigil_core::event::{Decision, Event, EventKind, FileInfo, ProcessInfo, RuleHit, Severity};
use vigil_core::rules::{Action, RuleSet};

/// An exec permission request.
#[derive(Debug, Clone)]
pub struct Request {
    /// The process calling execve (before the new image replaces it).
    pub actor: ProcessInfo,
    /// Path of the file being executed (script or binary or interpreter).
    pub target: String,
    /// The target starts with `#!`.
    pub is_script: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Deny,
    /// A deny rule matched but mode/safety settings turned it into allow.
    Audit,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Allow => "allow",
            Verdict::Deny => "deny",
            Verdict::Audit => "audit",
        }
    }
}

#[derive(Debug)]
pub struct Outcome {
    pub verdict: Verdict,
    /// Event to log (None = nothing interesting and `log_all` off).
    pub event: Option<Event>,
    pub reason: String,
}

pub struct Engine {
    pub rules: RuleSet,
    mode: Mode,
    never_deny_root: bool,
    always_allow: GlobSet,
    log_all: bool,
    window: Duration,
    scripts: HashMap<i32, (String, Instant)>,
    pub counts: HashMap<&'static str, u64>,
}

fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

pub fn globset(pats: &[String]) -> anyhow::Result<GlobSet> {
    let mut b = globset::GlobSetBuilder::new();
    for p in pats {
        b.add(
            globset::GlobBuilder::new(p)
                .literal_separator(true)
                .build()?,
        );
    }
    Ok(b.build()?)
}

impl Engine {
    pub fn new(cfg: &GuardConfig, rules: RuleSet) -> anyhow::Result<Self> {
        Ok(Engine {
            rules,
            mode: cfg.mode,
            never_deny_root: cfg.never_deny_root,
            always_allow: globset(&cfg.always_allow)?,
            log_all: cfg.log_all,
            window: Duration::from_millis(cfg.script_window_ms),
            scripts: HashMap::new(),
            counts: HashMap::new(),
        })
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    fn event(&self, req: &Request) -> Event {
        let mut e = Event::new("vigil-guard", EventKind::ExecDecision);
        e.process = Some(ProcessInfo {
            pid: req.actor.pid,
            ppid: req.actor.pid,
            uid: req.actor.uid,
            user: req.actor.user.clone(),
            comm: basename(&req.target).chars().take(15).collect(),
            exe: req.target.clone(),
            cgroup: req.actor.cgroup.clone(),
            ..Default::default()
        });
        e.parent = Some(req.actor.clone());
        e.file = Some(FileInfo {
            path: req.target.clone(),
            target: None,
            sha256: None,
        });
        e
    }

    pub fn decide(&mut self, req: &Request, now: Instant) -> Outcome {
        let t0 = Instant::now();
        if self.scripts.len() > 4096 {
            let w = self.window;
            self.scripts.retain(|_, (_, t)| now.duration_since(*t) < w);
        }
        // Interpreter loaded for a script we already judged.
        if let Some((script, t)) = self.scripts.get(&req.actor.pid) {
            if now.duration_since(*t) < self.window && !req.is_script {
                let reason = format!("interpreter for allowed script {script}");
                self.scripts.remove(&req.actor.pid);
                *self.counts.entry("script_interp").or_default() += 1;
                return self.finish(req, Verdict::Allow, None, reason, t0);
            }
        }
        if self.always_allow.is_match(&req.target) {
            *self.counts.entry("always_allow").or_default() += 1;
            return self.finish(req, Verdict::Allow, None, "always_allow".into(), t0);
        }

        let mut e = self.event(req);
        let v = self.rules.evaluate(&e);
        let mut hits: Vec<RuleHit> = Vec::new();
        let mut decided: Option<(Verdict, RuleHit)> = None;
        for r in &v.matched {
            match r.def.action {
                Action::Drop => {}
                Action::Allow if decided.is_none() => decided = Some((Verdict::Allow, r.hit())),
                Action::Deny if decided.is_none() => decided = Some((Verdict::Deny, r.hit())),
                Action::Alert | Action::Log | Action::Tag => hits.push(r.hit()),
                _ => {}
            }
        }
        let (mut verdict, rule) = match decided {
            Some((v, h)) => (v, Some(h)),
            None => (Verdict::Allow, None),
        };
        let mut reason = rule
            .as_ref()
            .map(|h| format!("{} {}", h.id, h.title))
            .unwrap_or_else(|| "no deny rule".into());
        if verdict == Verdict::Deny {
            if self.mode == Mode::Audit {
                verdict = Verdict::Audit;
                reason.push_str(" (audit mode)");
            } else if self.never_deny_root && req.actor.uid == 0 {
                verdict = Verdict::Audit;
                reason.push_str(" (root actor: never_deny_root)");
            }
        }
        if req.is_script && verdict != Verdict::Deny {
            self.scripts
                .insert(req.actor.pid, (req.target.clone(), now));
        }
        if let Some(h) = rule.clone() {
            if verdict != Verdict::Allow || !hits.is_empty() || self.log_all {
                hits.insert(0, h);
            }
        }
        for h in &hits {
            e.add_rule(h.clone());
        }
        let interesting = verdict != Verdict::Allow || !e.rules.is_empty();
        let ev = if interesting || self.log_all {
            Some(e)
        } else {
            None
        };
        self.finish(req, verdict, ev, reason, t0)
    }

    fn finish(
        &mut self,
        req: &Request,
        verdict: Verdict,
        ev: Option<Event>,
        reason: String,
        t0: Instant,
    ) -> Outcome {
        *self.counts.entry(verdict.as_str()).or_default() += 1;
        let ev = ev
            .or_else(|| {
                if self.log_all {
                    Some(self.event(req))
                } else {
                    None
                }
            })
            .map(|mut e| {
                e.decision = Some(Decision {
                    verdict: verdict.as_str().into(),
                    latency_us: t0.elapsed().as_micros() as u64,
                });
                if verdict == Verdict::Deny && e.severity < Severity::Medium {
                    e.severity = Severity::Medium;
                }
                if e.message.is_none() {
                    e.message = Some(reason.clone());
                }
                e
            });
        Outcome {
            verdict,
            event: ev,
            reason,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULES: &str = r#"
[[rule]]
id = "A-1"
title = "allow build tools in tmp"
action = "allow"
[rule.match]
"process.exe" = { prefix = ["/tmp/"] }
"parent.comm" = { any = ["cargo"] }

[[rule]]
id = "D-1"
title = "no exec from tmp"
severity = "high"
action = "deny"
[rule.match]
"process.exe" = { prefix = ["/tmp/", "/dev/shm/"] }

[[rule]]
id = "D-2"
title = "browser shell"
severity = "high"
action = "deny"
[rule.match]
"parent.comm" = { any = ["firefox"] }
"process.comm" = { any = ["bash", "sh"] }

[[rule]]
id = "L-1"
title = "note curl"
severity = "low"
action = "log"
[rule.match]
"process.comm" = { any = ["curl"] }
"#;

    fn engine(mode: Mode) -> Engine {
        let cfg = GuardConfig {
            mode,
            ..Default::default()
        };
        Engine::new(&cfg, RuleSet::from_toml(RULES).unwrap()).unwrap()
    }

    fn req(actor_comm: &str, uid: u32, target: &str, script: bool) -> Request {
        Request {
            actor: ProcessInfo {
                pid: 100,
                comm: actor_comm.into(),
                uid,
                exe: format!("/usr/bin/{actor_comm}"),
                ..Default::default()
            },
            target: target.into(),
            is_script: script,
        }
    }

    #[test]
    fn enforce_denies_and_allow_wins_when_first() {
        let mut e = engine(Mode::Enforce);
        let now = Instant::now();
        let o = e.decide(&req("bash", 1000, "/tmp/x", false), now);
        assert_eq!(o.verdict, Verdict::Deny);
        let ev = o.event.unwrap();
        assert_eq!(ev.rules[0].id, "D-1");
        assert_eq!(ev.decision.unwrap().verdict, "deny");
        assert_eq!(
            e.decide(&req("cargo", 1000, "/tmp/build-script", false), now)
                .verdict,
            Verdict::Allow
        );
        assert_eq!(
            e.decide(&req("firefox", 1000, "/usr/bin/bash", false), now)
                .verdict,
            Verdict::Deny
        );
        let o = e.decide(&req("bash", 1000, "/usr/bin/ls", false), now);
        assert_eq!(o.verdict, Verdict::Allow);
        assert!(o.event.is_none(), "boring allows are not logged");
    }

    #[test]
    fn audit_mode_and_root_safety() {
        let mut e = engine(Mode::Audit);
        let o = e.decide(&req("bash", 1000, "/tmp/x", false), Instant::now());
        assert_eq!(o.verdict, Verdict::Audit);
        assert_eq!(o.event.unwrap().decision.unwrap().verdict, "audit");
        let mut e = engine(Mode::Enforce);
        assert_eq!(
            e.decide(&req("bash", 0, "/tmp/x", false), Instant::now())
                .verdict,
            Verdict::Audit
        );
    }

    #[test]
    fn always_allow_and_log_rules() {
        let mut e = engine(Mode::Enforce);
        assert_eq!(
            e.decide(
                &req("firefox", 1000, "/usr/bin/sudo", false),
                Instant::now()
            )
            .verdict,
            Verdict::Allow
        );
        let o = e.decide(&req("bash", 1000, "/usr/bin/curl", false), Instant::now());
        assert_eq!(o.verdict, Verdict::Allow);
        assert_eq!(o.event.unwrap().rules[0].id, "L-1");
    }

    #[test]
    fn script_then_interpreter() {
        let mut e = engine(Mode::Enforce);
        let now = Instant::now();
        // firefox runs xdg-open (a script) → kernel then loads /usr/bin/sh for it.
        assert_eq!(
            e.decide(&req("firefox", 1000, "/usr/bin/xdg-open", true), now)
                .verdict,
            Verdict::Allow
        );
        let o = e.decide(
            &req("firefox", 1000, "/usr/bin/sh", false),
            now + Duration::from_millis(5),
        );
        assert_eq!(o.verdict, Verdict::Allow, "{}", o.reason);
        // but a direct sh exec afterwards is judged normally
        assert_eq!(
            e.decide(
                &req("firefox", 1000, "/usr/bin/sh", false),
                now + Duration::from_millis(10)
            )
            .verdict,
            Verdict::Deny
        );
        // and the window expires
        e.decide(&req("firefox", 1000, "/usr/bin/xdg-open", true), now);
        assert_eq!(
            e.decide(
                &req("firefox", 1000, "/usr/bin/bash", false),
                now + Duration::from_secs(2)
            )
            .verdict,
            Verdict::Deny
        );
    }
}

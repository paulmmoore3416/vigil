//! Declarative rule engine shared by `vigil-mon`, `vigil-guard` and `vigil-sentinel`.
//!
//! Rules are TOML documents with one or more `[[rule]]` tables:
//!
//! ```toml
//! [[rule]]
//! id = "VG-1001"
//! title = "Shell spawned by a web browser"
//! severity = "high"
//! kinds = ["process_exec"]
//! mitre = ["T1059.004"]
//! action = "alert"
//!
//! [rule.match]
//! "process.exe"  = { glob = ["/usr/bin/*sh", "/bin/*sh"] }
//! "parent.comm"  = { any = ["firefox", "chromium", "chrome"] }
//!
//! [[rule.exclude]]
//! "process.cmdline" = { contains = ["--version"] }
//! ```
//!
//! A rule fires when the event kind is listed in `kinds` (or `kinds` is empty),
//! **every** condition in `match` holds, at least one `[[rule.any_of]]` block
//! fully matches (if any are given), and **no** `[[rule.exclude]]` block fully matches.
//! A condition holds if **every** constraint type present in it is satisfied;
//! within one constraint type, **any** listed value may match.
//!
//! Field paths address the JSON form of [`Event`]; arrays are matched element-wise
//! (e.g. `rules.id`).

use crate::event::{Event, EventKind, RuleHit, Severity};
use crate::net::Cidr;
use anyhow::{bail, Context, Result};
use globset::{Glob, GlobMatcher};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;

/// What a component should do when a rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Record the event with the rule attached *and* raise a NetGuard alert.
    #[default]
    Alert,
    /// Record the event with the rule attached, no alert.
    Log,
    /// Tag only: record, no alert, and do not count as a detection.
    Tag,
    /// Drop the event entirely (noise suppression).
    Drop,
    /// `vigil-guard` only: block the exec (in enforce mode).
    Deny,
    /// `vigil-guard` only: explicitly allow and stop evaluating.
    Allow,
}

/// One matching condition on a field.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cond {
    /// Exact match against any value (case-sensitive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub any: Option<Vec<String>>,
    /// Case-insensitive exact match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub any_ci: Option<Vec<String>>,
    /// Shell-style glob (`*`, `?`, `[..]`, `**`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub glob: Option<Vec<String>>,
    /// Regular expression (Rust `regex` syntax, unanchored unless you anchor it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regex: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suffix: Option<Vec<String>>,
    /// Case-insensitive substring.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contains: Option<Vec<String>>,
    /// IP address inside any of these networks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cidr: Option<Vec<String>>,
    /// Numeric comparisons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gt: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lt: Option<f64>,
    /// Field presence (`true`) or absence (`false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exists: Option<bool>,
    /// Invert the whole condition.
    #[serde(default)]
    pub not: bool,
}

/// A rule as written in TOML.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDef {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_sev")]
    pub severity: Severity,
    #[serde(default)]
    pub kinds: Vec<EventKind>,
    #[serde(default)]
    pub mitre: Vec<String>,
    #[serde(default)]
    pub action: Action,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default, rename = "match")]
    pub matches: BTreeMap<String, Cond>,
    /// Alternatives: when non-empty, at least one block must fully match
    /// (in addition to everything in `match`).
    #[serde(default)]
    pub any_of: Vec<BTreeMap<String, Cond>>,
    #[serde(default)]
    pub exclude: Vec<BTreeMap<String, Cond>>,
}

fn default_sev() -> Severity {
    Severity::Medium
}
fn yes() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct RuleFile {
    #[serde(default)]
    rule: Vec<RuleDef>,
}

/// Compiled condition.
#[derive(Debug, Clone)]
struct CCond {
    any: Vec<String>,
    any_ci: Vec<String>,
    glob: Vec<GlobMatcher>,
    regex: Vec<Regex>,
    prefix: Vec<String>,
    suffix: Vec<String>,
    contains: Vec<String>,
    cidr: Vec<Cidr>,
    gt: Option<f64>,
    lt: Option<f64>,
    exists: Option<bool>,
    not: bool,
    has_value_test: bool,
}

impl CCond {
    fn compile(c: &Cond) -> Result<Self> {
        let glob = c
            .glob
            .iter()
            .flatten()
            .map(|g| {
                Glob::new(g)
                    .map(|g| g.compile_matcher())
                    .with_context(|| format!("bad glob '{g}'"))
            })
            .collect::<Result<Vec<_>>>()?;
        let regex = c
            .regex
            .iter()
            .flatten()
            .map(|r| Regex::new(r).with_context(|| format!("bad regex '{r}'")))
            .collect::<Result<Vec<_>>>()?;
        let cidr = c
            .cidr
            .iter()
            .flatten()
            .map(|s| s.parse::<Cidr>().map_err(anyhow::Error::msg))
            .collect::<Result<Vec<_>>>()?;
        let v = |o: &Option<Vec<String>>| o.clone().unwrap_or_default();
        let lower = |o: &Option<Vec<String>>| {
            v(o).into_iter()
                .map(|s| s.to_lowercase())
                .collect::<Vec<_>>()
        };
        let has_value_test = c.any.is_some()
            || c.any_ci.is_some()
            || c.glob.is_some()
            || c.regex.is_some()
            || c.prefix.is_some()
            || c.suffix.is_some()
            || c.contains.is_some()
            || c.cidr.is_some()
            || c.gt.is_some()
            || c.lt.is_some();
        Ok(CCond {
            any: v(&c.any),
            any_ci: lower(&c.any_ci),
            glob,
            regex,
            prefix: v(&c.prefix),
            suffix: v(&c.suffix),
            contains: lower(&c.contains),
            cidr,
            gt: c.gt,
            lt: c.lt,
            exists: c.exists,
            not: c.not,
            has_value_test,
        })
    }

    fn test_one(&self, s: &str, num: Option<f64>) -> bool {
        let lc = s.to_lowercase();
        (self.any.is_empty() || self.any.iter().any(|a| a == s))
            && (self.any_ci.is_empty() || self.any_ci.contains(&lc))
            && (self.glob.is_empty() || self.glob.iter().any(|g| g.is_match(s)))
            && (self.regex.is_empty() || self.regex.iter().any(|r| r.is_match(s)))
            && (self.prefix.is_empty() || self.prefix.iter().any(|p| s.starts_with(p.as_str())))
            && (self.suffix.is_empty() || self.suffix.iter().any(|p| s.ends_with(p.as_str())))
            && (self.contains.is_empty() || self.contains.iter().any(|p| lc.contains(p.as_str())))
            && (self.cidr.is_empty()
                || s.parse::<IpAddr>()
                    .map(|ip| self.cidr.iter().any(|c| c.contains(ip)))
                    .unwrap_or(false))
            && self.gt.is_none_or(|g| num.is_some_and(|n| n > g))
            && self.lt.is_none_or(|l| num.is_some_and(|n| n < l))
    }

    fn eval(&self, values: &[&Value]) -> bool {
        let present = values.iter().any(|v| !v.is_null());
        let mut ok = match self.exists {
            Some(want) => present == want,
            None => true,
        };
        if ok && self.has_value_test {
            ok = values.iter().any(|v| {
                let (s, n) = scalar(v);
                match s {
                    Some(s) => self.test_one(&s, n),
                    None => false,
                }
            });
        }
        ok != self.not
    }
}

fn scalar(v: &Value) -> (Option<String>, Option<f64>) {
    match v {
        Value::String(s) => (Some(s.clone()), s.parse().ok()),
        Value::Number(n) => (Some(n.to_string()), n.as_f64()),
        Value::Bool(b) => (Some(b.to_string()), None),
        _ => (None, None),
    }
}

/// Resolve a dotted path against JSON. Arrays fan out, so `rules.id` returns
/// every rule id.
pub fn lookup<'a>(root: &'a Value, path: &str) -> Vec<&'a Value> {
    let mut cur: Vec<&Value> = vec![root];
    for seg in path.split('.') {
        let mut next = Vec::new();
        for v in cur {
            match v {
                Value::Object(m) => {
                    if let Some(x) = m.get(seg) {
                        match x {
                            Value::Array(a) => next.extend(a.iter()),
                            other => next.push(other),
                        }
                    }
                }
                Value::Array(a) => {
                    for item in a {
                        if let Some(x) = item.get(seg) {
                            next.push(x);
                        }
                    }
                }
                _ => {}
            }
        }
        cur = next;
    }
    if cur.is_empty() {
        static NULL: Value = Value::Null;
        vec![&NULL]
    } else {
        cur
    }
}

/// A compiled `match` / `any_of` / `exclude` triple that can be evaluated
/// against any JSON value – reused by vigil-sentinel for correlation steps.
#[derive(Debug, Clone, Default)]
pub struct Matcher {
    matches: Vec<(String, CCond)>,
    any_of: Vec<Vec<(String, CCond)>>,
    exclude: Vec<Vec<(String, CCond)>>,
}

impl Matcher {
    pub fn compile(
        matches: &BTreeMap<String, Cond>,
        any_of: &[BTreeMap<String, Cond>],
        exclude: &[BTreeMap<String, Cond>],
    ) -> Result<Self> {
        Ok(Matcher {
            matches: compile_block(matches)?,
            any_of: any_of
                .iter()
                .map(compile_block)
                .collect::<Result<Vec<_>>>()
                .context("any_of")?,
            exclude: exclude
                .iter()
                .map(compile_block)
                .collect::<Result<Vec<_>>>()
                .context("exclude")?,
        })
    }

    /// True if all `match` conditions hold, one `any_of` block (if any) holds,
    /// and no `exclude` block holds.
    pub fn is_match(&self, v: &Value) -> bool {
        block_matches(&self.matches, v)
            && (self.any_of.is_empty() || self.any_of.iter().any(|b| block_matches(b, v)))
            && !self.exclude.iter().any(|b| block_matches(b, v))
    }
}

/// A compiled rule.
#[derive(Debug, Clone)]
pub struct Rule {
    pub def: RuleDef,
    matcher: Matcher,
}

fn compile_block(b: &BTreeMap<String, Cond>) -> Result<Vec<(String, CCond)>> {
    b.iter()
        .map(|(k, c)| {
            Ok((
                k.clone(),
                CCond::compile(c).with_context(|| format!("field '{k}'"))?,
            ))
        })
        .collect()
}

fn block_matches(block: &[(String, CCond)], v: &Value) -> bool {
    block.iter().all(|(path, c)| c.eval(&lookup(v, path)))
}

impl Rule {
    pub fn compile(def: RuleDef) -> Result<Self> {
        if def.id.trim().is_empty() {
            bail!("rule with empty id");
        }
        let matcher = Matcher::compile(&def.matches, &def.any_of, &def.exclude)
            .with_context(|| format!("rule {}", def.id))?;
        Ok(Rule { def, matcher })
    }

    /// Test against a pre-computed JSON value of the event.
    pub fn matches_value(&self, kind: EventKind, v: &Value) -> bool {
        self.def.enabled
            && (self.def.kinds.is_empty() || self.def.kinds.contains(&kind))
            && self.matcher.is_match(v)
    }

    pub fn matches(&self, e: &Event) -> bool {
        self.matches_value(e.kind, &e.to_value())
    }

    pub fn hit(&self) -> RuleHit {
        RuleHit {
            id: self.def.id.clone(),
            title: self.def.title.clone(),
            severity: self.def.severity,
            mitre: self.def.mitre.clone(),
        }
    }
}

/// Result of evaluating a rule set against one event.
#[derive(Debug, Default)]
pub struct Verdict<'a> {
    pub matched: Vec<&'a Rule>,
}

impl Verdict<'_> {
    /// True if any matched rule says `drop`.
    pub fn dropped(&self) -> bool {
        self.matched.iter().any(|r| r.def.action == Action::Drop)
    }
    /// True if any matched rule says `alert`.
    pub fn alert(&self) -> bool {
        self.matched.iter().any(|r| r.def.action == Action::Alert)
    }
    /// First matched rule with the given action (rules are evaluated in load order).
    pub fn first(&self, a: Action) -> Option<&Rule> {
        self.matched.iter().copied().find(|r| r.def.action == a)
    }
}

/// An ordered, compiled collection of rules.
#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
}

impl RuleSet {
    pub fn from_toml(src: &str) -> Result<Self> {
        let f: RuleFile = toml::from_str(src).context("parsing rule TOML")?;
        let mut rs = RuleSet::default();
        for d in f.rule {
            rs.push(Rule::compile(d)?)?;
        }
        Ok(rs)
    }

    fn push(&mut self, r: Rule) -> Result<()> {
        if self.rules.iter().any(|x| x.def.id == r.def.id) {
            bail!("duplicate rule id {}", r.def.id);
        }
        self.rules.push(r);
        Ok(())
    }

    /// Load a single `.toml` file or every `*.toml` in a directory (sorted by name).
    pub fn load(path: &Path) -> Result<Self> {
        let mut rs = RuleSet::default();
        rs.load_into(path)?;
        Ok(rs)
    }

    /// Load and append (later files may not reuse ids).
    pub fn load_into(&mut self, path: &Path) -> Result<()> {
        let files: Vec<std::path::PathBuf> = if path.is_dir() {
            let mut v: Vec<_> = std::fs::read_dir(path)
                .with_context(|| format!("reading {}", path.display()))?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|x| x == "toml"))
                .collect();
            v.sort();
            v
        } else {
            vec![path.to_path_buf()]
        };
        for f in files {
            let src =
                std::fs::read_to_string(&f).with_context(|| format!("reading {}", f.display()))?;
            let more = RuleSet::from_toml(&src).with_context(|| format!("in {}", f.display()))?;
            for r in more.rules {
                self.push(r)
                    .with_context(|| format!("in {}", f.display()))?;
            }
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Evaluate every rule; returns those that matched, in order.
    pub fn evaluate(&self, e: &Event) -> Verdict<'_> {
        let v = e.to_value();
        Verdict {
            matched: self
                .rules
                .iter()
                .filter(|r| r.matches_value(e.kind, &v))
                .collect(),
        }
    }

    /// Evaluate and annotate the event in place. Returns the verdict.
    pub fn apply(&self, e: &mut Event) -> Verdict<'_> {
        let verdict = self.evaluate(e);
        for r in &verdict.matched {
            if !matches!(r.def.action, Action::Drop | Action::Allow) {
                e.add_rule(r.hit());
            }
        }
        verdict
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{NetInfo, ProcessInfo};

    const RULES: &str = r#"
[[rule]]
id = "T-1"
title = "shell from browser"
severity = "high"
kinds = ["process_exec"]
mitre = ["T1059.004"]
[rule.match]
"process.exe" = { glob = ["/usr/bin/*sh"] }
"parent.comm" = { any_ci = ["Firefox", "chromium"] }
[[rule.exclude]]
"process.cmdline" = { contains = ["--VERSION"] }

[[rule]]
id = "T-2"
title = "public outbound on odd port"
kinds = ["net_connect"]
action = "log"
[rule.match]
"net.dst_ip" = { cidr = ["10.0.0.0/8", "192.168.0.0/16"], not = true }
"net.dst_port" = { gt = 1024 }

[[rule]]
id = "T-3"
title = "noise"
action = "drop"
[rule.match]
"process.comm" = { regex = ["^kworker"] }
"#;

    fn exec(exe: &str, parent: &str, cmd: &str) -> Event {
        let mut e = Event::new("t", EventKind::ProcessExec);
        e.process = Some(ProcessInfo {
            pid: 2,
            exe: exe.into(),
            cmdline: cmd.into(),
            comm: "x".into(),
            ..Default::default()
        });
        e.parent = Some(ProcessInfo {
            pid: 1,
            comm: parent.into(),
            ..Default::default()
        });
        e
    }

    #[test]
    fn match_and_exclude() {
        let rs = RuleSet::from_toml(RULES).unwrap();
        assert_eq!(rs.len(), 3);
        let mut e = exec("/usr/bin/bash", "firefox", "bash -c id");
        let v = rs.apply(&mut e);
        assert_eq!(v.matched.len(), 1);
        assert!(v.alert());
        assert_eq!(e.severity, Severity::High);
        assert_eq!(e.rules[0].mitre, vec!["T1059.004"]);

        let e2 = exec("/usr/bin/bash", "firefox", "bash --version");
        assert!(rs.evaluate(&e2).matched.is_empty());
        let e3 = exec("/usr/bin/python3", "firefox", "python3");
        assert!(rs.evaluate(&e3).matched.is_empty());
    }

    #[test]
    fn cidr_not_and_numeric() {
        let rs = RuleSet::from_toml(RULES).unwrap();
        let mut e = Event::new("t", EventKind::NetConnect);
        e.net = Some(NetInfo {
            proto: "tcp".into(),
            dst_ip: "8.8.8.8".into(),
            dst_port: 4444,
            ..Default::default()
        });
        let v = rs.evaluate(&e);
        assert_eq!(v.matched.len(), 1);
        assert!(!v.alert());
        e.net.as_mut().unwrap().dst_ip = "192.168.1.1".into();
        assert!(rs.evaluate(&e).matched.is_empty());
        e.net.as_mut().unwrap().dst_ip = "8.8.8.8".into();
        e.net.as_mut().unwrap().dst_port = 443;
        assert!(rs.evaluate(&e).matched.is_empty());
    }

    #[test]
    fn drop_and_kinds_wildcard() {
        let rs = RuleSet::from_toml(RULES).unwrap();
        let mut e = Event::new("t", EventKind::ProcessExit);
        e.process = Some(ProcessInfo {
            pid: 9,
            comm: "kworker/0:1".into(),
            ..Default::default()
        });
        let v = rs.apply(&mut e);
        assert!(v.dropped());
        assert!(e.rules.is_empty(), "drop rules do not annotate");
    }

    #[test]
    fn exists_and_array_paths() {
        let rs = RuleSet::from_toml(
            r#"
[[rule]]
id = "A"
title = "has rule T-9 and a file"
[rule.match]
"rules.id" = { any = ["T-9"] }
"file" = { exists = true }
"#,
        )
        .unwrap();
        let mut e = Event::new("t", EventKind::FileCreate);
        e.rules.push(RuleHit {
            id: "T-9".into(),
            title: "".into(),
            severity: Severity::Low,
            mitre: vec![],
        });
        assert!(rs.evaluate(&e).matched.is_empty());
        e.file = Some(crate::event::FileInfo {
            path: "/tmp/x".into(),
            ..Default::default()
        });
        assert_eq!(rs.evaluate(&e).matched.len(), 1);
    }

    #[test]
    fn any_of_blocks() {
        let rs = RuleSet::from_toml(
            r#"
[[rule]]
id = "F"
title = "shadow touched"
kinds = ["file_modify", "file_rename"]
[[rule.any_of]]
"file.path" = { any = ["/etc/shadow"] }
[[rule.any_of]]
"file.target" = { any = ["/etc/shadow"] }
"#,
        )
        .unwrap();
        let mut e = Event::new("t", EventKind::FileRename);
        e.file = Some(crate::event::FileInfo {
            path: "/etc/nshadow".into(),
            target: Some("/etc/shadow".into()),
            sha256: None,
        });
        assert_eq!(rs.evaluate(&e).matched.len(), 1);
        e.file.as_mut().unwrap().target = Some("/etc/other".into());
        assert!(rs.evaluate(&e).matched.is_empty());
    }

    #[test]
    fn errors_are_reported() {
        assert!(
            RuleSet::from_toml("[[rule]]\nid='x'\ntitle='t'\n[rule.match]\n'a'={regex=['(']}")
                .is_err()
        );
        assert!(
            RuleSet::from_toml("[[rule]]\nid='x'\ntitle='t'\n[[rule]]\nid='x'\ntitle='u'").is_err()
        );
        assert!(RuleSet::from_toml("[[rule]]\nid='x'\ntitle='t'\nbogus=1").is_err());
    }
}

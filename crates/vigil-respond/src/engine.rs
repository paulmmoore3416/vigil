//! Policy and bookkeeping: validate a request, hold it for approval, carry it
//! out, record it, undo it.

use crate::actuate::{self, FileId};
use crate::config::{globs, Playbook, PlaybookAction, RespondConfig};
use crate::incidents::{Evidence, Incident};
use anyhow::{bail, Context, Result};
use globset::GlobSet;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use vigil_core::event::{Decision, FileInfo, NetInfo, ProcessInfo, RuleHit};
use vigil_core::net::{is_private, unmap, Cidr};
use vigil_core::output::JsonlWriter;
use vigil_core::procfs::Proc;
use vigil_core::{Event, EventKind, Severity};

/// Finished actions kept in the state file (the full log is `respond.jsonl`).
const KEEP_FINISHED: usize = 500;
/// Targets one playbook may act on per incident.
const MAX_TARGETS: usize = 5;

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Request {
    FreezeProcess { pid: i32 },
    KillProcess { pid: i32 },
    QuarantineFile { path: PathBuf },
    BlockIp { ip: String, ttl_secs: Option<u64> },
    Undo { id: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    FreezeProcess,
    KillProcess,
    QuarantineFile,
    BlockIp,
    Undo,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::FreezeProcess => "freeze_process",
            Kind::KillProcess => "kill_process",
            Kind::QuarantineFile => "quarantine_file",
            Kind::BlockIp => "block_ip",
            Kind::Undo => "undo",
        }
    }
}

/// The target as it was identified when the action was requested.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Target {
    Process {
        pid: i32,
        start_ticks: u64,
        comm: String,
        exe: String,
        cmdline: String,
        user: Option<String>,
    },
    File(FileId),
    Ip {
        ip: IpAddr,
        ttl_secs: u64,
    },
    Action {
        id: u64,
        what: String,
    },
}

impl Target {
    pub fn describe(&self) -> String {
        match self {
            Target::Process { pid, exe, .. } => format!("{exe} (pid {pid})"),
            Target::File(f) => f.path.display().to_string(),
            Target::Ip { ip, .. } => ip.to_string(),
            Target::Action { id, what } => format!("#{id} {what}"),
        }
    }

    /// Same thing being acted on, ignoring details such as the block time.
    fn same(&self, o: &Target) -> bool {
        match (self, o) {
            (Target::Ip { ip: a, .. }, Target::Ip { ip: b, .. }) => a == b,
            (a, b) => a == b,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Waiting for `vigil-respond approve`.
    Pending,
    /// Written before acting, so an interrupted action is visible afterwards.
    Executing,
    /// Would have been done; dry-run is on.
    DryRun,
    /// Done and, if reversible, still in force.
    Done,
    Failed,
    Denied,
    /// Nobody approved it in time.
    Expired,
    /// The block ran out or the frozen process is gone.
    Ended,
    Undone,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pending => "pending",
            Status::Executing => "executing",
            Status::DryRun => "dry_run",
            Status::Done => "done",
            Status::Failed => "failed",
            Status::Denied => "denied",
            Status::Expired => "expired",
            Status::Ended => "ended",
            Status::Undone => "undone",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Action {
    pub id: u64,
    pub kind: Kind,
    pub target: Target,
    pub status: Status,
    /// Text from the requester. Untrusted: it may quote attacker-controlled data.
    pub reason: String,
    pub requested_by: String,
    pub approved_by: Option<String>,
    pub incident: Option<i64>,
    /// First evidence of that incident (unix ms); used for time-to-contain.
    pub detected_ts: Option<i64>,
    pub created_ts: i64,
    pub finished_ts: Option<i64>,
    pub expires_ts: Option<i64>,
    pub message: String,
}

impl Action {
    /// Changed something that is still in force.
    pub fn active(&self) -> bool {
        self.status == Status::Done
            && matches!(
                self.kind,
                Kind::FreezeProcess | Kind::QuarantineFile | Kind::BlockIp
            )
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct State {
    next_id: u64,
    /// Last Sentinel incident seen by the playbooks.
    incident_cursor: Option<i64>,
    actions: Vec<Action>,
    /// Outcomes since installation.
    counters: BTreeMap<String, u64>,
    /// Start times of recent automatic actions (rate limit).
    auto_ts: Vec<i64>,
}

/// Who is asking, and how the request may proceed.
#[derive(Debug, Clone, Default)]
pub struct Origin {
    pub by: String,
    pub reason: String,
    pub incident: Option<i64>,
    pub detected_ts: Option<i64>,
    /// Carry it out now rather than waiting for approval.
    pub immediate: bool,
}

pub struct Engine {
    pub cfg: RespondConfig,
    protected_exes: GlobSet,
    protected_paths: GlobSet,
    allow: Vec<Cidr>,
    st: State,
    log: JsonlWriter,
}

pub fn now() -> i64 {
    chrono::Local::now().timestamp_millis()
}

/// Drop control characters (terminal escapes) and bound the length.
pub fn clean(s: &str, max: usize) -> String {
    let s: String = s.chars().filter(|c| !c.is_control()).collect();
    vigil_core::event::truncate(&s, max)
}

fn write_atomic(path: &Path, data: &[u8], sync: bool) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("writing {}", tmp.display()))?;
    f.write_all(data)?;
    if sync {
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

impl Engine {
    pub fn new(cfg: RespondConfig) -> Result<Self> {
        cfg.validate()?;
        let mut st: State = match std::fs::read(&cfg.state) {
            Ok(b) => serde_json::from_slice(&b)
                .with_context(|| format!("parsing {}", cfg.state.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::default(),
            Err(e) => return Err(e).with_context(|| format!("reading {}", cfg.state.display())),
        };
        for a in st.actions.iter_mut() {
            if a.status == Status::Executing {
                a.status = Status::Failed;
                a.message = "interrupted while executing; check the target by hand".into();
            }
        }
        Ok(Engine {
            protected_exes: globs(&cfg.protected_exes)?,
            protected_paths: globs(&cfg.protected_paths)?,
            allow: cfg
                .allow_ips
                .iter()
                .filter_map(|a| a.parse().ok())
                .collect(),
            log: JsonlWriter::open(&cfg.events, 20 * 1024 * 1024, 5, 0o640)?,
            st,
            cfg,
        })
    }

    fn save(&mut self) -> Result<()> {
        let keep = |a: &Action| a.active() || matches!(a.status, Status::Pending);
        let mut excess = self
            .st
            .actions
            .iter()
            .filter(|a| !keep(a))
            .count()
            .saturating_sub(KEEP_FINISHED);
        self.st.actions.retain(|a| {
            if excess > 0 && !keep(a) {
                excess -= 1;
                return false;
            }
            true
        });
        write_atomic(&self.cfg.state, &serde_json::to_vec(&self.st)?, true)
    }

    fn vault(&self, id: u64) -> PathBuf {
        self.cfg.quarantine.join(format!("{id}.bin"))
    }

    pub fn get(&self, id: u64) -> Option<&Action> {
        self.st.actions.iter().find(|a| a.id == id)
    }

    fn get_mut(&mut self, id: u64) -> Result<&mut Action> {
        self.st
            .actions
            .iter_mut()
            .find(|a| a.id == id)
            .with_context(|| format!("no action #{id}"))
    }

    #[cfg(test)]
    pub fn actions(&self) -> &[Action] {
        &self.st.actions
    }

    // ------------------------------------------------------------ policy

    fn resolve_process(&self, pid: i32) -> Result<Target> {
        if pid <= 1 || pid == std::process::id() as i32 {
            bail!("pid {pid} is protected");
        }
        let p = Proc::new("/proc")
            .process_info(pid)
            .with_context(|| format!("no process {pid}"))?;
        if p.exe.is_empty() {
            bail!("pid {pid} is a kernel thread or its executable is unreadable");
        }
        let exe = p.exe.trim_end_matches(" (deleted)");
        if self.protected_exes.is_match(exe) {
            bail!("{exe} is protected (protected_exes)");
        }
        Ok(Target::Process {
            pid,
            start_ticks: p.start_ticks,
            comm: clean(&p.comm, 64),
            exe: clean(&p.exe, 512),
            cmdline: clean(&p.cmdline, 512),
            user: p.user,
        })
    }

    fn resolve_file(&self, path: &Path) -> Result<Target> {
        let id = actuate::inspect(path, self.cfg.max_file_mb * 1024 * 1024)?;
        // Checked on the resolved path: a symlink cannot smuggle a target in.
        if !self
            .cfg
            .quarantine_roots
            .iter()
            .any(|r| id.path.starts_with(r))
        {
            bail!("{} is outside quarantine_roots", id.path.display());
        }
        if self.protected_paths.is_match(&id.path) {
            bail!("{} is protected (protected_paths)", id.path.display());
        }
        Ok(Target::File(id))
    }

    fn resolve_ip(&self, ip: &str, ttl: Option<u64>) -> Result<Target> {
        let ip = unmap(ip.trim().parse::<IpAddr>().context("not an IP address")?);
        if is_private(ip) || ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() {
            bail!("{ip} is a private or local address");
        }
        if self.allow.iter().any(|c| c.contains(ip)) {
            bail!("{ip} is allow-listed (allow_ips)");
        }
        let ttl_secs = ttl.unwrap_or(self.cfg.block_ttl_secs);
        if ttl_secs == 0 || ttl_secs > self.cfg.max_block_ttl_secs {
            bail!(
                "block time must be 1–{} seconds",
                self.cfg.max_block_ttl_secs
            );
        }
        Ok(Target::Ip { ip, ttl_secs })
    }

    fn resolve(&self, r: &Request) -> Result<(Kind, Target)> {
        Ok(match r {
            Request::FreezeProcess { pid } => (Kind::FreezeProcess, self.resolve_process(*pid)?),
            Request::KillProcess { pid } => (Kind::KillProcess, self.resolve_process(*pid)?),
            Request::QuarantineFile { path } => (Kind::QuarantineFile, self.resolve_file(path)?),
            Request::BlockIp { ip, ttl_secs } => (Kind::BlockIp, self.resolve_ip(ip, *ttl_secs)?),
            Request::Undo { id } => {
                let a = self.get(*id).with_context(|| format!("no action #{id}"))?;
                if !a.active() {
                    bail!(
                        "#{id} ({}, {}) cannot be undone",
                        a.kind.as_str(),
                        a.status.as_str()
                    );
                }
                let what = format!("{} {}", a.kind.as_str(), a.target.describe());
                (Kind::Undo, Target::Action { id: *id, what })
            }
        })
    }

    // ------------------------------------------------------------ lifecycle

    pub fn submit(&mut self, r: &Request, o: Origin) -> Result<Action> {
        self.expire()?;
        let res = self.resolve(r).and_then(|(kind, target)| {
            if let Some(a) = self.st.actions.iter().find(|a| {
                a.kind == kind
                    && a.target.same(&target)
                    && (a.active() || a.status == Status::Pending)
            }) {
                bail!("already {} as #{}", a.status.as_str(), a.id);
            }
            Ok((kind, target))
        });
        let (kind, target) = match res {
            Ok(x) => x,
            Err(e) => {
                self.count("refused");
                self.save()?;
                let mut ev = Event::new("vigil-respond", EventKind::ResponseAction);
                ev.decision = Some(Decision {
                    verdict: "refused".into(),
                    latency_us: 0,
                });
                ev.message = Some(clean(&format!("refused request by {}: {e:#}", o.by), 400));
                self.log.write(&ev)?;
                return Err(e);
            }
        };
        // Undoing is allowed in dry-run so that earlier live actions stay reversible.
        let dry = self.cfg.dry_run && kind != Kind::Undo;
        let pending = self
            .st
            .actions
            .iter()
            .filter(|a| a.status == Status::Pending);
        if !dry && !o.immediate && pending.count() >= self.cfg.max_pending {
            bail!("too many pending requests; approve or deny some first");
        }
        self.st.next_id += 1;
        let id = self.st.next_id;
        self.st.actions.push(Action {
            id,
            kind,
            target,
            status: Status::Pending,
            reason: clean(&o.reason, 300),
            approved_by: o.immediate.then(|| o.by.clone()),
            requested_by: o.by,
            incident: o.incident,
            detected_ts: o.detected_ts,
            created_ts: now(),
            finished_ts: None,
            expires_ts: None,
            message: String::new(),
        });
        if dry {
            self.finish(id, Status::DryRun, "dry-run: nothing was changed".into())?;
        } else if o.immediate {
            self.execute(id)?;
        } else {
            self.save()?;
            self.record(id)?;
        }
        Ok(self.get_mut(id)?.clone())
    }

    fn pending(&mut self, id: u64) -> Result<&mut Action> {
        self.expire()?;
        let a = self.get_mut(id)?;
        if a.status != Status::Pending {
            bail!("#{id} is {}, not pending", a.status.as_str());
        }
        Ok(a)
    }

    pub fn approve(&mut self, id: u64, by: &str) -> Result<Action> {
        let a = self.pending(id)?;
        a.approved_by = Some(by.to_string());
        let undo = a.kind == Kind::Undo;
        if self.cfg.dry_run && !undo {
            self.finish(id, Status::DryRun, "dry-run: nothing was changed".into())?;
        } else {
            self.execute(id)?;
        }
        Ok(self.get_mut(id)?.clone())
    }

    pub fn deny(&mut self, id: u64, by: &str) -> Result<Action> {
        self.pending(id)?;
        self.finish(id, Status::Denied, format!("denied by {by}"))?;
        Ok(self.get_mut(id)?.clone())
    }

    fn execute(&mut self, id: u64) -> Result<()> {
        // Persist first: if this fails, nothing has been touched.
        self.get_mut(id)?.status = Status::Executing;
        self.save()?;
        match self.act(id) {
            Ok(msg) => self.finish(id, Status::Done, msg),
            Err(e) => self.finish(id, Status::Failed, format!("{e:#}")),
        }
    }

    fn act(&mut self, id: u64) -> Result<String> {
        let a = self.get_mut(id)?.clone();
        match (&a.kind, &a.target) {
            (
                Kind::FreezeProcess,
                Target::Process {
                    pid, start_ticks, ..
                },
            ) => {
                actuate::signal(*pid, *start_ticks, libc::SIGSTOP)?;
                Ok("process frozen".into())
            }
            (
                Kind::KillProcess,
                Target::Process {
                    pid, start_ticks, ..
                },
            ) => {
                actuate::signal(*pid, *start_ticks, libc::SIGKILL)?;
                Ok("process killed".into())
            }
            (Kind::QuarantineFile, Target::File(f)) => {
                actuate::quarantine(f, &self.vault(id), self.cfg.max_file_mb * 1024 * 1024)?;
                Ok(format!("moved to {}", self.vault(id).display()))
            }
            (Kind::BlockIp, Target::Ip { ip, ttl_secs }) => {
                actuate::block(&self.cfg.nft, *ip, *ttl_secs)?;
                self.get_mut(id)?.expires_ts = Some(now() + *ttl_secs as i64 * 1000);
                Ok(format!("blocked for {ttl_secs} s"))
            }
            (Kind::Undo, Target::Action { id: of, .. }) => {
                let t = self.get(*of).context("original action is gone")?.clone();
                if !t.active() {
                    bail!("#{of} is {} already", t.status.as_str());
                }
                match &t.target {
                    Target::Process {
                        pid, start_ticks, ..
                    } => actuate::signal(*pid, *start_ticks, libc::SIGCONT)?,
                    Target::File(f) => actuate::restore(f, &self.vault(*of))?,
                    Target::Ip { ip, .. } => actuate::unblock(&self.cfg.nft, *ip)?,
                    Target::Action { .. } => bail!("cannot undo an undo"),
                }
                let o = self.get_mut(*of)?;
                o.status = Status::Undone;
                o.message = format!("undone by #{id}");
                Ok(format!("reverted #{of}"))
            }
            _ => bail!("inconsistent action"),
        }
    }

    fn count(&mut self, k: &str) {
        *self.st.counters.entry(k.into()).or_default() += 1;
    }

    fn finish(&mut self, id: u64, s: Status, message: String) -> Result<()> {
        let a = self.get_mut(id)?;
        a.status = s;
        a.message = message;
        a.finished_ts = Some(now());
        self.count(s.as_str());
        self.save()?;
        self.record(id)
    }

    /// Append the action's current state to the audit log (Vigil event schema).
    fn record(&mut self, id: u64) -> Result<()> {
        let a = self.get_mut(id)?.clone();
        let mut e = Event::new("vigil-respond", EventKind::ResponseAction);
        e.severity = match a.status {
            Status::Done | Status::Failed => Severity::Medium,
            Status::Pending => Severity::Low,
            _ => Severity::Info,
        };
        match &a.target {
            Target::Process {
                pid,
                start_ticks,
                comm,
                exe,
                cmdline,
                user,
            } => {
                e.process = Some(ProcessInfo {
                    pid: *pid,
                    start_ticks: *start_ticks,
                    comm: comm.clone(),
                    exe: exe.clone(),
                    cmdline: cmdline.clone(),
                    user: user.clone(),
                    ..Default::default()
                })
            }
            Target::File(f) => {
                e.file = Some(FileInfo {
                    path: f.path.display().to_string(),
                    target: None,
                    sha256: Some(f.sha256.clone()),
                })
            }
            Target::Ip { ip, .. } => {
                e.net = Some(NetInfo {
                    dst_ip: ip.to_string(),
                    direction: "unknown".into(),
                    ..Default::default()
                })
            }
            Target::Action { .. } => {}
        }
        e.decision = Some(Decision {
            verdict: a.status.as_str().into(),
            latency_us: 0,
        });
        e.rules = vec![RuleHit {
            id: format!("RESPOND-{id}"),
            title: format!("Response: {}", a.kind.as_str().replace('_', " ")),
            severity: e.severity,
            mitre: vec![],
        }];
        let who = match &a.approved_by {
            Some(b) if *b != a.requested_by => format!("{}, approved by {b}", a.requested_by),
            _ => a.requested_by.clone(),
        };
        let sep = if a.message.is_empty() { "" } else { ": " };
        e.message = Some(clean(
            &format!(
                "{} #{id} {} {}{sep}{} [{who}]",
                a.status.as_str(),
                a.kind.as_str(),
                a.target.describe(),
                a.message
            ),
            600,
        ));
        self.log.write(&e)
    }

    /// Retire stale requests, elapsed blocks and frozen processes that are gone.
    pub fn expire(&mut self) -> Result<()> {
        let t = now();
        let ttl = self.cfg.pending_ttl_secs as i64 * 1000;
        let proc = Proc::new("/proc");
        let mut done = Vec::new();
        for a in &self.st.actions {
            match (&a.status, &a.target) {
                (Status::Pending, _) if t - a.created_ts > ttl => {
                    done.push((a.id, Status::Expired, "not approved in time"))
                }
                (Status::Done, _) if a.active() && a.expires_ts.is_some_and(|e| e <= t) => {
                    done.push((a.id, Status::Ended, "block time is over"))
                }
                (
                    Status::Done,
                    Target::Process {
                        pid, start_ticks, ..
                    },
                ) if a.active() && proc.stat(*pid).map(|s| s.starttime) != Some(*start_ticks) => {
                    done.push((a.id, Status::Ended, "process is gone"))
                }
                _ => {}
            }
        }
        for (id, s, m) in done {
            // Keep the time of containment for the metrics.
            let at = self.get_mut(id)?.finished_ts;
            self.finish(id, s, m.into())?;
            if s == Status::Ended {
                self.get_mut(id)?.finished_ts = at;
            }
        }
        Ok(())
    }

    /// Put active blocks back after a reboot flushed the firewall.
    pub fn reapply_blocks(&mut self) {
        let t = now();
        for a in self.st.actions.iter().filter(|a| a.active()) {
            if let (Target::Ip { ip, .. }, Some(e)) = (&a.target, a.expires_ts) {
                let left = (e - t) / 1000;
                if left > 0 {
                    if let Err(e) = actuate::block(&self.cfg.nft, *ip, left as u64) {
                        tracing::error!("re-applying block #{} {ip}: {e:#}", a.id);
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------ playbooks

    pub fn incident_cursor(&self) -> Option<i64> {
        self.st.incident_cursor
    }

    pub fn set_incident_cursor(&mut self, id: i64) -> Result<()> {
        if self.st.incident_cursor != Some(id) {
            self.st.incident_cursor = Some(id);
            self.save()?;
        }
        Ok(())
    }

    pub fn on_incident(&mut self, i: &Incident) {
        let books: Vec<Playbook> = self
            .cfg
            .playbooks
            .iter()
            .filter(|p| p.enabled && p.rules.contains(&i.rule_id) && i.severity >= p.min_severity)
            .cloned()
            .collect();
        for p in books {
            for r in targets(p.action, &i.evidence) {
                let t = now();
                self.st.auto_ts.retain(|x| t - x < 3_600_000);
                let mut immediate = p.auto;
                if immediate && !self.cfg.dry_run {
                    if self.st.auto_ts.len() >= self.cfg.max_auto_per_hour {
                        tracing::warn!("{}: hourly limit reached, asking for approval", p.id);
                        immediate = false;
                    } else {
                        self.st.auto_ts.push(t);
                    }
                }
                let o = Origin {
                    by: format!("playbook:{}", p.id),
                    reason: format!("{} {}", i.rule_id, i.title),
                    incident: Some(i.id),
                    detected_ts: Some(i.first_ts),
                    immediate,
                };
                match self.submit(&r, o) {
                    Ok(a) => tracing::info!(
                        "{} incident #{}: action #{} {}",
                        p.id,
                        i.id,
                        a.id,
                        a.status.as_str()
                    ),
                    Err(e) => tracing::warn!("{} incident #{}: {e:#}", p.id, i.id),
                }
            }
        }
    }

    // ------------------------------------------------------------ dashboard

    pub fn snapshot(&self) -> serde_json::Value {
        let pick = |f: &dyn Fn(&&Action) -> bool| -> Vec<&Action> {
            self.st.actions.iter().rev().filter(f).collect()
        };
        let contain: Vec<i64> = self
            .st
            .actions
            .iter()
            .filter(|a| {
                a.kind != Kind::Undo
                    && matches!(a.status, Status::Done | Status::Ended | Status::Undone)
            })
            .filter_map(|a| Some((a.finished_ts? - a.detected_ts?).max(0)))
            .collect();
        json!({
            "dry_run": self.cfg.dry_run,
            "counters": self.st.counters,
            "mean_contain_ms": (!contain.is_empty())
                .then(|| contain.iter().sum::<i64>() / contain.len() as i64),
            "pending": pick(&|a| a.status == Status::Pending),
            "active": pick(&|a| a.active()),
            "recent": pick(&|_| true).into_iter().take(50).collect::<Vec<_>>(),
            "playbooks": self.cfg.playbooks,
        })
    }

    pub fn write_status(&self, path: &Path) -> Result<()> {
        write_atomic(path, &serde_json::to_vec(&self.snapshot())?, false)
    }
}

/// What a playbook should act on, taken from the incident's evidence.
fn targets(action: PlaybookAction, evidence: &[Evidence]) -> Vec<Request> {
    let proc = Proc::new("/proc");
    let mut seen = Vec::new();
    let mut out = Vec::new();
    for e in evidence.iter().filter(|e| e.source != "vigil-respond") {
        let mut add = |key: String, r: Request| {
            if out.len() < MAX_TARGETS && !seen.contains(&key) {
                seen.push(key);
                out.push(r);
            }
        };
        match action {
            PlaybookAction::FreezeProcess => {
                // Only the very process in the evidence, never a reused pid.
                let (Some(pid), Some(start)) = (e.pid, e.start_ticks) else {
                    continue;
                };
                if proc.stat(pid).is_some_and(|s| s.starttime == start) {
                    add(pid.to_string(), Request::FreezeProcess { pid });
                }
            }
            PlaybookAction::QuarantineFile => {
                if let Some(x) = e.exe.as_ref().filter(|x| x.starts_with('/')) {
                    let path = PathBuf::from(x);
                    add(x.clone(), Request::QuarantineFile { path });
                }
            }
            PlaybookAction::BlockIp => {
                for ip in [&e.src_ip, &e.dst_ip].into_iter().flatten() {
                    if ip.parse::<IpAddr>().is_ok_and(|i| !is_private(unmap(i))) {
                        let r = Request::BlockIp {
                            ip: ip.clone(),
                            ttl_secs: None,
                        };
                        add(ip.clone(), r);
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Child, Command};

    struct T {
        dir: tempfile::TempDir,
        e: Engine,
    }

    fn setup(dry_run: bool) -> T {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().canonicalize().unwrap();
        std::fs::create_dir(p.join("files")).unwrap();
        let nft = p.join("nft");
        std::fs::write(&nft, format!("#!/bin/sh\ncat >> {}/nft.log\n", p.display())).unwrap();
        std::fs::set_permissions(&nft, PermissionsExt::from_mode(0o755)).unwrap();
        let cfg = RespondConfig {
            dry_run,
            state: p.join("state.json"),
            quarantine: p.join("vault"),
            events: p.join("respond.jsonl"),
            quarantine_roots: vec![p.join("files")],
            protected_paths: vec!["**/keep*".into()],
            nft,
            ..Default::default()
        };
        T {
            e: Engine::new(cfg).unwrap(),
            dir,
        }
    }

    fn root() -> Origin {
        Origin {
            by: "root".into(),
            immediate: true,
            ..Default::default()
        }
    }
    fn agent() -> Origin {
        Origin {
            by: "mcp".into(),
            ..Default::default()
        }
    }

    struct Reap(Child);
    impl Drop for Reap {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    fn sleeper() -> (Reap, i32) {
        let c = Command::new("sleep").arg("60").spawn().unwrap();
        let pid = c.id() as i32;
        (Reap(c), pid)
    }
    fn state(pid: i32) -> char {
        std::thread::sleep(std::time::Duration::from_millis(50));
        Proc::new("/proc").stat(pid).unwrap().state
    }

    #[test]
    fn request_waits_for_approval_then_undo() {
        let mut t = setup(false);
        let (_c, pid) = sleeper();
        let a =
            t.e.submit(&Request::FreezeProcess { pid }, agent())
                .unwrap();
        assert_eq!(a.status, Status::Pending);
        assert_ne!(state(pid), 'T');
        // Asking twice does not pile up.
        assert!(t
            .e
            .submit(&Request::FreezeProcess { pid }, agent())
            .is_err());
        assert_eq!(t.e.approve(a.id, "root").unwrap().status, Status::Done);
        assert_eq!(state(pid), 'T');
        assert!(t.e.approve(a.id, "root").is_err());
        let u = t.e.submit(&Request::Undo { id: a.id }, root()).unwrap();
        assert_eq!(u.status, Status::Done);
        assert_ne!(state(pid), 'T');
        assert_eq!(t.e.get(a.id).unwrap().status, Status::Undone);
    }

    #[test]
    fn dry_run_changes_nothing() {
        let mut t = setup(true);
        let (_c, pid) = sleeper();
        let f = t.e.cfg.quarantine_roots[0].join("x");
        std::fs::write(&f, "x").unwrap();
        for r in [
            Request::KillProcess { pid },
            Request::QuarantineFile { path: f.clone() },
            Request::BlockIp {
                ip: "203.0.113.9".into(),
                ttl_secs: None,
            },
        ] {
            assert_eq!(t.e.submit(&r, root()).unwrap().status, Status::DryRun);
        }
        assert_ne!(state(pid), 'Z');
        assert!(f.exists());
        assert!(!t.dir.path().join("nft.log").exists());
    }

    #[test]
    fn a_reused_pid_is_not_signalled() {
        let (_c, pid) = sleeper();
        let start = Proc::new("/proc").stat(pid).unwrap().starttime;
        assert!(actuate::signal(pid, start + 1, libc::SIGKILL).is_err());
        assert_ne!(state(pid), 'Z');
    }

    #[test]
    fn protected_targets_are_refused() {
        let mut t = setup(false);
        for pid in [0, 1, -1, std::process::id() as i32] {
            assert!(t.e.submit(&Request::KillProcess { pid }, root()).is_err());
        }
        let exes = &t.e.protected_exes;
        for x in [
            "/usr/lib/systemd/systemd-logind",
            "/usr/sbin/sshd",
            "/usr/bin/gnome-shell",
            "/usr/local/bin/vigil-mon",
        ] {
            assert!(exes.is_match(x), "{x}");
        }
        assert!(!exes.is_match("/tmp/sshd"));
        t.e.allow = vec!["203.0.113.0/24".parse().unwrap()];
        for ip in [
            "192.168.1.1",
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "203.0.113.7",
            "x; drop",
        ] {
            let r = Request::BlockIp {
                ip: ip.into(),
                ttl_secs: None,
            };
            assert!(t.e.submit(&r, root()).is_err(), "{ip}");
        }
        assert_eq!(t.e.st.counters["refused"], 10);
    }

    #[test]
    fn quarantine_and_restore() {
        let mut t = setup(false);
        let dir = t.e.cfg.quarantine_roots[0].clone();
        let f = dir.join("evil");
        std::fs::write(&f, "payload").unwrap();
        std::fs::set_permissions(&f, PermissionsExt::from_mode(0o4755)).unwrap();
        let a =
            t.e.submit(&Request::QuarantineFile { path: f.clone() }, root())
                .unwrap();
        assert_eq!(a.status, Status::Done, "{}", a.message);
        assert!(!f.exists());
        let v = t.e.vault(a.id);
        assert_eq!(
            std::fs::metadata(&v).unwrap().permissions().mode() & 0o777,
            0o400
        );
        // Something new at the old path is not overwritten.
        std::fs::write(&f, "new").unwrap();
        let u = t.e.submit(&Request::Undo { id: a.id }, root()).unwrap();
        assert_eq!(u.status, Status::Failed);
        assert_eq!(std::fs::read(&f).unwrap(), b"new");
        std::fs::remove_file(&f).unwrap();
        let u = t.e.submit(&Request::Undo { id: a.id }, root()).unwrap();
        assert_eq!(u.status, Status::Done, "{}", u.message);
        assert_eq!(std::fs::read(&f).unwrap(), b"payload");
        assert_eq!(
            std::fs::metadata(&f).unwrap().permissions().mode() & 0o7777,
            0o755
        );
    }

    #[test]
    fn quarantine_resists_path_tricks() {
        let mut t = setup(false);
        let dir = t.e.cfg.quarantine_roots[0].clone();
        let outside = t.dir.path().canonicalize().unwrap().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("victim"), "v").unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("d")).unwrap();
        std::os::unix::fs::symlink(outside.join("victim"), dir.join("link")).unwrap();
        std::fs::write(dir.join("keep.txt"), "k").unwrap();
        for p in [
            dir.join("d/victim"),
            dir.join("link"),
            dir.join("keep.txt"),
            dir.join("../outside/victim"),
            dir.clone(),
            "relative".into(),
        ] {
            let r = Request::QuarantineFile { path: p.clone() };
            assert!(t.e.submit(&r, root()).is_err(), "{}", p.display());
        }
        // Changed between request and approval.
        let f = dir.join("swap");
        std::fs::write(&f, "one").unwrap();
        let r = Request::QuarantineFile { path: f.clone() };
        let a = t.e.submit(&r, agent()).unwrap();
        std::fs::write(&f, "two").unwrap();
        assert_eq!(t.e.approve(a.id, "root").unwrap().status, Status::Failed);
        assert!(f.exists());
        // Restoring through a directory that became a symlink is refused.
        let sub = dir.join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("cron"), "job").unwrap();
        let r = Request::QuarantineFile {
            path: sub.join("cron"),
        };
        let a = t.e.submit(&r, root()).unwrap();
        std::fs::remove_dir(&sub).unwrap();
        std::os::unix::fs::symlink(&outside, &sub).unwrap();
        let u = t.e.submit(&Request::Undo { id: a.id }, root()).unwrap();
        assert_eq!(u.status, Status::Failed);
        assert!(!outside.join("cron").exists());
    }

    #[test]
    fn block_expires_and_survives_restart() {
        let mut t = setup(false);
        let r = Request::BlockIp {
            ip: "::ffff:203.0.113.9".into(),
            ttl_secs: Some(60),
        };
        let a = t.e.submit(&r, root()).unwrap();
        assert_eq!(a.status, Status::Done, "{}", a.message);
        let log = std::fs::read_to_string(t.dir.path().join("nft.log")).unwrap();
        assert!(log.contains("blocked4 { 203.0.113.9 timeout 60s }"));
        let mut e = Engine::new(t.e.cfg.clone()).unwrap();
        assert!(e.get(a.id).unwrap().active());
        e.get_mut(a.id).unwrap().expires_ts = Some(now() - 1);
        e.expire().unwrap();
        assert_eq!(e.get(a.id).unwrap().status, Status::Ended);
    }

    fn incident(id: i64, ip: &str) -> Incident {
        Incident {
            id,
            rule_id: "VS-1006".into(),
            title: "t".into(),
            severity: Severity::High,
            first_ts: now() - 2000,
            last_ts: now(),
            evidence: vec![Evidence {
                source: "honeypot".into(),
                src_ip: Some(ip.into()),
                dst_ip: Some("192.168.1.20".into()),
                ..Default::default()
            }],
        }
    }

    #[test]
    fn playbooks_respect_enabled_auto_and_the_hourly_limit() {
        let mut t = setup(false);
        t.e.cfg.max_auto_per_hour = 1;
        t.e.cfg.playbooks = vec![Playbook {
            id: "PB".into(),
            rules: vec!["VS-1006".into()],
            action: PlaybookAction::BlockIp,
            min_severity: Severity::High,
            enabled: false,
            auto: false,
        }];
        t.e.on_incident(&incident(1, "203.0.113.1"));
        assert!(t.e.actions().is_empty());
        t.e.cfg.playbooks[0].enabled = true;
        t.e.on_incident(&incident(2, "203.0.113.2"));
        assert_eq!(t.e.actions()[0].status, Status::Pending);
        t.e.cfg.playbooks[0].auto = true;
        t.e.on_incident(&incident(3, "203.0.113.3"));
        t.e.on_incident(&incident(4, "203.0.113.4"));
        assert_eq!(t.e.actions()[1].status, Status::Done);
        assert_eq!(t.e.actions()[2].status, Status::Pending);
        let ms = t.e.snapshot()["mean_contain_ms"].as_i64().unwrap();
        assert!((2000..10_000).contains(&ms), "{ms}");
    }

    #[test]
    fn playbook_freeze_needs_the_same_process() {
        let (_c, pid) = sleeper();
        let start = Proc::new("/proc").stat(pid).unwrap().starttime;
        let ev = |s| {
            vec![Evidence {
                pid: Some(pid),
                start_ticks: s,
                ..Default::default()
            }]
        };
        assert_eq!(
            targets(PlaybookAction::FreezeProcess, &ev(Some(start))).len(),
            1
        );
        assert!(targets(PlaybookAction::FreezeProcess, &ev(Some(start + 1))).is_empty());
        assert!(targets(PlaybookAction::FreezeProcess, &ev(None)).is_empty());
    }

    #[test]
    fn stale_requests_expire_and_text_is_cleaned() {
        let mut t = setup(false);
        let mut o = agent();
        o.reason = "ok\x1b[2J\nnow".into();
        let r = Request::BlockIp {
            ip: "203.0.113.9".into(),
            ttl_secs: None,
        };
        let a = t.e.submit(&r, o).unwrap();
        assert_eq!(a.reason, "ok[2Jnow");
        t.e.get_mut(a.id).unwrap().created_ts -= 3_601_000;
        assert!(t.e.approve(a.id, "root").is_err());
        assert_eq!(t.e.get(a.id).unwrap().status, Status::Expired);
    }
}

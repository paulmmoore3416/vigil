//! vigil-guard — Attack Surface Reduction (ASR) for Linux.
//!
//! Gates every `execve` with fanotify `FAN_OPEN_EXEC_PERM` and applies
//! declarative allow/deny rules. Ships in **audit** mode: nothing is blocked
//! until you switch `mode = "enforce"`.

mod config;
mod decide;
mod fan;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use config::{GuardConfig, Mode};
use decide::{Engine, Request, Verdict};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use vigil_core::output::{AlertSink, JsonlWriter};
use vigil_core::procfs::Proc;
use vigil_core::rules::RuleSet;

#[derive(Parser, Debug)]
#[command(
    name = "vigil-guard",
    version,
    about = "Attack Surface Reduction: rule-based exec blocking via fanotify"
)]
struct Cli {
    #[arg(short, long, global = true, env = "VIGIL_GUARD_CONFIG")]
    config: Option<PathBuf>,
    /// Override rule paths (repeatable).
    #[arg(long, global = true)]
    rules: Vec<PathBuf>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Run the guard daemon (default; needs root).
    Run {
        /// Override the configured mode.
        #[arg(long, value_parser = ["audit", "enforce"])]
        mode: Option<String>,
    },
    /// Decide one hypothetical exec without fanotify.
    Simulate {
        /// PID of the process that would call execve (default: this shell's parent).
        #[arg(long)]
        actor_pid: Option<i32>,
        /// Or describe the actor by name instead of a live pid.
        #[arg(long)]
        actor_comm: Option<String>,
        #[arg(long, default_value_t = 1000)]
        actor_uid: u32,
        /// Program to execute.
        target: String,
        #[arg(long, value_parser = ["audit", "enforce"], default_value = "enforce")]
        mode: String,
    },
    /// Replay vigil-mon exec history and report what enforce mode would block.
    Replay {
        /// vigil-mon events file (default: /var/log/vigil/events.jsonl).
        events: Option<PathBuf>,
        /// Show every would-be block, not only the per-rule summary.
        #[arg(short, long)]
        verbose: bool,
    },
    /// Validate config and rules.
    Check,
    /// Print the effective configuration.
    PrintConfig,
}

fn load_rules(paths: &[PathBuf]) -> Result<RuleSet> {
    let mut rs = RuleSet::default();
    for p in paths {
        if p.exists() {
            rs.load_into(p)?;
        } else {
            tracing::warn!("rule path {} missing", p.display());
        }
    }
    Ok(rs)
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("VIGIL_LOG_LEVEL")
                .unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    vigil_core::assets::maybe_generate(<Cli as clap::CommandFactory>::command());
    let cli = Cli::parse();
    let cfg_path = cli
        .config
        .clone()
        .unwrap_or_else(|| vigil_core::config::etc_dir().join("guard.toml"));
    let mut cfg: GuardConfig = vigil_core::config::load_or_default(&cfg_path)?;
    if !cli.rules.is_empty() {
        cfg.rules = cli.rules.clone();
    }
    match cli.cmd.unwrap_or(Cmd::Run { mode: None }) {
        Cmd::PrintConfig => {
            print!("{}", toml::to_string_pretty(&cfg)?);
            Ok(())
        }
        Cmd::Check => {
            let rs = load_rules(&cfg.rules)?;
            let deny = rs
                .rules
                .iter()
                .filter(|r| r.def.action == vigil_core::rules::Action::Deny)
                .count();
            let allow = rs
                .rules
                .iter()
                .filter(|r| r.def.action == vigil_core::rules::Action::Allow)
                .count();
            println!(
                "config  {} ({})",
                cfg_path.display(),
                if cfg_path.exists() {
                    "found"
                } else {
                    "defaults"
                }
            );
            println!(
                "mode    {:?}{}",
                cfg.mode,
                if cfg.mode == Mode::Audit {
                    " – nothing will be blocked"
                } else {
                    " – deny rules BLOCK"
                }
            );
            println!(
                "rules   {} ({deny} deny, {allow} allow, {} other)",
                rs.len(),
                rs.len() - deny - allow
            );
            println!("root    never_deny_root = {}", cfg.never_deny_root);
            println!(
                "break   touch {} to allow everything",
                cfg.disable_file.display()
            );
            Engine::new(&cfg, rs)?;
            Ok(())
        }
        Cmd::Simulate {
            actor_pid,
            actor_comm,
            actor_uid,
            target,
            mode,
        } => {
            cfg.mode = if mode == "audit" {
                Mode::Audit
            } else {
                Mode::Enforce
            };
            let mut eng = Engine::new(&cfg, load_rules(&cfg.rules)?)?;
            let actor = match (actor_pid, actor_comm) {
                (_, Some(c)) => vigil_core::event::ProcessInfo {
                    pid: 1,
                    comm: c.clone(),
                    exe: format!("/usr/bin/{c}"),
                    uid: actor_uid,
                    ..Default::default()
                },
                (Some(p), None) => fan::actor(&Proc::default(), p),
                (None, None) => {
                    fan::actor(&Proc::default(), std::os::unix::process::parent_id() as i32)
                }
            };
            let is_script = std::fs::read(&target)
                .map(|b| b.starts_with(b"#!"))
                .unwrap_or(false);
            let o = eng.decide(
                &Request {
                    actor: actor.clone(),
                    target: target.clone(),
                    is_script,
                },
                Instant::now(),
            );
            println!(
                "actor   {} [{}] uid {} ({})",
                actor.comm, actor.pid, actor.uid, actor.exe
            );
            println!(
                "target  {target}{}",
                if is_script { " (script)" } else { "" }
            );
            println!("verdict {}", o.verdict.as_str().to_uppercase());
            println!("reason  {}", o.reason);
            if let Some(e) = o.event {
                for r in e.rules {
                    println!(
                        "rule    {} {} [{}] {}",
                        r.id,
                        r.title,
                        r.severity,
                        r.mitre.join(",")
                    );
                }
            }
            std::process::exit(if o.verdict == Verdict::Deny { 1 } else { 0 });
        }
        Cmd::Replay { events, verbose } => replay(
            &cfg,
            &events.unwrap_or_else(vigil_core::config::events_path),
            verbose,
        ),
        Cmd::Run { mode } => {
            if let Some(m) = mode {
                cfg.mode = if m == "enforce" {
                    Mode::Enforce
                } else {
                    Mode::Audit
                };
            }
            run(cfg)
        }
    }
}

/// Map vigil-mon `process_exec` events to guard requests and count would-be blocks.
fn replay(cfg: &GuardConfig, path: &Path, verbose: bool) -> Result<()> {
    use std::io::BufRead;
    let mut c = cfg.clone();
    c.mode = Mode::Enforce;
    c.never_deny_root = cfg.never_deny_root;
    let mut eng = Engine::new(&c, load_rules(&c.rules)?)?;
    let f = std::fs::File::open(path).with_context(|| path.display().to_string())?;
    let mut per_rule: BTreeMap<String, u64> = BTreeMap::new();
    let (mut n, mut blocked, mut audited) = (0u64, 0u64, 0u64);
    for line in std::io::BufReader::new(f).lines() {
        let line = line?;
        let Ok(e) = serde_json::from_str::<vigil_core::Event>(&line) else {
            continue;
        };
        if e.kind != vigil_core::EventKind::ProcessExec {
            continue;
        }
        let (Some(p), Some(parent)) = (e.process, e.parent) else {
            continue;
        };
        if p.exe.is_empty() {
            continue;
        }
        n += 1;
        let mut actor = parent.clone();
        actor.uid = p.uid; // exec runs with the child's credentials
        actor.pid = p.pid;
        let o = eng.decide(
            &Request {
                actor,
                target: p.exe.clone(),
                is_script: false,
            },
            Instant::now(),
        );
        if matches!(o.verdict, Verdict::Deny | Verdict::Audit) {
            if o.verdict == Verdict::Deny {
                blocked += 1
            } else {
                audited += 1
            }
            *per_rule.entry(o.reason.clone()).or_default() += 1;
            if verbose {
                println!(
                    "{} {} {} [{}] → {}   ({})",
                    e.ts.format("%F %T"),
                    o.verdict.as_str().to_uppercase(),
                    parent.comm,
                    parent.pid,
                    p.exe,
                    o.reason
                );
            }
        }
    }
    println!(
        "{n} executions replayed: {blocked} would be BLOCKED, {audited} audit-only (root actor)"
    );
    for (r, k) in per_rule {
        println!("  {k:>6}  {r}");
    }
    Ok(())
}

fn run(cfg: GuardConfig) -> Result<()> {
    vigil_core::signals::install();
    let rules = load_rules(&cfg.rules)?;
    let mut engine = Engine::new(&cfg, rules)?;
    let (fan, marked) = fan::Fan::open(&cfg)?;
    let mut events = JsonlWriter::open(
        &cfg.output.events,
        cfg.output.max_mb * 1024 * 1024,
        cfg.output.keep,
        0o640,
    )?;
    let mut alerts = AlertSink::open(
        &cfg.output.alerts,
        "vigil-guard",
        Duration::from_secs(cfg.output.alert_dedup_secs),
    )?;
    let mut start = vigil_core::Event::new("vigil-guard", vigil_core::EventKind::SensorStatus);
    start.message = Some(format!(
        "vigil-guard started in {:?} mode, {} rules, guarding {}",
        engine.mode(),
        engine.rules.len(),
        marked.join(", ")
    ));
    tracing::info!("{}", start.message.as_deref().unwrap_or(""));
    events.write(&start)?;

    let mut last_beat = Instant::now() - Duration::from_secs(60);
    let stats_path = vigil_core::config::run_dir().join("guard.stats.json");
    loop {
        // Run in short slices so heartbeat / reload are serviced.
        let deadline = Instant::now() + Duration::from_secs(5);
        fan::run(
            &fan,
            &mut engine,
            &cfg,
            |e| {
                if let Err(err) = events.write(e) {
                    tracing::error!("write event: {err}");
                }
                let alertable = e
                    .rules
                    .iter()
                    .any(|r| r.severity >= vigil_core::Severity::Low)
                    && e.decision.as_ref().is_some_and(|d| d.verdict != "allow");
                if alertable {
                    let _ = alerts.emit_event(e);
                }
            },
            || vigil_core::signals::terminating() || Instant::now() > deadline,
        );
        if vigil_core::signals::terminating() {
            break;
        }
        if vigil_core::signals::take_reload() {
            match load_rules(&cfg.rules).and_then(|r| Engine::new(&cfg, r)) {
                Ok(e) => {
                    engine = e;
                    tracing::info!("rules reloaded ({})", engine.rules.len());
                }
                Err(e) => tracing::error!("reload failed, keeping old rules: {e:#}"),
            }
        }
        if last_beat.elapsed() > Duration::from_secs(10) {
            last_beat = Instant::now();
            vigil_core::config::heartbeat("vigil-guard");
            let _ = std::fs::write(&stats_path, serde_json::to_vec_pretty(&engine.counts)?);
        }
    }
    let mut stop = vigil_core::Event::new("vigil-guard", vigil_core::EventKind::SensorStatus);
    stop.message = Some("vigil-guard stopping".into());
    events.write(&stop)?;
    Ok(())
}

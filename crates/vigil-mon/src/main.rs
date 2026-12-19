//! vigil-mon — Sysmon-style activity monitor for Linux.

mod config;
mod pipeline;
mod sensors;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use config::MonConfig;
use pipeline::{FileSink, Pipeline};
use sensors::{Ctx, Raw};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};
use vigil_core::procfs::Proc;
use vigil_core::rules::RuleSet;
use vigil_core::Severity;

#[derive(Parser, Debug)]
#[command(
    name = "vigil-mon",
    version,
    about = "Sysmon-style process, network, file and kernel-module monitor"
)]
struct Cli {
    /// Configuration file.
    #[arg(short, long, global = true, env = "VIGIL_MON_CONFIG")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Run the monitor (default).
    Run {
        /// Print event summaries to stdout as well.
        #[arg(long)]
        stdout: bool,
        /// Override rule paths (repeatable).
        #[arg(long)]
        rules: Vec<PathBuf>,
    },
    /// Validate configuration and rules, and report which sensors can run.
    Check {
        #[arg(long)]
        rules: Vec<PathBuf>,
    },
    /// Replay a JSONL events file through rules and print matches.
    TestRules {
        /// Rule files or directories.
        #[arg(long, required = true)]
        rules: Vec<PathBuf>,
        /// Events (JSONL). `-` for stdin.
        events: PathBuf,
        /// Print every event, not only matches.
        #[arg(long)]
        all: bool,
    },
    /// Print the effective configuration as TOML.
    PrintConfig,
}

fn config_path(cli: &Cli) -> PathBuf {
    cli.config
        .clone()
        .unwrap_or_else(|| vigil_core::config::etc_dir().join("mon.toml"))
}

pub fn load_rules(paths: &[PathBuf]) -> Result<RuleSet> {
    let mut rs = RuleSet::default();
    for p in paths {
        if p.exists() {
            rs.load_into(p)?;
        } else {
            tracing::warn!("rule path {} does not exist", p.display());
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
    let cfg_path = config_path(&cli);
    let mut cfg: MonConfig = vigil_core::config::load_or_default(&cfg_path)?;
    match cli.cmd.unwrap_or(Cmd::Run {
        stdout: false,
        rules: vec![],
    }) {
        Cmd::PrintConfig => {
            print!("{}", toml::to_string_pretty(&cfg)?);
            Ok(())
        }
        Cmd::Check { rules } => {
            if !rules.is_empty() {
                cfg.rules = rules;
            }
            check(&cfg, &cfg_path)
        }
        Cmd::TestRules { rules, events, all } => test_rules(&rules, &events, all),
        Cmd::Run { stdout, rules } => {
            if stdout {
                cfg.stdout = true;
            }
            if !rules.is_empty() {
                cfg.rules = rules;
            }
            run(cfg)
        }
    }
}

fn check(cfg: &MonConfig, path: &Path) -> Result<()> {
    println!(
        "config      {} ({})",
        path.display(),
        if path.exists() {
            "found"
        } else {
            "missing – using defaults"
        }
    );
    let rs = load_rules(&cfg.rules)?;
    println!("rules       {} loaded from {:?}", rs.len(), cfg.rules);
    let root = vigil_core::is_root();
    println!(
        "privileges  {}",
        if root {
            "root"
        } else {
            "unprivileged (degraded sensors)"
        }
    );
    let pn = sensors::proc_netlink::open()
        .map(|_| ())
        .map_err(|e| e.to_string());
    println!(
        "process     netlink proc connector: {}",
        pn.clone().err().unwrap_or_else(|| "OK".into())
    );
    let ct = sensors::conntrack::open()
        .map(|_| ())
        .map_err(|e| e.to_string());
    println!(
        "network     conntrack events: {}",
        ct.err().unwrap_or_else(|| "OK".into())
    );
    // SAFETY: fanotify_init probe; fd closed immediately.
    let fan = unsafe {
        libc::fanotify_init(
            libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC,
            libc::O_RDONLY as u32,
        )
    };
    if fan >= 0 {
        // SAFETY: we own fan.
        unsafe { libc::close(fan) };
    }
    println!(
        "file        fanotify: {}",
        if fan >= 0 {
            "OK".into()
        } else {
            std::io::Error::last_os_error().to_string()
        }
    );
    let dirs: usize = cfg
        .file
        .watch
        .iter()
        .map(|p| sensors::file::expand(p).len())
        .sum();
    println!(
        "file        {} watch patterns → {} root directories",
        cfg.file.watch.len(),
        dirs
    );
    println!("output      events → {}", cfg.output.events.display());
    println!("            alerts → {}", cfg.output.alerts.display());
    Ok(())
}

fn test_rules(rules: &[PathBuf], events: &Path, all: bool) -> Result<()> {
    use std::io::BufRead;
    let rs = load_rules(rules)?;
    eprintln!("{} rules loaded", rs.len());
    let reader: Box<dyn BufRead> = if events == Path::new("-") {
        Box::new(std::io::BufReader::new(std::io::stdin()))
    } else {
        Box::new(std::io::BufReader::new(
            std::fs::File::open(events).with_context(|| events.display().to_string())?,
        ))
    };
    let (mut n, mut hits) = (0u64, 0u64);
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        n += 1;
        let mut e: vigil_core::Event = match serde_json::from_str(&line) {
            Ok(e) => e,
            Err(err) => {
                eprintln!("line {n}: {err}");
                continue;
            }
        };
        e.rules.clear();
        let v = rs.evaluate(&e);
        if !v.matched.is_empty() {
            hits += 1;
            let ids: Vec<String> = v
                .matched
                .iter()
                .map(|r| format!("{}({:?})", r.def.id, r.def.action))
                .collect();
            println!("MATCH {} :: {}", ids.join(" "), e.summary());
        } else if all {
            println!("      {}", e.summary());
        }
    }
    eprintln!("{n} events, {hits} matched");
    Ok(())
}

fn run(cfg: MonConfig) -> Result<()> {
    vigil_core::signals::install();
    let rules = load_rules(&cfg.rules)?;
    tracing::info!("loaded {} rules", rules.len());
    let sink = FileSink::open(
        cfg.output.events.clone(),
        cfg.output.alerts.clone(),
        cfg.output.max_mb,
        cfg.output.keep,
        Duration::from_secs(cfg.output.alert_dedup_secs),
        cfg.stdout,
    )?;
    let mut pipe = Pipeline::new(
        Proc::default(),
        rules,
        sink,
        cfg.process.hash,
        cfg.output.min_alert_severity,
    );

    let (tx, rx) = mpsc::sync_channel::<Raw>(65_536);
    let ctx = Ctx {
        tx,
        stop: Arc::new(AtomicBool::new(false)),
        dropped: Arc::new(AtomicU64::new(0)),
    };
    let mut threads = Vec::new();
    let spawn = |name: &str, f: Box<dyn FnOnce() + Send>| {
        std::thread::Builder::new()
            .name(name.into())
            .spawn(f)
            .expect("spawn")
    };

    if cfg.process.enabled {
        let c = ctx.clone();
        let pc = cfg.process.clone();
        let netlink = match pc.backend.as_str() {
            "poll" => None,
            _ => match sensors::proc_netlink::open() {
                Ok(s) => Some(s),
                Err(e) if pc.backend == "netlink" => {
                    return Err(e)
                        .context("process.backend = netlink but proc connector unavailable")
                }
                Err(e) => {
                    tracing::warn!("proc connector unavailable ({e}); falling back to polling");
                    None
                }
            },
        };
        threads.push(match netlink {
            Some(s) => spawn(
                "proc-netlink",
                Box::new(move || sensors::proc_netlink::run(c, s, pc.emit_exit)),
            ),
            None => spawn(
                "proc-poll",
                Box::new(move || {
                    sensors::proc_poll::run(c, Duration::from_millis(pc.poll_ms), pc.emit_exit)
                }),
            ),
        });
    }
    if cfg.network.enabled {
        let nc = cfg.network.clone();
        let mut ct_rx = None;
        if nc.conntrack {
            match sensors::conntrack::open() {
                Ok(sock) => {
                    let (ttx, trx) = mpsc::sync_channel(65_536);
                    ct_rx = Some(trx);
                    let c = ctx.clone();
                    let protos = nc.conntrack_protocols.clone();
                    threads.push(spawn(
                        "conntrack",
                        Box::new(move || sensors::conntrack::run(c, sock, ttx, protos)),
                    ));
                }
                Err(e) => tracing::warn!(
                    "conntrack unavailable ({e}); short-lived connections may be missed"
                ),
            }
        }
        let c = ctx.clone();
        let ncfg = sensors::network::NetCfg {
            poll: Duration::from_millis(nc.poll_ms),
            ignore_loopback: nc.ignore_loopback,
            emit_listen: nc.emit_listen,
        };
        threads.push(spawn(
            "network",
            Box::new(move || sensors::network::run(c, ncfg, ct_rx)),
        ));
    }
    if cfg.file.enabled {
        let fcfg = sensors::file::FileCfg {
            watch: cfg.file.watch.clone(),
            ignore: cfg.file.ignore.clone(),
            fanotify: cfg.file.fanotify,
            max_watches: cfg.file.max_watches,
        };
        let fan = sensors::file::start_fanotify(&ctx, &fcfg);
        if let Some(fd) = fan {
            let c = ctx.clone();
            let f2 = fcfg.clone();
            threads.push(spawn(
                "fanotify",
                Box::new(move || sensors::file::run_fanotify(c, f2, fd)),
            ));
        }
        let c = ctx.clone();
        threads.push(spawn(
            "inotify",
            Box::new(move || sensors::file::run_inotify(c, fcfg, fan.is_none())),
        ));
    }
    if cfg.modules.enabled {
        let c = ctx.clone();
        let every = Duration::from_secs(cfg.modules.poll_secs.max(1));
        threads.push(spawn(
            "modules",
            Box::new(move || sensors::modules::run(c, every)),
        ));
    }
    drop(ctx.tx.clone());

    let stats_path = vigil_core::config::run_dir().join("mon.stats.json");
    let mut last_beat = Instant::now() - Duration::from_secs(60);
    let mut last_drop_report = 0u64;
    loop {
        if vigil_core::signals::terminating() {
            break;
        }
        if vigil_core::signals::take_reload() {
            match load_rules(&cfg.rules) {
                Ok(r) => {
                    let n = r.len();
                    pipe.set_rules(r);
                    pipe.handle(Raw::Status {
                        sensor: "pipeline",
                        sev: Severity::Info,
                        msg: format!("rules reloaded ({n})"),
                    })?;
                }
                Err(e) => pipe.handle(Raw::Status {
                    sensor: "pipeline",
                    sev: Severity::Medium,
                    msg: format!("rule reload failed, keeping old rules: {e:#}"),
                })?,
            }
        }
        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(raw) => {
                if let Err(e) = pipe.handle(raw) {
                    tracing::error!("pipeline: {e:#}");
                }
                // Drain bursts without re-checking timers every event.
                for raw in rx.try_iter().take(4096) {
                    if let Err(e) = pipe.handle(raw) {
                        tracing::error!("pipeline: {e:#}");
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        if last_beat.elapsed() >= Duration::from_secs(10) {
            last_beat = Instant::now();
            vigil_core::config::heartbeat("vigil-mon");
            let drops = ctx.dropped.load(Ordering::Relaxed);
            pipe.stats.sensor_drops = drops;
            if drops > last_drop_report {
                pipe.handle(Raw::Status {
                    sensor: "pipeline",
                    sev: Severity::Low,
                    msg: format!(
                        "{} events dropped under load (total {drops})",
                        drops - last_drop_report
                    ),
                })?;
                last_drop_report = drops;
            }
            pipe.refresh_stats();
            let _ = std::fs::write(&stats_path, serde_json::to_vec_pretty(&pipe.stats)?);
        }
    }
    ctx.stop.store(true, Ordering::Relaxed);
    pipe.handle(Raw::Status {
        sensor: "pipeline",
        sev: Severity::Info,
        msg: "vigil-mon stopping".into(),
    })?;
    for t in threads {
        let _ = t.join();
    }
    Ok(())
}

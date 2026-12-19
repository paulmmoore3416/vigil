//! vigil-sentinel — a small, local SIEM in the spirit of Microsoft Sentinel.

mod config;
mod correlate;
mod ingest;
mod integrations;
mod record;
mod store;
mod web;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use config::{Format, SentinelConfig, Source};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use store::Store;

#[derive(Parser, Debug)]
#[command(
    name = "vigil-sentinel",
    version,
    about = "Local SIEM: ingest, correlate, investigate"
)]
struct Cli {
    #[arg(short, long, global = true, env = "VIGIL_SENTINEL_CONFIG")]
    config: Option<PathBuf>,
    /// Override the database path.
    #[arg(long, global = true)]
    db: Option<PathBuf>,
    /// Override correlation rule paths (repeatable).
    #[arg(long, global = true)]
    rules: Vec<PathBuf>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Ingest continuously and serve the web console (default).
    Run {
        /// Override the listen address.
        #[arg(long)]
        listen: Option<String>,
        /// Ingest only, no web console.
        #[arg(long)]
        no_web: bool,
    },
    /// Search stored records with the query language (see docs).
    Query {
        query: Vec<String>,
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: i64,
        /// Output JSON lines instead of a table.
        #[arg(long)]
        json: bool,
    },
    /// List incidents.
    Incidents {
        /// open | acknowledged | closed | all
        #[arg(short, long, default_value = "open")]
        status: String,
    },
    /// Show one incident with its evidence.
    Show { id: i64 },
    /// Change incident status.
    Set {
        id: i64,
        #[arg(value_parser = ["open", "acknowledged", "closed"])]
        status: String,
        #[arg(long)]
        note: Option<String>,
    },
    /// Back-fill a file once (vigil | netguard | eve format) and run correlation on it.
    Import {
        #[arg(value_parser = ["vigil", "netguard", "eve"])]
        format: String,
        path: PathBuf,
    },
    /// Validate config and correlation rules.
    Check,
    /// Print the effective configuration.
    PrintConfig,
}

fn load_engine(paths: &[PathBuf]) -> Result<correlate::Engine> {
    let mut e = correlate::Engine::default();
    for p in paths {
        if p.exists() {
            e.load_into(p)?;
        } else {
            tracing::warn!("correlation rules path {} missing", p.display());
        }
    }
    Ok(e)
}

fn fmt_ts(ms: i64) -> String {
    use chrono::TimeZone;
    chrono::Local
        .timestamp_millis_opt(ms)
        .single()
        .map(|t| t.format("%m-%d %H:%M:%S").to_string())
        .unwrap_or_default()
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
        .unwrap_or_else(|| vigil_core::config::etc_dir().join("sentinel.toml"));
    let mut cfg: SentinelConfig = vigil_core::config::load_or_default(&cfg_path)?;
    if let Some(db) = cli.db.clone() {
        cfg.db = db;
    }
    if !cli.rules.is_empty() {
        cfg.rules = cli.rules.clone();
    }
    match cli.cmd.unwrap_or(Cmd::Run {
        listen: None,
        no_web: false,
    }) {
        Cmd::PrintConfig => {
            print!("{}", toml::to_string_pretty(&cfg)?);
            Ok(())
        }
        Cmd::Check => {
            let e = load_engine(&cfg.rules)?;
            println!(
                "config   {} ({})",
                cfg_path.display(),
                if cfg_path.exists() {
                    "found"
                } else {
                    "defaults"
                }
            );
            println!("db       {}", cfg.db.display());
            println!("web      http://{}", cfg.listen);
            println!("rules    {} correlation rules", e.len());
            cfg.integrations.validate()?;
            let ic = &cfg.integrations;
            for w in &ic.webhooks {
                println!(
                    "webhook  {:<14} {:?} ≥{} {}",
                    w.name,
                    w.format,
                    w.min_severity,
                    if w.enabled { "enabled" } else { "disabled" }
                );
            }
            if let Some(s) = &ic.syslog {
                println!(
                    "syslog   {} {:?} {}",
                    s.target,
                    s.format,
                    if s.enabled { "enabled" } else { "disabled" }
                );
            }
            println!(
                "crowdsec {}",
                if !ic.crowdsec.enabled {
                    "disabled".to_string()
                } else if ic.crowdsec.dry_run {
                    format!("dry-run, rules {:?}", ic.crowdsec.rules)
                } else {
                    format!(
                        "ACTIVE, rules {:?}, {}",
                        ic.crowdsec.rules, ic.crowdsec.duration
                    )
                }
            );
            for s in &cfg.sources {
                let st = if !s.enabled {
                    "disabled".to_string()
                } else if s.path.exists() {
                    "ok".into()
                } else {
                    "missing (will wait)".into()
                };
                println!(
                    "source   {:<14} {:?} {} – {st}",
                    s.name,
                    s.format,
                    s.path.display()
                );
            }
            Ok(())
        }
        Cmd::Query { query, limit, json } => {
            let st = Store::open(&cfg.db)?;
            let q = query.join(" ");
            let recs = st.search(&q, limit, 0)?;
            if json {
                for r in recs {
                    println!("{}", serde_json::to_string(&r)?);
                }
            } else {
                for r in &recs {
                    println!(
                        "{:>8} {} {:<8} {:<12} {:<14} {}",
                        r.id,
                        fmt_ts(r.ts),
                        r.severity,
                        r.source,
                        r.kind,
                        vigil_core::event::truncate(&r.summary, 140)
                    );
                }
                eprintln!("{} of {} matching", recs.len(), st.count(&q)?);
            }
            Ok(())
        }
        Cmd::Incidents { status } => {
            let st = Store::open(&cfg.db)?;
            for i in st.incidents(Some(&status), 500)? {
                println!(
                    "#{:<5} {:<12} {:<8} {:<9} x{:<4} {} {} [{}]",
                    i.id,
                    i.status,
                    i.severity,
                    i.rule_id,
                    i.count,
                    fmt_ts(i.last_ts),
                    i.title,
                    i.entity
                );
            }
            Ok(())
        }
        Cmd::Show { id } => {
            let st = Store::open(&cfg.db)?;
            let i = st
                .incident(id)?
                .with_context(|| format!("no incident {id}"))?;
            println!("Incident #{} — {} {}", i.id, i.rule_id, i.title);
            println!(
                "severity {}  status {}  count {}  entity {}",
                i.severity, i.status, i.count, i.entity
            );
            println!(
                "first {}  last {}  mitre {}",
                fmt_ts(i.first_ts),
                fmt_ts(i.last_ts),
                i.mitre.join(",")
            );
            if let Some(n) = &i.note {
                println!("note {n}");
            }
            println!("\n{}\n\nEvidence:", i.summary);
            for r in st.get_many(&i.evidence)? {
                println!(
                    "  {:>8} {} {:<12} {}",
                    r.id,
                    fmt_ts(r.ts),
                    r.source,
                    vigil_core::event::truncate(&r.summary, 150)
                );
            }
            Ok(())
        }
        Cmd::Set { id, status, note } => {
            Store::open(&cfg.db)?.set_incident_status(id, &status, note.as_deref())?;
            println!("incident #{id} → {status}");
            Ok(())
        }
        Cmd::Import { format, path } => {
            let fmt = match format.as_str() {
                "vigil" => Format::Vigil,
                "netguard" => Format::Netguard,
                _ => Format::Eve,
            };
            let mut c = cfg.clone();
            c.sources = vec![Source {
                name: "import".into(),
                format: fmt,
                path: path.clone(),
                from_start: true,
                enabled: true,
            }];
            let mut ing =
                ingest::Ingestor::new(c, Store::open(&cfg.db)?, load_engine(&cfg.rules)?, false)?;
            let mut total = 0;
            loop {
                let n = ing.step(20_000)?;
                if n == 0 {
                    break;
                }
                total += n;
                eprint!("\r{total} lines");
            }
            eprintln!(
                "\rimported {total} lines: {:?}, {} enriched, {} incidents",
                ing.stats.ingested, ing.stats.enriched, ing.stats.incidents_created
            );
            Ok(())
        }
        Cmd::Run { listen, no_web } => run(cfg, listen, no_web),
    }
}

fn run(cfg: SentinelConfig, listen: Option<String>, no_web: bool) -> Result<()> {
    let engine = load_engine(&cfg.rules)?;
    let rule_ids = Arc::new(engine.ids());
    tracing::info!("{} correlation rules loaded", engine.len());
    let mut ing = ingest::Ingestor::new(cfg.clone(), Store::open(&cfg.db)?, engine, true)?;
    cfg.integrations.validate()?;
    let int_stats = if cfg.integrations.any() {
        let d = integrations::Dispatcher::start(cfg.integrations.clone());
        let s = d.stats.clone();
        ing.set_dispatcher(d);
        tracing::info!("integrations enabled");
        s
    } else {
        Default::default()
    };
    let stats = Arc::new(Mutex::new(ingest::IngestStats::default()));
    let stats2 = stats.clone();
    let poll = Duration::from_millis(cfg.poll_ms.max(100));
    vigil_core::signals::install();
    let rules_paths = cfg.rules.clone();
    let ingest_thread = std::thread::Builder::new()
        .name("ingest".into())
        .spawn(move || {
            let mut beat = std::time::Instant::now() - Duration::from_secs(60);
            while !vigil_core::signals::terminating() {
                if vigil_core::signals::take_reload() {
                    match load_engine(&rules_paths) {
                        Ok(e) => {
                            tracing::info!("correlation rules reloaded ({})", e.len());
                            ing.engine = e;
                        }
                        Err(e) => tracing::error!("reload failed: {e:#}"),
                    }
                }
                let n = match ing.step(20_000) {
                    Ok(n) => n,
                    Err(e) => {
                        tracing::error!("ingest step: {e:#}");
                        0
                    }
                };
                *stats2.lock().unwrap() = ing.stats.clone();
                if beat.elapsed() > Duration::from_secs(10) {
                    beat = std::time::Instant::now();
                    vigil_core::config::heartbeat("vigil-sentinel");
                }
                if n == 0 {
                    std::thread::sleep(poll);
                }
            }
        })?;
    if no_web {
        ingest_thread.join().ok();
        return Ok(());
    }
    let addr = listen.unwrap_or(cfg.listen.clone());
    let state = web::AppState {
        store: Arc::new(Mutex::new(Store::open(&cfg.db)?)),
        stats,
        rules: rule_ids,
        integrations: int_stats,
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind(&addr)
            .await
            .with_context(|| format!("binding {addr}"))?;
        tracing::info!("web console on http://{addr}");
        axum::serve(listener, web::router(state))
            .with_graceful_shutdown(async {
                while !vigil_core::signals::terminating() {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
            })
            .await?;
        anyhow::Ok(())
    })?;
    ingest_thread.join().ok();
    Ok(())
}

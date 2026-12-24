//! vigil-respond — the only Vigil component that changes a compromised system.
//!
//! Clients talk to a Unix socket. Members of `request_group` may ask for an
//! action; only root may approve one or act directly. Everything is validated
//! here, whoever asks, because requests can come from an AI agent that has read
//! attacker-controlled text.

mod actuate;
mod config;
mod engine;
mod incidents;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use config::RespondConfig;
use engine::{clean, Action, Engine, Origin, Request};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use vigil_core::respond;

const MAX_CLIENTS: usize = 32;
/// Playbooks ignore incidents about older activity (imports, back-fills).
const FRESH_MS: i64 = 10 * 60 * 1000;

#[derive(Parser, Debug)]
#[command(
    name = "vigil-respond",
    version,
    about = "Threat containment: freeze, kill, quarantine, block. Dry-run by default, reversible, audited"
)]
struct Cli {
    #[arg(short, long, global = true, env = "VIGIL_RESPOND_CONFIG")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Run the service (default).
    Run,
    /// Mode, counters, and what is pending or in force.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Show one action in full.
    Show { id: u64 },
    /// Carry out a pending request (root).
    Approve { id: u64 },
    /// Reject a pending request (root).
    Deny { id: u64 },
    /// Suspend a process (reversible).
    Freeze {
        pid: i32,
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Kill a process (cannot be undone).
    Kill {
        pid: i32,
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Move a file into quarantine (reversible).
    Quarantine {
        path: PathBuf,
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Drop all traffic with an address, for a limited time.
    BlockIp {
        ip: String,
        /// Seconds.
        #[arg(long)]
        ttl: Option<u64>,
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Release, restore or unblock what an action did.
    Undo {
        id: u64,
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Validate the configuration.
    Check,
    /// Print the effective configuration.
    PrintConfig,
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
    let path = cli
        .config
        .unwrap_or_else(|| vigil_core::config::etc_dir().join("respond.toml"));
    let act = |mut v: Value, reason: String| -> Result<()> {
        v["op"] = "request".into();
        v["reason"] = reason.into();
        print_action(&respond::call(&respond::socket_path(), &v)?);
        Ok(())
    };
    let op = |v: Value| respond::call(&respond::socket_path(), &v);
    match cli.cmd.unwrap_or(Cmd::Run) {
        Cmd::Run => run(vigil_core::config::load_or_default(&path)?),
        Cmd::Check => {
            let c: RespondConfig = vigil_core::config::load_or_default(&path)?;
            c.validate()?;
            println!(
                "mode      {}",
                if c.dry_run {
                    "dry-run (nothing is changed)"
                } else {
                    "LIVE"
                }
            );
            println!("requests  group '{}'", c.request_group);
            for p in &c.playbooks {
                println!(
                    "playbook  {:<22} {:<8} {:<8} {:?} on {}",
                    p.id,
                    if p.enabled { "enabled" } else { "disabled" },
                    if p.auto { "auto" } else { "approval" },
                    p.action,
                    p.rules.join(",")
                );
            }
            Ok(())
        }
        Cmd::PrintConfig => {
            let c: RespondConfig = vigil_core::config::load_or_default(&path)?;
            print!("{}", toml::to_string_pretty(&c)?);
            Ok(())
        }
        Cmd::Status { json } => {
            let v = op(json!({"op": "status"}))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
                return Ok(());
            }
            println!(
                "mode {}   {}",
                if v["dry_run"] == true {
                    "dry-run"
                } else {
                    "LIVE"
                },
                v["counters"]
            );
            for (title, key) in [("Pending", "pending"), ("In force", "active")] {
                println!("\n{title}:");
                for a in v[key].as_array().into_iter().flatten() {
                    print_action(a);
                }
            }
            Ok(())
        }
        Cmd::Show { id } => {
            // JSON output also escapes control characters.
            let v = op(json!({"op": "show", "id": id}))?;
            println!("{}", serde_json::to_string_pretty(&v)?);
            Ok(())
        }
        Cmd::Approve { id } => {
            print_action(&op(json!({"op": "approve", "id": id}))?);
            Ok(())
        }
        Cmd::Deny { id } => {
            print_action(&op(json!({"op": "deny", "id": id}))?);
            Ok(())
        }
        Cmd::Freeze { pid, reason } => act(json!({"action": "freeze_process", "pid": pid}), reason),
        Cmd::Kill { pid, reason } => act(json!({"action": "kill_process", "pid": pid}), reason),
        Cmd::Quarantine { path, reason } => {
            let path = std::path::absolute(path)?;
            act(json!({"action": "quarantine_file", "path": path}), reason)
        }
        Cmd::BlockIp { ip, ttl, reason } => act(
            json!({"action": "block_ip", "ip": ip, "ttl_secs": ttl}),
            reason,
        ),
        Cmd::Undo { id, reason } => act(json!({"action": "undo", "id": id}), reason),
    }
}

fn print_action(v: &Value) {
    let Ok(a) = serde_json::from_value::<Action>(v.clone()) else {
        println!("{v}");
        return;
    };
    let line = format!(
        "#{} {} {} {}  {}",
        a.id,
        a.status.as_str(),
        a.kind.as_str(),
        a.target.describe(),
        a.message
    );
    println!("{}", clean(&line, 1000));
    let ask = format!("    requested by {}: {}", a.requested_by, a.reason);
    println!("{}", clean(&ask, 500));
    if a.status == engine::Status::Pending {
        println!("    approve with: sudo vigil-respond approve {}", a.id);
    }
}

// ---------------------------------------------------------------- service

struct Peer {
    uid: u32,
    name: String,
    root: bool,
}

fn peer(s: &UnixStream) -> Result<Peer> {
    // SAFETY: SO_PEERCRED fills a ucred of exactly the given length.
    let cred = unsafe {
        let mut c: libc::ucred = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        if libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut c as *mut _ as *mut libc::c_void,
            &mut len,
        ) != 0
        {
            bail!("SO_PEERCRED: {}", std::io::Error::last_os_error());
        }
        c
    };
    // SAFETY: geteuid cannot fail. Equal uids only matter for unprivileged test
    // runs; the installed service runs as root.
    let me = unsafe { libc::geteuid() };
    Ok(Peer {
        uid: cred.uid,
        name: vigil_core::users::name(cred.uid).unwrap_or_else(|| cred.uid.to_string()),
        root: cred.uid == 0 || cred.uid == me,
    })
}

fn handle(eng: &Mutex<Engine>, p: &Peer, line: &str) -> Result<Value> {
    let v: Value = serde_json::from_str(line).context("bad request")?;
    let id = || v["id"].as_u64().context("missing id");
    let lock = || eng.lock().unwrap_or_else(|e| e.into_inner());
    let need_root = || {
        if !p.root {
            bail!("only root may do this (you are {}, uid {})", p.name, p.uid);
        }
        Ok(())
    };
    Ok(match v["op"].as_str().unwrap_or("") {
        "status" => lock().snapshot(),
        "show" => {
            let id = id()?;
            json!(lock().get(id).with_context(|| format!("no action #{id}"))?)
        }
        "approve" => {
            need_root()?;
            json!(lock().approve(id()?, &p.name)?)
        }
        "deny" => {
            need_root()?;
            json!(lock().deny(id()?, &p.name)?)
        }
        "request" => {
            let r: Request = serde_json::from_value(v.clone()).context("bad request")?;
            let hold = v["hold"].as_bool().unwrap_or(false);
            let via = v["via"].as_str().unwrap_or("");
            let by = if via.is_empty() {
                p.name.clone()
            } else {
                clean(&format!("{} via {via}", p.name), 80)
            };
            let mut e = lock();
            let incident = v["incident"].as_i64();
            let detected_ts = incident.and_then(|i| {
                incidents::Reader::open(&e.cfg.sentinel_db)
                    .and_then(|r| r.first_ts(i))
                    .ok()
                    .flatten()
            });
            json!(e.submit(
                &r,
                Origin {
                    by,
                    reason: v["reason"].as_str().unwrap_or("").to_string(),
                    incident,
                    detected_ts,
                    immediate: p.root && !hold,
                },
            )?)
        }
        other => bail!("unknown op '{}'", clean(other, 40)),
    })
}

fn serve(eng: &Mutex<Engine>, mut s: UnixStream) -> Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    let p = peer(&s)?;
    let mut line = String::new();
    BufReader::new((&s).take(respond::MAX_REQUEST)).read_line(&mut line)?;
    let reply = match handle(eng, &p, &line) {
        Ok(r) => json!({"ok": true, "result": r}),
        Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
    };
    if let Ok(e) = eng.lock() {
        e.write_status(&respond::status_path()).ok();
    }
    let mut out = serde_json::to_vec(&reply)?;
    out.push(b'\n');
    s.write_all(&out)?;
    Ok(())
}

fn listen(path: &Path, group: &str) -> Result<UnixListener> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    if UnixStream::connect(path).is_ok() {
        bail!(
            "another vigil-respond is already listening on {}",
            path.display()
        );
    }
    let _ = std::fs::remove_file(path);
    // SAFETY: umask cannot fail. No other thread runs yet; it is put back at once.
    let old = unsafe { libc::umask(0o177) };
    let l = UnixListener::bind(path);
    // SAFETY: as above.
    unsafe { libc::umask(old) };
    let l = l.with_context(|| format!("binding {}", path.display()))?;
    let gid = std::fs::read_to_string("/etc/group").ok().and_then(|g| {
        g.lines().find_map(|l| {
            let mut f = l.split(':');
            (f.next() == Some(group)).then(|| f.nth(1)?.parse::<u32>().ok())?
        })
    });
    match gid {
        Some(g) => {
            let r = std::os::unix::fs::chown(path, None, Some(g)).and_then(|_| {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
            });
            if let Err(e) = r {
                tracing::warn!("socket stays root-only: {e}");
            }
        }
        None => tracing::warn!("group '{group}' does not exist: only root can make requests"),
    }
    Ok(l)
}

/// Feed incidents that appeared since the last look to the playbooks.
fn poll_incidents(eng: &Mutex<Engine>) -> Result<()> {
    let (db, cursor) = {
        let e = eng.lock().unwrap_or_else(|e| e.into_inner());
        (e.cfg.sentinel_db.clone(), e.incident_cursor())
    };
    if !db.exists() {
        return Ok(());
    }
    let r = incidents::Reader::open(&db)?;
    let max = r.max_id()?;
    let Some(cur) = cursor.filter(|c| *c <= max) else {
        // First start, or the database was recreated: do not act on history.
        return eng
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_incident_cursor(max);
    };
    if cur == max {
        return Ok(());
    }
    for i in r.after(cur)? {
        let mut e = eng.lock().unwrap_or_else(|e| e.into_inner());
        // Advance first: a crash must not repeat an action.
        e.set_incident_cursor(i.id)?;
        if engine::now() - i.last_ts <= FRESH_MS {
            e.on_incident(&i);
        }
    }
    Ok(())
}

fn run(cfg: RespondConfig) -> Result<()> {
    vigil_core::signals::install();
    let sock = respond::socket_path();
    let listener = listen(&sock, &cfg.request_group)?;
    listener.set_nonblocking(true)?;
    tracing::info!(
        "{} on {}",
        if cfg.dry_run {
            "dry-run: nothing will be changed"
        } else {
            "LIVE: approved actions take effect"
        },
        sock.display()
    );
    let mut e = Engine::new(cfg)?;
    e.expire()?;
    e.reapply_blocks();
    let eng = Arc::new(Mutex::new(e));
    let clients = Arc::new(AtomicUsize::new(0));
    let mut beat: Option<Instant> = None;
    let mut poll: Option<Instant> = None;
    while !vigil_core::signals::terminating() {
        match listener.accept() {
            Ok((s, _)) => {
                if clients.fetch_add(1, Ordering::SeqCst) >= MAX_CLIENTS {
                    clients.fetch_sub(1, Ordering::SeqCst);
                    continue;
                }
                let (eng, clients) = (eng.clone(), clients.clone());
                std::thread::spawn(move || {
                    if let Err(e) = s
                        .set_nonblocking(false)
                        .map_err(Into::into)
                        .and_then(|_| serve(&eng, s))
                    {
                        tracing::debug!("client: {e:#}");
                    }
                    clients.fetch_sub(1, Ordering::SeqCst);
                });
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => tracing::warn!("accept: {e}"),
        }
        if poll.is_none_or(|t| t.elapsed() > Duration::from_secs(1)) {
            poll = Some(Instant::now());
            if let Err(e) = poll_incidents(&eng) {
                tracing::warn!("reading incidents: {e:#}");
            }
            let mut e = eng.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = e.expire() {
                tracing::error!("housekeeping: {e:#}");
            }
            e.write_status(&respond::status_path()).ok();
        }
        if beat.is_none_or(|t| t.elapsed() > Duration::from_secs(10)) {
            beat = Some(Instant::now());
            vigil_core::config::heartbeat("vigil-respond");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = std::fs::remove_file(&sock);
    Ok(())
}

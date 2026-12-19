//! vigil-laps — Local Administrator Password Solution for Linux.
//!
//! * Rotates passwords of local / service accounts on a schedule.
//! * Escrows every password with age public-key encryption **before** applying it,
//!   so a crash can never leave an account with an unknown password.
//! * Retrieval needs the offline private key, is audited, and can trigger a
//!   post-use rotation (`--rotate-after 4h`), like Windows LAPS post-authentication actions.

mod gen;
mod vault;

use age::secrecy::ExposeSecret;
use anyhow::{bail, Context, Result};
use chrono::{Duration as CDuration, Local};
use clap::{Parser, Subcommand};
use gen::Style;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use vault::{Secret, Vault, Version};
use vigil_core::output::{AlertSink, JsonlWriter};
use vigil_core::{Event, EventKind, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Target {
    /// A local Unix account; set with `chpasswd` (password on stdin).
    Local,
    /// Any command that reads the new password on stdin (Pi-hole, databases, routers …).
    Command,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    pub name: String,
    #[serde(default = "local")]
    pub target: Target,
    /// For `target = "command"`: argv; the password is written to stdin, never on the command line.
    #[serde(default)]
    pub command: Vec<String>,
    /// What is written to stdin; `{password}` and `{account}` are substituted.
    #[serde(default = "stdin_fmt")]
    pub stdin_format: String,
    #[serde(default)]
    pub max_age_days: Option<i64>,
    #[serde(default)]
    pub style: Option<Style>,
    #[serde(default)]
    pub length: Option<usize>,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Allow rotating a human account (uid >= 1000). Off by default: you could lock yourself out.
    #[serde(default)]
    pub allow_human: bool,
}

fn local() -> Target {
    Target::Local
}
fn stdin_fmt() -> String {
    "{password}\n".into()
}
fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LapsConfig {
    /// age public keys (`age1…`) that can decrypt escrowed passwords.
    pub recipients: Vec<String>,
    pub store: PathBuf,
    pub max_age_days: i64,
    pub style: Style,
    pub length: usize,
    pub events: PathBuf,
    pub alerts: PathBuf,
    #[serde(rename = "account")]
    pub accounts: Vec<Account>,
}

impl Default for LapsConfig {
    fn default() -> Self {
        LapsConfig {
            recipients: Vec::new(),
            store: vigil_core::config::state_dir().join("laps"),
            max_age_days: 30,
            style: Style::Random,
            length: 24,
            events: vigil_core::config::log_dir().join("laps.jsonl"),
            alerts: vigil_core::config::alerts_path(),
            accounts: Vec::new(),
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "vigil-laps",
    version,
    about = "LAPS for Linux: rotate, escrow (age-encrypted) and audit local account passwords"
)]
struct Cli {
    #[arg(short, long, global = true, env = "VIGIL_LAPS_CONFIG")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Create an age key pair. Keep the identity file OFFLINE; put the public key in laps.toml.
    Keygen {
        /// Where to write the private identity (mode 0600). Refuses to overwrite.
        #[arg(long)]
        out: PathBuf,
    },
    /// Rotate passwords.
    Rotate {
        /// Accounts to rotate (default: all enabled).
        accounts: Vec<String>,
        /// Only rotate accounts that are due (age, or post-use rotation).
        #[arg(long)]
        due_only: bool,
        /// Show what would happen without changing anything.
        #[arg(long)]
        dry_run: bool,
    },
    /// Decrypt and show the current password (needs the private identity).
    Show {
        account: String,
        #[arg(short, long)]
        identity: PathBuf,
        /// Show an older version instead (0 = current, 1 = previous …).
        #[arg(long, default_value_t = 0)]
        version: usize,
        /// Schedule a rotation this long after retrieval (e.g. 4h, 1d). Recommended.
        #[arg(long)]
        rotate_after: Option<String>,
    },
    /// Rotation status of every account (no secrets).
    Status,
    /// Validate configuration and safety checks.
    Check,
    /// Print the effective configuration.
    PrintConfig,
}

fn parse_dur(s: &str) -> Result<CDuration> {
    let (n, u) = s.split_at(
        s.find(|c: char| !c.is_ascii_digit())
            .context("use e.g. 30m, 4h, 2d")?,
    );
    let n: i64 = n.parse()?;
    Ok(match u {
        "m" => CDuration::minutes(n),
        "h" => CDuration::hours(n),
        "d" => CDuration::days(n),
        _ => bail!("unit must be m, h or d"),
    })
}

struct Audit {
    events: Option<JsonlWriter>,
    alerts: Option<AlertSink>,
}

impl Audit {
    fn open(cfg: &LapsConfig) -> Self {
        Audit {
            events: JsonlWriter::open(&cfg.events, 10 * 1024 * 1024, 3, 0o640).ok(),
            alerts: AlertSink::open(&cfg.alerts, "vigil-laps", std::time::Duration::from_secs(1))
                .ok(),
        }
    }
    fn log(&mut self, sev: Severity, title: &str, msg: &str) {
        let mut e = Event::new("vigil-laps", EventKind::SensorStatus);
        e.severity = sev;
        e.message = Some(format!("{title}: {msg}"));
        if let Some(w) = self.events.as_mut() {
            let _ = w.write(&e);
        }
        if sev >= Severity::Low {
            if let Some(a) = self.alerts.as_mut() {
                let _ = a.emit(sev, title, msg);
            }
        }
    }
}

/// Safety checks before touching an account. Returns a reason to refuse.
fn refuse(a: &Account) -> Option<String> {
    if a.name.is_empty() || a.name.contains([':', '\n', '/']) {
        return Some("invalid account name".into());
    }
    match a.target {
        Target::Local => {
            let Some(uid) = vigil_core::users::uid(&a.name) else {
                return Some(format!("no local user '{}'", a.name));
            };
            if uid >= 1000 && !a.allow_human {
                return Some(format!(
                    "uid {uid} is a human account; set allow_human = true to rotate it"
                ));
            }
            let invoker = std::env::var("SUDO_USER").ok();
            if invoker.as_deref() == Some(a.name.as_str()) {
                return Some(
                    "refusing to rotate the password of the user running sudo (lock-out risk)"
                        .into(),
                );
            }
            None
        }
        Target::Command => {
            if a.command.is_empty() {
                Some("target = command needs `command = [...]`".into())
            } else {
                None
            }
        }
    }
}

fn apply(a: &Account, password: &str) -> Result<()> {
    let (argv, input) = match a.target {
        Target::Local => (
            vec!["chpasswd".to_string()],
            format!("{}:{}\n", a.name, password),
        ),
        Target::Command => (
            a.command.clone(),
            a.stdin_format
                .replace("{password}", password)
                .replace("{account}", &a.name),
        ),
    };
    let mut child = Command::new(&argv[0])
        .args(&argv[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("running {}", argv[0]))?;
    child
        .stdin
        .take()
        .context("stdin")?
        .write_all(input.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "{} failed ({}): {}",
            argv[0],
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

fn due(cfg: &LapsConfig, a: &Account, st: Option<&vault::AccountState>) -> Option<String> {
    let now = Local::now();
    let Some(st) = st else {
        return Some("never rotated".into());
    };
    if let Some(t) = st.rotate_after {
        if now >= t {
            return Some("post-retrieval rotation".into());
        }
    }
    let Some(cur) = st.current() else {
        return Some("no successful rotation yet".into());
    };
    let max = CDuration::days(a.max_age_days.unwrap_or(cfg.max_age_days));
    if now - cur.ts >= max {
        return Some(format!("older than {} days", max.num_days()));
    }
    None
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    vigil_core::assets::maybe_generate(<Cli as clap::CommandFactory>::command());
    let cli = Cli::parse();
    let path = cli
        .config
        .clone()
        .unwrap_or_else(|| vigil_core::config::etc_dir().join("laps.toml"));
    let cfg: LapsConfig = vigil_core::config::load_or_default(&path)?;
    match cli.cmd {
        Cmd::PrintConfig => {
            print!("{}", toml::to_string_pretty(&cfg)?);
            Ok(())
        }
        Cmd::Keygen { out } => {
            if out.exists() {
                bail!("{} exists; refusing to overwrite a key", out.display());
            }
            let id = age::x25519::Identity::generate();
            let pubkey = id.to_public().to_string();
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&out)?;
            writeln!(
                f,
                "# vigil-laps identity created {}\n# public key: {pubkey}\n{}",
                Local::now().to_rfc3339(),
                id.to_string().expose_secret()
            )?;
            println!(
                "identity written to {} (keep it offline, e.g. on your USB key)",
                out.display()
            );
            println!("public key (put in /etc/vigil/laps.toml):\n  recipients = [\"{pubkey}\"]");
            Ok(())
        }
        Cmd::Check => {
            println!(
                "config     {} ({})",
                path.display(),
                if path.exists() { "found" } else { "defaults" }
            );
            match vault::parse_recipients(&cfg.recipients) {
                Ok(r) => println!("recipients {} valid", r.len()),
                Err(e) => println!("recipients ERROR: {e}"),
            }
            println!("store      {}", cfg.store.display());
            for a in &cfg.accounts {
                let state = if !a.enabled {
                    "disabled".to_string()
                } else {
                    refuse(a)
                        .map(|r| format!("REFUSED – {r}"))
                        .unwrap_or_else(|| "ok".into())
                };
                println!("account    {:<16} {:?} {state}", a.name, a.target);
            }
            if cfg.accounts.is_empty() {
                println!("account    (none configured)");
            }
            Ok(())
        }
        Cmd::Status => {
            let v = Vault::open(&cfg.store)?;
            let idx = v.index()?;
            for a in &cfg.accounts {
                let st = idx.accounts.get(&a.name);
                let cur = st
                    .and_then(|s| s.current())
                    .map(|c| c.ts.format("%F %R").to_string())
                    .unwrap_or_else(|| "never".into());
                let retrieved = st
                    .and_then(|s| s.last_retrieved)
                    .map(|t| t.format("%F %R").to_string())
                    .unwrap_or_else(|| "-".into());
                let d = due(&cfg, a, st).unwrap_or_else(|| "not due".into());
                println!(
                    "{:<16} rotated {cur:<17} retrieved {retrieved:<17} {d}{}",
                    a.name,
                    if a.enabled { "" } else { " (disabled)" }
                );
            }
            Ok(())
        }
        Cmd::Rotate {
            accounts,
            due_only,
            dry_run,
        } => {
            let recipients = vault::parse_recipients(&cfg.recipients)?;
            let v = Vault::open(&cfg.store)?;
            let mut idx = v.index()?;
            let mut audit = Audit::open(&cfg);
            let mut failures = 0;
            for a in cfg
                .accounts
                .iter()
                .filter(|a| a.enabled && (accounts.is_empty() || accounts.contains(&a.name)))
            {
                let reason = due(&cfg, a, idx.accounts.get(&a.name));
                if due_only && reason.is_none() {
                    continue;
                }
                if let Some(r) = refuse(a) {
                    println!("{:<16} SKIPPED: {r}", a.name);
                    audit.log(
                        Severity::Medium,
                        "Password rotation refused",
                        &format!("{}: {r}", a.name),
                    );
                    failures += 1;
                    continue;
                }
                let why = reason.unwrap_or_else(|| "manual".into());
                if dry_run {
                    println!("{:<16} would rotate ({why})", a.name);
                    continue;
                }
                let (pw, bits) =
                    gen::generate(a.style.unwrap_or(cfg.style), a.length.unwrap_or(cfg.length));
                let secret = Secret {
                    account: a.name.clone(),
                    password: pw,
                    set_at: Local::now(),
                    host: vigil_core::hostname(),
                };
                // 1. escrow first — never apply a password we have not stored.
                let file = v.escrow(&secret, &recipients)?;
                let st = idx.accounts.entry(a.name.clone()).or_default();
                st.versions.push(Version {
                    ts: secret.set_at,
                    file: file.clone(),
                    applied: false,
                    error: None,
                });
                v.save_index(&idx)?;
                // 2. apply
                let res = apply(a, &secret.password);
                let st = idx.accounts.get_mut(&a.name).expect("just inserted");
                let last = st.versions.last_mut().expect("just pushed");
                match res {
                    Ok(()) => {
                        last.applied = true;
                        st.rotate_after = None;
                        println!("{:<16} rotated ({why}, {bits:.0} bits)", a.name);
                        audit.log(
                            Severity::Info,
                            "Password rotated",
                            &format!("{} ({why})", a.name),
                        );
                    }
                    Err(e) => {
                        last.error = Some(format!("{e:#}"));
                        failures += 1;
                        println!(
                            "{:<16} FAILED: {e:#} (previous password still valid)",
                            a.name
                        );
                        audit.log(
                            Severity::Medium,
                            "Password rotation failed",
                            &format!("{}: {e:#}", a.name),
                        );
                    }
                }
                // keep the last 12 versions in the index (files stay for forensics)
                if st.versions.len() > 12 {
                    let n = st.versions.len() - 12;
                    st.versions.drain(..n);
                }
                v.save_index(&idx)?;
            }
            if failures > 0 {
                std::process::exit(2);
            }
            Ok(())
        }
        Cmd::Show {
            account,
            identity,
            version,
            rotate_after,
        } => {
            let v = Vault::open(&cfg.store)?;
            let mut idx = v.index()?;
            let st = idx
                .accounts
                .get_mut(&account)
                .with_context(|| format!("no escrowed password for '{account}'"))?;
            let applied: Vec<&Version> = st.versions.iter().filter(|x| x.applied).collect();
            let ver = applied
                .iter()
                .rev()
                .nth(version)
                .with_context(|| format!("only {} applied versions", applied.len()))?;
            let ids = vault::read_identities(&identity)?;
            let s = v.reveal(&ver.file, &ids)?;
            st.last_retrieved = Some(Local::now());
            let mut note = String::new();
            if let Some(d) = rotate_after {
                let when = Local::now() + parse_dur(&d)?;
                st.rotate_after = Some(when);
                note = format!(" — will rotate after {}", when.format("%F %R"));
            }
            v.save_index(&idx)?;
            let who = std::env::var("SUDO_USER").unwrap_or_else(|_| {
                vigil_core::users::name(unsafe { libc::getuid() }).unwrap_or_default()
            });
            Audit::open(&cfg).log(
                Severity::Medium,
                "Escrowed password retrieved",
                &format!("{account} (version {version}) by {who}{note}"),
            );
            eprintln!("{account} — set {}{note}", s.set_at.format("%F %R"));
            println!("{}", s.password);
            Ok(())
        }
    }
}

use std::os::unix::fs::OpenOptionsExt;

#[cfg(test)]
mod tests {
    use super::*;

    fn acct(name: &str, target: Target) -> Account {
        Account {
            name: name.into(),
            target,
            command: vec![],
            stdin_format: stdin_fmt(),
            max_age_days: None,
            style: None,
            length: None,
            enabled: true,
            allow_human: false,
        }
    }

    #[test]
    fn safety_refusals() {
        assert!(refuse(&acct("no-such-user-xyz", Target::Local))
            .unwrap()
            .contains("no local user"));
        assert!(refuse(&acct("bad:name", Target::Local)).is_some());
        assert!(refuse(&acct("x", Target::Command))
            .unwrap()
            .contains("command"));
        let me = vigil_core::users::name(unsafe { libc::getuid() }).unwrap();
        if unsafe { libc::getuid() } >= 1000 {
            assert!(refuse(&acct(&me, Target::Local)).unwrap().contains("human"));
        }
        assert!(refuse(&acct("root", Target::Local)).is_none());
    }

    #[test]
    fn command_target_gets_password_on_stdin() {
        let d = tempfile::tempdir().unwrap();
        let out = d.path().join("got");
        let mut a = acct("svc", Target::Command);
        a.command = vec!["sh".into(), "-c".into(), format!("cat > {}", out.display())];
        a.stdin_format = "{account}={password}".into();
        apply(&a, "s3cret").unwrap();
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "svc=s3cret");
        a.command = vec!["false".into()];
        assert!(apply(&a, "x").is_err());
    }

    #[test]
    fn due_logic() {
        let cfg = LapsConfig::default();
        let a = acct("root", Target::Local);
        assert!(due(&cfg, &a, None).is_some());
        let mut st = vault::AccountState::default();
        st.versions.push(Version {
            ts: Local::now(),
            file: "f".into(),
            applied: true,
            error: None,
        });
        assert!(due(&cfg, &a, Some(&st)).is_none());
        st.rotate_after = Some(Local::now() - CDuration::minutes(1));
        assert_eq!(due(&cfg, &a, Some(&st)).unwrap(), "post-retrieval rotation");
        st.rotate_after = None;
        st.versions[0].ts = Local::now() - CDuration::days(31);
        assert!(due(&cfg, &a, Some(&st)).unwrap().contains("older"));
        assert!(parse_dur("4h").is_ok() && parse_dur("4y").is_err());
    }
}

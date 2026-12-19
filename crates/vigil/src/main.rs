//! `vigil` — one command to see the whole suite.

use anyhow::Result;
use clap::{CommandFactory, Parser, Subcommand};
use std::process::Command;
use std::time::Duration;
use vigil_core::output::Tail;
use vigil_core::{Event, EventKind, Severity};

#[derive(Parser)]
#[command(name = "vigil", version, about = "Vigil security suite: status, live events, health checks")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Component health, counters and open incidents (default).
    Status,
    /// Follow vigil-mon and vigil-guard events live, Event-Viewer style.
    Tail {
        /// Minimum severity to show.
        #[arg(short, long, default_value = "info")]
        min: Severity,
        /// Only these kinds (repeatable), e.g. -k process_exec -k net_connect.
        #[arg(short, long)]
        kind: Vec<String>,
        /// Only events that matched a rule.
        #[arg(short, long)]
        rules_only: bool,
        /// Show the last N existing events first.
        #[arg(short = 'n', long, default_value_t = 0)]
        last: usize,
    },
    /// Check installation, configuration and services; prints fixes.
    Doctor,
    /// Open the Sentinel web console in the browser.
    Open,
    /// Print shell completions for a vigil-* tool.
    Completions {
        shell: clap_complete::Shell,
    },
}

const COMPONENTS: [(&str, &str); 4] = [
    ("vigil-mon", "vigil-mon.service"),
    ("vigil-guard", "vigil-guard.service"),
    ("vigil-sentinel", "vigil-sentinel.service"),
    ("vigil-laps", "vigil-laps.timer"),
];

fn color(sev: Severity) -> &'static str {
    match sev {
        Severity::Info => "\x1b[90m",
        Severity::Low => "\x1b[36m",
        Severity::Medium => "\x1b[33m",
        Severity::High => "\x1b[31m",
        Severity::Critical => "\x1b[1;37;41m",
    }
}

fn systemctl(args: &[&str]) -> String {
    Command::new("systemctl").args(args).output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default()
}

fn status() -> Result<()> {
    println!("\x1b[1mVigil\x1b[0m  {}", vigil_core::hostname());
    for (name, unit) in COMPONENTS {
        let active = systemctl(&["is-active", unit]);
        let beat = vigil_core::config::heartbeat_age(name);
        let (mark, txt) = match (active.as_str(), beat) {
            ("active", Some(a)) if a < 60 => ("\x1b[32m●\x1b[0m", format!("running, heartbeat {a}s ago")),
            ("active", None) if name == "vigil-laps" => ("\x1b[32m●\x1b[0m", "timer scheduled".into()),
            ("active", _) => ("\x1b[33m●\x1b[0m", "active but no recent heartbeat".into()),
            ("", _) | ("inactive", _) => ("\x1b[90m○\x1b[0m", "not running".into()),
            (other, _) => ("\x1b[31m●\x1b[0m", other.to_string()),
        };
        println!("  {mark} {name:<15} {txt}");
    }
    let run = vigil_core::config::run_dir();
    if let Ok(s) = std::fs::read_to_string(run.join("mon.stats.json")) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&s) {
            let ev = v["events"].as_object().map(|m| m.iter().map(|(k, n)| format!("{k}={n}")).collect::<Vec<_>>().join(" ")).unwrap_or_default();
            println!("\n  mon     rules {}  alerts {}  drops {}  {ev}", v["rules_loaded"], v["alerts"], v["sensor_drops"]);
        }
    }
    if let Ok(s) = std::fs::read_to_string(run.join("guard.stats.json")) {
        println!("  guard   {}", s.replace(['\n', ' '], ""));
    }
    let out = Command::new("vigil-sentinel").args(["incidents", "--status", "open"]).output();
    if let Ok(o) = out {
        let n = String::from_utf8_lossy(&o.stdout).lines().count();
        println!("  sentinel {n} open incident(s) — http://127.0.0.1:47190");
    }
    Ok(())
}

fn tail(min: Severity, kinds: Vec<String>, rules_only: bool, last: usize) -> Result<()> {
    let files = [vigil_core::config::events_path(), vigil_core::config::log_dir().join("guard.jsonl")];
    let mut tails: Vec<Tail> = files.iter().map(|p| Tail::new(p, last == 0)).collect();
    if last > 0 {
        for t in tails.iter_mut() {
            let all = t.lines(usize::MAX);
            for l in all.iter().skip(all.len().saturating_sub(last)) {
                show(l, min, &kinds, rules_only);
            }
        }
    }
    loop {
        for t in tails.iter_mut() {
            for l in t.lines(1000) {
                show(&l, min, &kinds, rules_only);
            }
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

fn show(line: &str, min: Severity, kinds: &[String], rules_only: bool) {
    let Ok(e) = serde_json::from_str::<Event>(line) else { return };
    if e.severity < min || (rules_only && e.rules.is_empty()) || (!kinds.is_empty() && !kinds.iter().any(|k| k == e.kind.as_str())) {
        return;
    }
    let rules = if e.rules.is_empty() { String::new() } else { format!(" \x1b[35m[{}]\x1b[0m", e.rules.iter().map(|r| r.id.as_str()).collect::<Vec<_>>().join(",")) };
    let src = if e.kind == EventKind::ExecDecision { "guard" } else { "mon" };
    println!("{} {}{:<8}\x1b[0m {:<5} {:<19} {}{rules}", e.ts.format("%H:%M:%S"), color(e.severity), e.severity, src, e.kind.as_str(), e.summary());
}

fn doctor() -> Result<()> {
    let mut problems = 0;
    let mut check = |ok: bool, what: &str, fix: &str| {
        if ok {
            println!("  \x1b[32m✓\x1b[0m {what}");
        } else {
            problems += 1;
            println!("  \x1b[31m✗\x1b[0m {what}\n      fix: {fix}");
        }
    };
    for b in ["vigil-top", "vigil-mon", "vigil-guard", "vigil-sentinel", "vigil-laps"] {
        let found = Command::new("sh").args(["-c", &format!("command -v {b}")]).output().map(|o| o.status.success()).unwrap_or(false);
        check(found, &format!("{b} on PATH"), "sudo ./packaging/install.sh");
    }
    let etc = vigil_core::config::etc_dir();
    for f in ["mon.toml", "guard.toml", "sentinel.toml", "laps.toml"] {
        check(etc.join(f).exists(), &format!("{}/{f}", etc.display()), "sudo ./packaging/install.sh (installs defaults)");
    }
    for (tool, args) in [("vigil-mon", vec!["check"]), ("vigil-guard", vec!["check"]), ("vigil-sentinel", vec!["check"]), ("vigil-laps", vec!["check"])] {
        let o = Command::new(tool).args(&args).output();
        let ok = o.as_ref().map(|o| o.status.success()).unwrap_or(false);
        let err = o.map(|o| String::from_utf8_lossy(&o.stderr).lines().last().unwrap_or("").to_string()).unwrap_or_else(|e| e.to_string());
        check(ok, &format!("{tool} check"), &format!("run `sudo {tool} check` – {err}"));
    }
    for (name, unit) in COMPONENTS {
        check(systemctl(&["is-enabled", unit]) == "enabled", &format!("{unit} enabled"), &format!("sudo systemctl enable --now {unit}"));
        let _ = name;
    }
    let laps = std::fs::read_to_string(etc.join("laps.toml")).unwrap_or_default();
    check(laps.contains("age1"), "vigil-laps has an escrow public key", "vigil-laps keygen --out /run/media/$USER/USBKEY/vigil-laps.key, then add the age1… key to /etc/vigil/laps.toml");
    let ng = std::fs::read_to_string("/usr/local/bin/netguard-alertd").unwrap_or_default();
    check(ng.contains("vigil"), "NetGuard alertd forwards Vigil alerts (desktop pop-ups)", "sudo ./integrations/netguard/install.sh");
    println!("\n{}", if problems == 0 { "all good".to_string() } else { format!("{problems} problem(s)") });
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd.unwrap_or(Cmd::Status) {
        Cmd::Status => status(),
        Cmd::Tail { min, kind, rules_only, last } => tail(min, kind, rules_only, last),
        Cmd::Doctor => doctor(),
        Cmd::Open => {
            Command::new("xdg-open").arg("http://127.0.0.1:47190").spawn()?;
            Ok(())
        }
        Cmd::Completions { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "vigil", &mut std::io::stdout());
            Ok(())
        }
    }
}

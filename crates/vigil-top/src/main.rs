//! vigil-top — a Sysinternals Process Explorer-style terminal UI for Linux.

mod app;
mod model;
mod ui;

use anyhow::Result;
use clap::Parser;
use ratatui::crossterm::event::{self, Event, KeyEventKind};
use std::time::{Duration, Instant};
use vigil_core::procfs::Proc;

/// Process Explorer for the terminal: process tree, open files, sockets,
/// loaded modules, environment and ancestry, with suspicious-process highlighting.
#[derive(Parser, Debug)]
#[command(name = "vigil-top", version, about)]
struct Cli {
    /// Refresh interval in milliseconds.
    #[arg(short, long, default_value_t = 1500, value_parser = clap::value_parser!(u64).range(200..))]
    interval: u64,
    /// Start in flat (non-tree) mode.
    #[arg(long)]
    flat: bool,
    /// Initial filter (same syntax as the `/` key; `!` = suspicious only).
    #[arg(short, long)]
    filter: Option<String>,
    /// Print one JSON snapshot (processes + sockets) and exit. Combine with --filter.
    #[arg(long)]
    json: bool,
    /// With --json: print only processes flagged as suspicious.
    #[arg(long)]
    suspicious: bool,
    /// Alternative procfs root (testing).
    #[arg(long, default_value = "/proc", hide = true)]
    proc_root: String,
}

fn main() -> Result<()> {
    vigil_core::assets::maybe_generate(<Cli as clap::CommandFactory>::command());
    let cli = Cli::parse();
    let collector = model::Collector::new(Proc::new(&cli.proc_root));

    if cli.json {
        let mut c = collector;
        c.collect(false);
        std::thread::sleep(Duration::from_millis(300));
        let mut snap = c.collect(true);
        let f = if cli.suspicious {
            "!".to_string()
        } else {
            cli.filter.clone().unwrap_or_default()
        };
        let keep: Vec<_> = model::filter(&snap.procs, &f, true)
            .into_iter()
            .cloned()
            .collect();
        snap.procs = keep;
        println!("{}", serde_json::to_string_pretty(&snap)?);
        return Ok(());
    }

    let mut app = app::App::new(collector, !cli.flat);
    if let Some(f) = cli.filter {
        app.filter = f;
        app.rebuild();
    }
    let mut term = ratatui::init();
    let res = run(&mut term, &mut app, Duration::from_millis(cli.interval));
    ratatui::restore();
    res
}

fn run(term: &mut ratatui::DefaultTerminal, app: &mut app::App, every: Duration) -> Result<()> {
    let mut last = Instant::now();
    loop {
        term.draw(|f| ui::draw(f, app))?;
        let timeout = every.saturating_sub(last.elapsed());
        if event::poll(timeout)? {
            if let Event::Key(k) = event::read()? {
                if k.kind == KeyEventKind::Press {
                    app.on_key(k);
                }
            }
        }
        if app.quit {
            return Ok(());
        }
        if last.elapsed() >= every {
            app.refresh();
            last = Instant::now();
        }
    }
}

//! Rendering for vigil-top.

use crate::app::{App, DetailTab, Mode, View};
use crate::model::{human_kb, human_secs};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Gauge, Paragraph, Row, Table, Tabs, Wrap};
use ratatui::Frame;

const ACCENT: Color = Color::Cyan;
const WARN: Color = Color::LightRed;

pub fn draw(f: &mut Frame, app: &mut App) {
    let area = f.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(5),
            Constraint::Length(1),
        ])
        .split(area);
    header(f, app, chunks[0]);
    match app.view {
        View::Processes => processes(f, app, chunks[1]),
        View::Network => network(f, app, chunks[1]),
        View::Help => help(f, chunks[1]),
    }
    footer(f, app, chunks[2]);
    if let Mode::ConfirmKill { pid, sig } = app.mode {
        confirm(f, pid, sig);
    }
}

fn header(f: &mut Frame, app: &App, area: Rect) {
    let s = &app.snap;
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
        ])
        .split(area);
    let cpu = Gauge::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" CPU ×{} ", s.ncpu)),
        )
        .gauge_style(Style::default().fg(ACCENT))
        .ratio((s.cpu_pct / 100.0).clamp(0.0, 1.0))
        .label(format!("{:.1}%", s.cpu_pct));
    f.render_widget(cpu, cols[0]);
    let mr = if s.mem_total_kb > 0 {
        s.mem_used_kb as f64 / s.mem_total_kb as f64
    } else {
        0.0
    };
    let mem = Gauge::default()
        .block(Block::default().borders(Borders::ALL).title(" Memory "))
        .gauge_style(Style::default().fg(Color::Green))
        .ratio(mr.clamp(0.0, 1.0))
        .label(format!(
            "{} / {}",
            human_kb(s.mem_used_kb),
            human_kb(s.mem_total_kb)
        ));
    f.render_widget(mem, cols[1]);
    let sr = if s.swap_total_kb > 0 {
        s.swap_used_kb as f64 / s.swap_total_kb as f64
    } else {
        0.0
    };
    let swap = Gauge::default()
        .block(Block::default().borders(Borders::ALL).title(" Swap "))
        .gauge_style(Style::default().fg(Color::Yellow))
        .ratio(sr.clamp(0.0, 1.0))
        .label(format!(
            "{} / {}",
            human_kb(s.swap_used_kb),
            human_kb(s.swap_total_kb)
        ));
    f.render_widget(swap, cols[2]);
    let flagged = s.procs.iter().filter(|p| !p.flags.is_empty()).count();
    let info = Paragraph::new(vec![Line::from(vec![
        Span::raw(format!(
            "load {:.2} {:.2} {:.2}  up {}  ",
            s.load[0],
            s.load[1],
            s.load[2],
            human_secs(s.uptime_secs)
        )),
        Span::raw(format!("{} procs ", s.procs.len())),
        if flagged > 0 {
            Span::styled(format!("⚠{flagged}"), Style::default().fg(WARN).bold())
        } else {
            Span::raw("")
        },
    ])])
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(if s.privileged {
                Span::styled(" root: full view ", Style::default().fg(Color::Green))
            } else {
                Span::styled(" user: partial view ", Style::default().fg(Color::Yellow))
            }),
    );
    f.render_widget(info, cols[3]);
}

fn processes(f: &mut Frame, app: &mut App, area: Rect) {
    let (list_area, detail_area) = if app.detail {
        let c = Layout::default()
            .direction(if area.width > 160 {
                Direction::Horizontal
            } else {
                Direction::Vertical
            })
            .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
            .split(area);
        (c[0], Some(c[1]))
    } else {
        (area, None)
    };

    let hdr = ["PID", "USER", "CPU%", "MEM", "THR", "S", "NAME / COMMAND"];
    let rows: Vec<Row> = app
        .rows
        .iter()
        .map(|p| {
            let indent = if app.tree && p.depth > 0 {
                format!(
                    "{}{} ",
                    "  ".repeat(p.depth - 1),
                    if p.last_child { "└─" } else { "├─" }
                )
            } else {
                String::new()
            };
            let name = if p.cmdline.is_empty() {
                format!("[{}]", p.comm)
            } else {
                p.cmdline.clone()
            };
            let mut style = Style::default();
            if !p.flags.is_empty() {
                style = style.fg(WARN).add_modifier(Modifier::BOLD);
            } else if p.kernel_thread {
                style = style.fg(Color::DarkGray);
            } else if p
                .cgroup
                .as_deref()
                .is_some_and(|c| c.starts_with("docker:") || c.starts_with("podman:"))
            {
                style = style.fg(Color::Magenta);
            } else if p.uid == 0 {
                style = style.fg(Color::LightBlue);
            }
            Row::new(vec![
                Cell::from(p.pid.to_string()),
                Cell::from(p.user.chars().take(10).collect::<String>()),
                Cell::from(format!("{:5.1}", p.cpu_pct)),
                Cell::from(human_kb(p.rss_kb)),
                Cell::from(p.threads.to_string()),
                Cell::from(p.state.to_string()),
                Cell::from(format!(
                    "{}{}{}",
                    indent,
                    if p.flags.is_empty() { "" } else { "⚠ " },
                    name
                )),
            ])
            .style(style)
        })
        .collect();
    let title = format!(
        " Processes ({}) sort:{}{} {}{} ",
        app.rows.len(),
        app.sort.label(),
        if app.desc { "↓" } else { "↑" },
        if app.tree { "tree " } else { "" },
        if app.filter.is_empty() {
            String::new()
        } else {
            format!("filter:'{}'", app.filter)
        }
    );
    let table = Table::new(
        rows,
        [
            Constraint::Length(7),
            Constraint::Length(10),
            Constraint::Length(6),
            Constraint::Length(7),
            Constraint::Length(4),
            Constraint::Length(2),
            Constraint::Min(20),
        ],
    )
    .header(Row::new(hdr).style(Style::default().fg(ACCENT).bold()))
    .block(Block::default().borders(Borders::ALL).title(title))
    .row_highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("▶ ");
    f.render_stateful_widget(table, list_area, &mut app.table);

    if let Some(d) = detail_area {
        let c = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(3), Constraint::Min(1)])
            .split(d);
        let titles: Vec<Line> = DetailTab::ALL
            .iter()
            .map(|t| Line::from(t.title()))
            .collect();
        let idx = DetailTab::ALL
            .iter()
            .position(|t| *t == app.detail_tab)
            .unwrap_or(0);
        let tabs = Tabs::new(titles)
            .select(idx)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Details (Tab) "),
            )
            .highlight_style(Style::default().fg(ACCENT).bold());
        f.render_widget(tabs, c[0]);
        let lines: Vec<Line> = app
            .detail_lines
            .iter()
            .map(|l| {
                if l.starts_with('⚠') || l.starts_with("  •") {
                    Line::styled(l.clone(), Style::default().fg(WARN))
                } else {
                    Line::raw(l.clone())
                }
            })
            .collect();
        let p = Paragraph::new(lines)
            .block(Block::default().borders(Borders::ALL))
            .wrap(Wrap { trim: false })
            .scroll((app.detail_scroll, 0));
        f.render_widget(p, c[1]);
    }
}

fn network(f: &mut Frame, app: &mut App, area: Rect) {
    let rows: Vec<Row> = app
        .snap
        .sockets
        .iter()
        .map(|s| {
            let style = if s.public_remote {
                Style::default().fg(Color::Yellow)
            } else if s.state == "LISTEN" || s.state == "BOUND" {
                Style::default().fg(Color::Green)
            } else {
                Style::default()
            };
            Row::new(vec![
                s.proto.clone(),
                s.state.clone(),
                s.local.clone(),
                s.remote.clone(),
                s.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
                if s.comm.is_empty() {
                    "?".into()
                } else {
                    s.comm.clone()
                },
                vigil_core::users::name(s.uid).unwrap_or_else(|| s.uid.to_string()),
            ])
            .style(style)
        })
        .collect();
    let listening = app
        .snap
        .sockets
        .iter()
        .filter(|s| s.state == "LISTEN" || s.state == "BOUND")
        .count();
    let public = app.snap.sockets.iter().filter(|s| s.public_remote).count();
    let t = Table::new(
        rows,
        [
            Constraint::Length(5),
            Constraint::Length(12),
            Constraint::Length(30),
            Constraint::Length(30),
            Constraint::Length(7),
            Constraint::Length(16),
            Constraint::Min(8),
        ],
    )
    .header(
        Row::new([
            "PROTO", "STATE", "LOCAL", "REMOTE", "PID", "PROCESS", "USER",
        ])
        .style(Style::default().fg(ACCENT).bold()),
    )
    .block(Block::default().borders(Borders::ALL).title(format!(
        " Network: {} sockets, {listening} listening, {public} to public IPs (yellow){} ",
        app.snap.sockets.len(),
        if app.snap.privileged {
            ""
        } else {
            " – owners of other users' sockets need sudo"
        }
    )))
    .row_highlight_style(Style::default().bg(Color::DarkGray))
    .highlight_symbol("▶ ");
    f.render_stateful_widget(t, area, &mut app.net_table);
}

fn help(f: &mut Frame, area: Rect) {
    let text = "\
vigil-top — keys

  ↑/↓ j/k  PgUp/PgDn  g/G   move selection
  1 / 2 (n)                 processes / network view
  /                         filter (pid, name, path, cmdline, user); Esc clears
  !                         show only suspicious (⚠) processes
  s / r                     cycle sort column / reverse order
  t                         toggle tree view
  K                         show kernel threads
  Enter / d                 toggle detail pane
  Tab / Shift-Tab           detail tab: General Files Sockets Modules Env Ancestry
  J / U                     scroll detail pane
  h                         SHA-256 of selected executable (shown in status line)
  x / X                     SIGTERM / SIGKILL selected (asks to confirm)
  S / C                     SIGSTOP (suspend) / SIGCONT (resume)
  space / p                 pause refresh
  ? / F1                    this help;  q / Esc quit

Colours: red ⚠ suspicious · blue root · magenta container · grey kernel thread
Network view: yellow = remote is a public IP, green = listening.
Run with sudo to see every process's files, sockets, environment and hashes.";
    f.render_widget(
        Paragraph::new(text).block(Block::default().borders(Borders::ALL).title(" Help ")),
        area,
    );
}

fn footer(f: &mut Frame, app: &App, area: Rect) {
    let line = match &app.mode {
        Mode::Filter => Line::from(vec![Span::styled(" filter: ", Style::default().fg(ACCENT)), Span::raw(app.filter.clone()), Span::raw("▏")]),
        _ if !app.status.is_empty() => Line::raw(format!(" {}", app.status)),
        _ => Line::styled(
            " ? help  / filter  ! suspicious  t tree  s sort  Tab details  2 network  x kill  q quit",
            Style::default().fg(Color::DarkGray),
        ),
    };
    f.render_widget(Paragraph::new(line), area);
}

fn confirm(f: &mut Frame, pid: i32, sig: i32) {
    let area = f.area();
    let w = 50.min(area.width);
    let r = Rect {
        x: area.width.saturating_sub(w) / 2,
        y: area.height / 2 - 2,
        width: w,
        height: 5,
    };
    f.render_widget(Clear, r);
    let name = match sig {
        libc::SIGTERM => "SIGTERM",
        libc::SIGKILL => "SIGKILL",
        libc::SIGSTOP => "SIGSTOP",
        libc::SIGCONT => "SIGCONT",
        _ => "signal",
    };
    f.render_widget(
        Paragraph::new(format!("\nSend {name} to PID {pid}?  [y/N]")).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Confirm ")
                .border_style(Style::default().fg(WARN)),
        ),
        r,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Collector;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;
    use vigil_core::procfs::Proc;

    fn render(app: &mut App, w: u16, h: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| draw(f, app)).unwrap();
        let buf = t.backend().buffer().clone();
        let mut s = String::new();
        for y in 0..h {
            for x in 0..w {
                s.push_str(buf[(x, y)].symbol());
            }
            s.push('\n');
        }
        s
    }

    #[test]
    fn renders_all_views() {
        let mut app = App::new(Collector::new(Proc::default()), true);
        let s = render(&mut app, 200, 50);
        assert!(s.contains("Processes ("), "{s}");
        assert!(s.contains("General"));
        assert!(s.contains("PID"));
        app.view = View::Network;
        app.refresh();
        assert!(render(&mut app, 200, 50).contains("Network:"));
        app.view = View::Help;
        assert!(render(&mut app, 120, 40).contains("vigil-top — keys"));
        app.view = View::Processes;
        app.mode = Mode::ConfirmKill {
            pid: 1,
            sig: libc::SIGTERM,
        };
        assert!(render(&mut app, 120, 40).contains("Send SIGTERM to PID 1"));
        // Small terminals must not panic.
        app.mode = Mode::Normal;
        render(&mut app, 30, 10);
        for t in DetailTab::ALL {
            app.detail_tab = t;
            app.rebuild();
            render(&mut app, 100, 30);
        }
    }
}

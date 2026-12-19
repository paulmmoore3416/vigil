//! Interactive state machine for vigil-top (key handling, selection, detail pane).

use crate::model::{self, Collector, ProcRow, Snapshot, SortKey};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::widgets::TableState;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Processes,
    Network,
    Help,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetailTab {
    General,
    Files,
    Sockets,
    Modules,
    Environment,
    Ancestry,
}

impl DetailTab {
    pub const ALL: [DetailTab; 6] = [
        DetailTab::General,
        DetailTab::Files,
        DetailTab::Sockets,
        DetailTab::Modules,
        DetailTab::Environment,
        DetailTab::Ancestry,
    ];
    pub fn title(self) -> &'static str {
        match self {
            DetailTab::General => "General",
            DetailTab::Files => "Files",
            DetailTab::Sockets => "Sockets",
            DetailTab::Modules => "Modules",
            DetailTab::Environment => "Env",
            DetailTab::Ancestry => "Ancestry",
        }
    }
    fn idx(self) -> usize {
        Self::ALL.iter().position(|t| *t == self).unwrap_or(0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    Normal,
    Filter,
    ConfirmKill { pid: i32, sig: i32 },
}

pub struct App {
    pub collector: Collector,
    pub snap: Snapshot,
    pub rows: Vec<ProcRow>,
    pub view: View,
    pub mode: Mode,
    pub filter: String,
    pub sort: SortKey,
    pub desc: bool,
    pub tree: bool,
    pub show_kernel: bool,
    pub detail: bool,
    pub detail_tab: DetailTab,
    pub detail_scroll: u16,
    pub table: TableState,
    pub net_table: TableState,
    pub paused: bool,
    pub status: String,
    pub quit: bool,
    pub selected_pid: Option<i32>,
    /// Cached detail text for the selected pid/tab (recomputed on refresh).
    pub detail_lines: Vec<String>,
    pub sha_cache: vigil_core::hash::HashCache,
}

impl App {
    pub fn new(collector: Collector, tree: bool) -> Self {
        let mut a = App {
            collector,
            snap: Snapshot::default(),
            rows: Vec::new(),
            view: View::Processes,
            mode: Mode::Normal,
            filter: String::new(),
            sort: SortKey::Cpu,
            desc: true,
            tree,
            show_kernel: false,
            detail: true,
            detail_tab: DetailTab::General,
            detail_scroll: 0,
            table: TableState::default(),
            net_table: TableState::default(),
            paused: false,
            status: String::new(),
            quit: false,
            selected_pid: None,
            detail_lines: Vec::new(),
            sha_cache: Default::default(),
        };
        a.collector.collect(false); // prime CPU deltas
        a.refresh();
        a.table.select(Some(0));
        a
    }

    pub fn refresh(&mut self) {
        if !self.paused {
            self.snap = self
                .collector
                .collect(self.view == View::Network || self.detail_tab == DetailTab::Sockets);
        }
        self.rebuild();
    }

    /// Re-apply filter/sort/tree to the current snapshot, keeping the selected pid.
    pub fn rebuild(&mut self) {
        let keep = self.selected_pid;
        let rows: Vec<ProcRow> = model::filter(&self.snap.procs, &self.filter, self.show_kernel)
            .into_iter()
            .cloned()
            .collect();
        self.rows = if self.tree {
            model::tree(rows, self.sort, self.desc)
        } else {
            let mut r = rows;
            model::sort(&mut r, self.sort, self.desc);
            r
        };
        if let Some(pid) = keep {
            if let Some(i) = self.rows.iter().position(|r| r.pid == pid) {
                self.table.select(Some(i));
            }
        }
        let sel = self
            .table
            .selected()
            .unwrap_or(0)
            .min(self.rows.len().saturating_sub(1));
        self.table.select(if self.rows.is_empty() {
            None
        } else {
            Some(sel)
        });
        self.selected_pid = self.selected().map(|r| r.pid);
        self.detail_lines = self.build_detail();
    }

    pub fn selected(&self) -> Option<&ProcRow> {
        self.table.selected().and_then(|i| self.rows.get(i))
    }

    fn move_sel(&mut self, delta: isize) {
        match self.view {
            View::Network => {
                let n = self.snap.sockets.len();
                if n == 0 {
                    return;
                }
                let cur = self.net_table.selected().unwrap_or(0) as isize;
                self.net_table
                    .select(Some((cur + delta).clamp(0, n as isize - 1) as usize));
            }
            _ => {
                let n = self.rows.len();
                if n == 0 {
                    return;
                }
                let cur = self.table.selected().unwrap_or(0) as isize;
                self.table
                    .select(Some((cur + delta).clamp(0, n as isize - 1) as usize));
                self.selected_pid = self.selected().map(|r| r.pid);
                self.detail_scroll = 0;
                self.detail_lines = self.build_detail();
            }
        }
    }

    pub fn on_key(&mut self, k: KeyEvent) {
        match self.mode.clone() {
            Mode::Filter => match k.code {
                KeyCode::Esc => {
                    self.filter.clear();
                    self.mode = Mode::Normal;
                    self.rebuild();
                }
                KeyCode::Enter => self.mode = Mode::Normal,
                KeyCode::Backspace => {
                    self.filter.pop();
                    self.rebuild();
                }
                KeyCode::Char(c) => {
                    self.filter.push(c);
                    self.rebuild();
                }
                _ => {}
            },
            Mode::ConfirmKill { pid, sig } => {
                if matches!(k.code, KeyCode::Char('y') | KeyCode::Char('Y')) {
                    // SAFETY: kill(2) with a pid and signal number; errors are reported via errno.
                    let rc = unsafe { libc::kill(pid, sig) };
                    self.status = if rc == 0 {
                        format!("sent signal {sig} to {pid}")
                    } else {
                        format!("kill {pid}: {}", std::io::Error::last_os_error())
                    };
                } else {
                    self.status = "cancelled".into();
                }
                self.mode = Mode::Normal;
            }
            Mode::Normal => self.on_normal_key(k),
        }
    }

    fn on_normal_key(&mut self, k: KeyEvent) {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        match k.code {
            KeyCode::Char('q') | KeyCode::Esc if self.view != View::Help => self.quit = true,
            KeyCode::Char('c') if ctrl => self.quit = true,
            KeyCode::Esc | KeyCode::Char('q') => self.view = View::Processes,
            KeyCode::Char('?') | KeyCode::F(1) => self.view = View::Help,
            KeyCode::Char('1') => self.view = View::Processes,
            KeyCode::Char('2') | KeyCode::Char('n') => {
                self.view = View::Network;
                self.refresh();
            }
            KeyCode::Down | KeyCode::Char('j') => self.move_sel(1),
            KeyCode::Up | KeyCode::Char('k') => self.move_sel(-1),
            KeyCode::PageDown => self.move_sel(20),
            KeyCode::PageUp => self.move_sel(-20),
            KeyCode::Home | KeyCode::Char('g') => self.move_sel(-1_000_000),
            KeyCode::End | KeyCode::Char('G') => self.move_sel(1_000_000),
            KeyCode::Char('/') => {
                self.mode = Mode::Filter;
                self.filter.clear();
            }
            KeyCode::Char('!') => {
                self.filter = if self.filter == "!" {
                    String::new()
                } else {
                    "!".into()
                };
                self.rebuild();
            }
            KeyCode::Char('s') => {
                self.sort = self.sort.next();
                self.rebuild();
            }
            KeyCode::Char('r') => {
                self.desc = !self.desc;
                self.rebuild();
            }
            KeyCode::Char('t') => {
                self.tree = !self.tree;
                self.rebuild();
            }
            KeyCode::Char('K') => {
                self.show_kernel = !self.show_kernel;
                self.rebuild();
            }
            KeyCode::Char('d') | KeyCode::Enter => self.detail = !self.detail,
            KeyCode::Tab => {
                let i = (self.detail_tab.idx() + 1) % DetailTab::ALL.len();
                self.detail_tab = DetailTab::ALL[i];
                self.detail_scroll = 0;
                self.refresh();
            }
            KeyCode::BackTab => {
                let i = (self.detail_tab.idx() + DetailTab::ALL.len() - 1) % DetailTab::ALL.len();
                self.detail_tab = DetailTab::ALL[i];
                self.detail_scroll = 0;
                self.refresh();
            }
            KeyCode::Char('J') => self.detail_scroll = self.detail_scroll.saturating_add(3),
            KeyCode::Char('U') => self.detail_scroll = self.detail_scroll.saturating_sub(3),
            KeyCode::Char(' ') | KeyCode::Char('p') => {
                self.paused = !self.paused;
                self.status = if self.paused {
                    "paused".into()
                } else {
                    "resumed".into()
                };
            }
            KeyCode::Char('x') => self.ask_kill(libc::SIGTERM),
            KeyCode::Char('X') => self.ask_kill(libc::SIGKILL),
            KeyCode::Char('S') => self.ask_kill(libc::SIGSTOP),
            KeyCode::Char('C') => self.ask_kill(libc::SIGCONT),
            KeyCode::Char('h') => {
                if let Some(p) = self.selected().cloned() {
                    let path = std::path::PathBuf::from(format!("/proc/{}/exe", p.pid));
                    self.status = match self.sha_cache.sha256(&path) {
                        Some(h) => format!("sha256 {} = {h}", p.exe),
                        None => format!("cannot read /proc/{}/exe (need root?)", p.pid),
                    };
                    self.detail_lines = self.build_detail();
                }
            }
            _ => {}
        }
    }

    fn ask_kill(&mut self, sig: i32) {
        if let Some(p) = self.selected() {
            self.mode = Mode::ConfirmKill { pid: p.pid, sig };
        }
    }

    /// Build the text for the detail pane.
    pub fn build_detail(&mut self) -> Vec<String> {
        let Some(p) = self.selected().cloned() else {
            return vec!["no process selected".into()];
        };
        let proc = self.collector.proc().clone();
        let mut out = Vec::new();
        let denied = |v: &[String]| v.is_empty();
        match self.detail_tab {
            DetailTab::General => {
                let status = proc.status(p.pid).unwrap_or_default();
                out.push(format!("PID        {}   PPID {}", p.pid, p.ppid));
                out.push(format!("Name       {}", p.comm));
                out.push(format!(
                    "Image      {}",
                    if p.exe.is_empty() {
                        "<unreadable>"
                    } else {
                        &p.exe
                    }
                ));
                out.push(format!("Command    {}", p.cmdline));
                out.push(format!("CWD        {}", proc.cwd(p.pid)));
                out.push(format!(
                    "User       {} (uid {}, euid {})",
                    p.user, p.uid, p.euid
                ));
                out.push(format!("State      {}   Threads {}", p.state, p.threads));
                out.push(format!(
                    "Memory     RSS {}   Swap {}",
                    model::human_kb(p.rss_kb),
                    model::human_kb(status.vm_swap_kb)
                ));
                out.push(format!(
                    "CPU time   {:.2}s   now {:.1}%",
                    p.cpu_time, p.cpu_pct
                ));
                if let Some((r, w)) = proc.io(p.pid) {
                    out.push(format!(
                        "Disk I/O   read {}  written {}",
                        model::human_kb(r / 1024),
                        model::human_kb(w / 1024)
                    ));
                }
                out.push(format!(
                    "TTY        {}",
                    p.tty.clone().unwrap_or_else(|| "-".into())
                ));
                out.push(format!(
                    "Cgroup     {}",
                    p.cgroup.clone().unwrap_or_else(|| "-".into())
                ));
                out.push(format!(
                    "Security   CapEff {:#x}  Seccomp {}  NoNewPrivs {}",
                    status.cap_eff, status.seccomp, status.no_new_privs
                ));
                let sha = self
                    .sha_cache
                    .sha256(&std::path::PathBuf::from(format!("/proc/{}/exe", p.pid)));
                out.push(format!(
                    "SHA-256    {}",
                    sha.unwrap_or_else(|| "<unreadable – run as root>".into())
                ));
                if !p.flags.is_empty() {
                    out.push(String::new());
                    out.push("⚠ Suspicious:".into());
                    for f in &p.flags {
                        out.push(format!("  • {f}"));
                    }
                }
            }
            DetailTab::Files => {
                let fds = proc.fds(p.pid);
                if fds.is_empty() {
                    out.push(
                        "no file descriptors visible (exited, or not yours – run with sudo)".into(),
                    );
                }
                for f in fds {
                    out.push(format!("{:>5}  {}", f.fd, f.target));
                }
            }
            DetailTab::Sockets => {
                let inodes: Vec<u64> = proc
                    .fds(p.pid)
                    .iter()
                    .filter_map(|f| f.socket_inode())
                    .collect();
                let socks: Vec<_> = self
                    .snap
                    .sockets
                    .iter()
                    .filter(|s| inodes.contains(&s.inode))
                    .collect();
                if socks.is_empty() {
                    out.push("no inet sockets (unix sockets are listed under Files)".into());
                }
                for s in socks {
                    out.push(format!(
                        "{:<5} {:<12} {:<28} → {}",
                        s.proto, s.state, s.local, s.remote
                    ));
                }
            }
            DetailTab::Modules => {
                let m = proc.mapped_files(p.pid);
                if denied(&m) {
                    out.push(
                        "no mappings visible (run with sudo for other users' processes)".into(),
                    );
                }
                out.extend(m);
            }
            DetailTab::Environment => {
                let env = proc.environ(p.pid);
                if denied(&env) {
                    out.push("environment not readable (only your own processes, or root)".into());
                }
                for v in env {
                    // Mask likely secrets.
                    let lower = v.to_lowercase();
                    let secret = [
                        "token",
                        "secret",
                        "password",
                        "passwd",
                        "api_key",
                        "apikey",
                        "credential",
                    ]
                    .iter()
                    .any(|k| lower.split('=').next().unwrap_or("").contains(k));
                    if secret {
                        let k = v.split('=').next().unwrap_or("");
                        out.push(format!("{k}=••••••"));
                    } else {
                        out.push(v);
                    }
                }
            }
            DetailTab::Ancestry => {
                out.push(format!("{} [{}] {}", p.comm, p.pid, p.exe));
                for (i, a) in proc.ancestors(p.pid, 32).iter().enumerate() {
                    out.push(format!(
                        "{}└─ {} [{}] {}",
                        "  ".repeat(i),
                        a.comm,
                        a.pid,
                        proc.exe(a.pid)
                    ));
                }
            }
        }
        out
    }
}

//! Output sinks and a rotation-aware file tailer.
//!
//! * [`JsonlWriter`] – append-only JSON Lines with size-based rotation.
//! * [`AlertSink`] – writes NetGuard-compatible alerts (`{ts,sev,source,title,detail}`)
//!   with de-duplication, so `netguard-alertd` / `netguard-notify` pick them up.
//! * [`Tail`] – follows a file across truncation and rotation (`tail -F` semantics).

use crate::event::{Event, Severity};
use anyhow::{Context, Result};
use serde::Serialize;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Append-only JSON Lines writer with size rotation (`file`, `file.1` … `file.N`).
#[derive(Debug)]
pub struct JsonlWriter {
    path: PathBuf,
    file: File,
    size: u64,
    max_bytes: u64,
    keep: usize,
    mode: u32,
}

impl JsonlWriter {
    /// Open (creating parent dirs) with the given rotation policy. `mode` applies to new files.
    pub fn open(path: impl Into<PathBuf>, max_bytes: u64, keep: usize, mode: u32) -> Result<Self> {
        let path = path.into();
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        let file = Self::open_file(&path, mode)?;
        let size = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(JsonlWriter {
            path,
            file,
            size,
            max_bytes,
            keep,
            mode,
        })
    }

    fn open_file(path: &Path, mode: u32) -> Result<File> {
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(mode)
            .open(path)
            .with_context(|| format!("opening {}", path.display()))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Serialise `v` as one line and append it (flushed immediately).
    pub fn write<T: Serialize>(&mut self, v: &T) -> Result<()> {
        let mut line = serde_json::to_vec(v)?;
        line.push(b'\n');
        if self.max_bytes > 0 && self.size + line.len() as u64 > self.max_bytes {
            self.rotate()?;
        }
        self.file.write_all(&line)?;
        self.size += line.len() as u64;
        Ok(())
    }

    /// Rotate now: `file.(N-1)` → `file.N`, …, `file` → `file.1`.
    pub fn rotate(&mut self) -> Result<()> {
        if self.keep == 0 {
            self.file.set_len(0)?;
            self.size = 0;
            return Ok(());
        }
        let name = |i: usize| -> PathBuf {
            let mut s = self.path.as_os_str().to_owned();
            s.push(format!(".{i}"));
            PathBuf::from(s)
        };
        let _ = fs::remove_file(name(self.keep));
        for i in (1..self.keep).rev() {
            let _ = fs::rename(name(i), name(i + 1));
        }
        fs::rename(&self.path, name(1)).ok();
        self.file = Self::open_file(&self.path, self.mode)?;
        self.size = 0;
        Ok(())
    }
}

/// A NetGuard `alerts.log`-compatible record.
#[derive(Debug, Clone, Serialize, serde::Deserialize, PartialEq)]
pub struct NetGuardAlert {
    pub ts: String,
    pub sev: String,
    pub source: String,
    pub title: String,
    pub detail: String,
}

impl NetGuardAlert {
    pub fn new(sev: Severity, source: &str, title: &str, detail: &str) -> Self {
        NetGuardAlert {
            ts: chrono::Local::now()
                .format("%Y-%m-%dT%H:%M:%S%z")
                .to_string(),
            sev: sev.netguard().to_string(),
            source: source.to_string(),
            title: title.to_string(),
            detail: detail.to_string(),
        }
    }
}

/// Writes alerts in NetGuard format, suppressing identical (source,title,detail)
/// repeats within `dedup_window`.
#[derive(Debug)]
pub struct AlertSink {
    out: JsonlWriter,
    source: String,
    dedup_window: Duration,
    recent: HashMap<String, Instant>,
    pub suppressed: u64,
}

impl AlertSink {
    pub fn open(path: impl Into<PathBuf>, source: &str, dedup_window: Duration) -> Result<Self> {
        Ok(AlertSink {
            out: JsonlWriter::open(path, 20 * 1024 * 1024, 3, 0o644)?,
            source: source.to_string(),
            dedup_window,
            recent: HashMap::new(),
            suppressed: 0,
        })
    }

    /// Emit an alert. Returns `false` if it was de-duplicated.
    pub fn emit(&mut self, sev: Severity, title: &str, detail: &str) -> Result<bool> {
        let key = format!("{title}\u{1}{detail}");
        let now = Instant::now();
        if self.recent.len() > 10_000 {
            let w = self.dedup_window;
            self.recent.retain(|_, t| now.duration_since(*t) < w);
        }
        if let Some(t) = self.recent.get(&key) {
            if now.duration_since(*t) < self.dedup_window {
                self.suppressed += 1;
                return Ok(false);
            }
        }
        self.recent.insert(key, now);
        self.out
            .write(&NetGuardAlert::new(sev, &self.source, title, detail))?;
        Ok(true)
    }

    /// Emit an alert for an event that matched rules (title = rule titles).
    pub fn emit_event(&mut self, e: &Event) -> Result<bool> {
        let title = e
            .rules
            .iter()
            .map(|r| format!("{} {}", r.id, r.title))
            .collect::<Vec<_>>()
            .join("; ");
        let mitre: Vec<&str> = e
            .rules
            .iter()
            .flat_map(|r| r.mitre.iter().map(String::as_str))
            .collect();
        let mut detail = e.summary();
        if !mitre.is_empty() {
            detail.push_str(&format!(" [MITRE {}]", mitre.join(",")));
        }
        self.emit(
            e.severity,
            if title.is_empty() { "event" } else { &title },
            &detail,
        )
    }
}

/// Follows a file like `tail -F`: survives truncation and rename-rotation.
#[derive(Debug)]
pub struct Tail {
    path: PathBuf,
    reader: Option<BufReader<File>>,
    ino: u64,
    pos: u64,
    partial: String,
}

impl Tail {
    /// Start at the end of the file (only new lines) if `from_end`, else from the beginning.
    pub fn new(path: impl Into<PathBuf>, from_end: bool) -> Self {
        let mut t = Tail {
            path: path.into(),
            reader: None,
            ino: 0,
            pos: 0,
            partial: String::new(),
        };
        t.reopen(from_end);
        t
    }

    /// Resume at a byte offset (used for persisted cursors). Falls back to 0 if the
    /// file is now shorter (it was rotated).
    pub fn at(path: impl Into<PathBuf>, ino: u64, pos: u64) -> Self {
        let mut t = Tail::new(path, false);
        if t.ino == ino {
            if let Some(r) = t.reader.as_mut() {
                let len = r.get_ref().metadata().map(|m| m.len()).unwrap_or(0);
                let p = if pos <= len { pos } else { 0 };
                if r.seek(SeekFrom::Start(p)).is_ok() {
                    t.pos = p;
                }
            }
        }
        t
    }

    /// (inode, offset) to persist and later resume with [`Tail::at`].
    pub fn cursor(&self) -> (u64, u64) {
        (self.ino, self.pos)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn reopen(&mut self, from_end: bool) {
        self.reader = None;
        if let Ok(mut f) = File::open(&self.path) {
            let md = f.metadata().ok();
            self.ino = md.as_ref().map(|m| m.ino()).unwrap_or(0);
            self.pos = if from_end {
                f.seek(SeekFrom::End(0)).unwrap_or(0)
            } else {
                0
            };
            self.reader = Some(BufReader::with_capacity(256 * 1024, f));
            self.partial.clear();
        }
    }

    /// Return all complete lines appended since the last call (up to `max`).
    pub fn lines(&mut self, max: usize) -> Vec<String> {
        // Detect rotation / truncation.
        match fs::metadata(&self.path) {
            Ok(md) => {
                if self.reader.is_none() || md.ino() != self.ino {
                    // Drain whatever is left of the old file first, then switch.
                    let mut out = self.read_some(max);
                    if out.len() < max {
                        self.reopen(false);
                        out.extend(self.read_some(max - out.len()));
                    }
                    return out;
                }
                if md.len() < self.pos {
                    self.reopen(false);
                }
            }
            Err(_) => return self.read_some(max),
        }
        self.read_some(max)
    }

    fn read_some(&mut self, max: usize) -> Vec<String> {
        let mut out = Vec::new();
        let Some(r) = self.reader.as_mut() else {
            return out;
        };
        let mut buf = String::new();
        while out.len() < max {
            buf.clear();
            match r.read_line(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    self.pos += n as u64;
                    if buf.ends_with('\n') {
                        let mut line = std::mem::take(&mut self.partial);
                        line.push_str(buf.trim_end_matches(['\n', '\r']));
                        if !line.is_empty() {
                            out.push(line);
                        }
                    } else {
                        self.partial.push_str(&buf);
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::EventKind;

    #[test]
    fn writer_rotates() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("e.jsonl");
        let mut w = JsonlWriter::open(&p, 64, 2, 0o600).unwrap();
        for i in 0..20 {
            w.write(&serde_json::json!({ "i": i })).unwrap();
        }
        assert!(p.exists());
        assert!(d.path().join("e.jsonl.1").exists());
        assert!(d.path().join("e.jsonl.2").exists());
        assert!(!d.path().join("e.jsonl.3").exists());
        let last = fs::read_to_string(&p).unwrap();
        assert!(last.contains("\"i\":19"));
    }

    #[test]
    fn alert_dedup() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.jsonl");
        let mut s = AlertSink::open(&p, "vigil-mon", Duration::from_secs(60)).unwrap();
        assert!(s.emit(Severity::High, "t", "d").unwrap());
        assert!(!s.emit(Severity::High, "t", "d").unwrap());
        assert!(s.emit(Severity::Low, "t", "other").unwrap());
        let raw = fs::read_to_string(&p).unwrap();
        let a: NetGuardAlert = serde_json::from_str(raw.lines().next().unwrap()).unwrap();
        assert_eq!(a.sev, "high");
        assert_eq!(a.source, "vigil-mon");
        let mut e = Event::new("x", EventKind::ProcessExit);
        e.message = Some("m".into());
        assert!(s.emit_event(&e).unwrap());
    }

    #[test]
    fn tail_follows_rotation_and_partial_lines() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("log");
        fs::write(&p, "old\n").unwrap();
        let mut t = Tail::new(&p, true);
        assert!(t.lines(10).is_empty());
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"one\ntw").unwrap();
        assert_eq!(t.lines(10), vec!["one"]);
        f.write_all(b"o\n").unwrap();
        assert_eq!(t.lines(10), vec!["two"]);
        // rotate
        f.write_all(b"three\n").unwrap();
        fs::rename(&p, d.path().join("log.1")).unwrap();
        fs::write(&p, "four\n").unwrap();
        assert_eq!(t.lines(10), vec!["three", "four"]);
        // truncate
        fs::write(&p, "").unwrap();
        assert!(t.lines(10).is_empty());
        fs::write(&p, "five\n").unwrap();
        assert_eq!(t.lines(10), vec!["five"]);
        let (ino, pos) = t.cursor();
        let mut t2 = Tail::at(&p, ino, pos);
        OpenOptions::new()
            .append(true)
            .open(&p)
            .unwrap()
            .write_all(b"six\n")
            .unwrap();
        assert_eq!(t2.lines(10), vec!["six"]);
    }
}

//! Client side of the `vigil-respond` control socket: one JSON object per
//! line in, one JSON object per line out.

use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Longest request line the daemon accepts.
pub const MAX_REQUEST: u64 = 64 * 1024;

pub fn socket_path() -> PathBuf {
    crate::config::run_dir().join("respond.sock")
}

/// Snapshot the daemon keeps up to date for dashboards.
pub fn status_path() -> PathBuf {
    crate::config::run_dir().join("respond.status.json")
}

/// Send one request and return the reply's `result`, or its `error` as an error.
pub fn call(socket: &Path, req: &Value) -> Result<Value> {
    let mut s = UnixStream::connect(socket).with_context(|| {
        format!(
            "connecting to {} (is vigil-respond running, and may you use it?)",
            socket.display()
        )
    })?;
    // Quarantine copies and hashes the file before answering.
    s.set_read_timeout(Some(Duration::from_secs(60)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut line = serde_json::to_vec(req)?;
    line.push(b'\n');
    s.write_all(&line)?;
    let mut out = String::new();
    BufReader::new(s.take(16 * 1024 * 1024)).read_line(&mut out)?;
    let mut v: Value = serde_json::from_str(&out).context("bad reply from vigil-respond")?;
    if v["ok"].as_bool() != Some(true) {
        bail!("{}", v["error"].as_str().unwrap_or("request failed"));
    }
    Ok(v["result"].take())
}

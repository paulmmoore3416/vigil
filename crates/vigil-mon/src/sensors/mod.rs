//! Sensors produce [`Raw`] observations on a bounded channel; the pipeline
//! enriches, evaluates rules and writes them.
//!
//! | Sensor            | Privileged backend               | Unprivileged fallback          |
//! |-------------------|----------------------------------|--------------------------------|
//! | process           | netlink proc connector           | `/proc` polling diff           |
//! | network           | conntrack netlink (+ polling)    | socket-table polling           |
//! | file              | fanotify (pid) + inotify         | inotify only (no pid)          |
//! | kernel modules    | `/proc/modules` polling          | same                           |

pub mod conntrack;
pub mod file;
pub mod modules;
pub mod netlink;
pub mod network;
pub mod proc_netlink;
pub mod proc_poll;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::Arc;
use vigil_core::event::{Event, ProcessInfo, Severity};

/// A raw observation from a sensor.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // Ready(Event) is the common case; boxing it would cost an allocation per event
pub enum Raw {
    /// execve completed. `info` is captured as early as possible (the process may be gone later).
    Exec { pid: i32, info: Option<ProcessInfo> },
    /// Process exited.
    Exit { pid: i32, code: i32 },
    /// Process forked (used to learn ppid before the child execs).
    Fork { parent: i32, child: i32 },
    /// uid change.
    Cred { pid: i32, ruid: u32, euid: u32 },
    /// Fully formed event from net / file / module sensors.
    Ready(Event),
    /// Sensor lifecycle / health message.
    Status {
        sensor: &'static str,
        sev: Severity,
        msg: String,
    },
}

/// Shared context handed to every sensor thread.
#[derive(Clone)]
pub struct Ctx {
    pub tx: SyncSender<Raw>,
    pub stop: Arc<AtomicBool>,
    pub dropped: Arc<AtomicU64>,
}

impl Ctx {
    /// Non-blocking send; counts drops when the pipeline is saturated.
    pub fn send(&self, r: Raw) {
        match self.tx.try_send(r) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Disconnected(_)) => self.stop.store(true, Ordering::Relaxed),
        }
    }

    pub fn status(&self, sensor: &'static str, sev: Severity, msg: impl Into<String>) {
        let msg = msg.into();
        tracing::info!(sensor, "{msg}");
        // Status messages must not be lost: block briefly.
        let _ = self.tx.send(Raw::Status { sensor, sev, msg });
    }

    pub fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }
}

//! Process events from the kernel *proc connector* (`NETLINK_CONNECTOR`,
//! `CN_IDX_PROC`). Needs `CAP_NET_ADMIN` in the initial user namespace.
//!
//! Wire format (all native endian):
//! ```text
//! nlmsghdr (16) | cn_msg: id.idx u32, id.val u32, seq u32, ack u32, len u16, flags u16 (20)
//!              | proc_event: what u32, cpu u32, timestamp_ns u64 (16) | union …
//! ```

use super::netlink::{self, NlSocket};
use super::{Ctx, Raw};
use std::io;
use vigil_core::event::Severity;
use vigil_core::procfs::Proc;

const CN_IDX_PROC: u32 = 1;
const CN_VAL_PROC: u32 = 1;
const PROC_CN_MCAST_LISTEN: u32 = 1;
const PROC_CN_MCAST_IGNORE: u32 = 2;

pub const PROC_EVENT_FORK: u32 = 0x0000_0001;
pub const PROC_EVENT_EXEC: u32 = 0x0000_0002;
pub const PROC_EVENT_UID: u32 = 0x0000_0004;
pub const PROC_EVENT_EXIT: u32 = 0x8000_0000;

const CN_MSG_LEN: usize = 20;
const EV_HDR: usize = 16;

/// A decoded proc connector event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcEvent {
    Fork {
        parent_tgid: i32,
        child_pid: i32,
        child_tgid: i32,
    },
    Exec {
        pid: i32,
        tgid: i32,
    },
    Uid {
        pid: i32,
        tgid: i32,
        ruid: u32,
        euid: u32,
    },
    Exit {
        pid: i32,
        tgid: i32,
        code: u32,
    },
    Other(u32),
}

fn i32_at(b: &[u8], off: usize) -> Option<i32> {
    Some(i32::from_ne_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

/// Decode the payload of one netlink message (starting at the cn_msg).
pub fn decode(payload: &[u8]) -> Option<ProcEvent> {
    let idx = u32_at(payload, 0)?;
    let val = u32_at(payload, 4)?;
    if idx != CN_IDX_PROC || val != CN_VAL_PROC {
        return None;
    }
    let ev = payload.get(CN_MSG_LEN..)?;
    let what = u32_at(ev, 0)?;
    let u = ev.get(EV_HDR..)?;
    Some(match what {
        PROC_EVENT_FORK => ProcEvent::Fork {
            parent_tgid: i32_at(u, 4)?,
            child_pid: i32_at(u, 8)?,
            child_tgid: i32_at(u, 12)?,
        },
        PROC_EVENT_EXEC => ProcEvent::Exec {
            pid: i32_at(u, 0)?,
            tgid: i32_at(u, 4)?,
        },
        PROC_EVENT_UID => ProcEvent::Uid {
            pid: i32_at(u, 0)?,
            tgid: i32_at(u, 4)?,
            ruid: u32_at(u, 8)?,
            euid: u32_at(u, 12)?,
        },
        PROC_EVENT_EXIT => ProcEvent::Exit {
            pid: i32_at(u, 0)?,
            tgid: i32_at(u, 4)?,
            code: u32_at(u, 8)?,
        },
        other => ProcEvent::Other(other),
    })
}

fn subscribe_msg(op: u32) -> Vec<u8> {
    let len = netlink::NLMSG_HDRLEN + CN_MSG_LEN + 4;
    let mut m = netlink::nlmsg_header(len, netlink::NLMSG_DONE, 0, 0);
    m.extend_from_slice(&CN_IDX_PROC.to_ne_bytes());
    m.extend_from_slice(&CN_VAL_PROC.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes()); // seq
    m.extend_from_slice(&0u32.to_ne_bytes()); // ack
    m.extend_from_slice(&4u16.to_ne_bytes()); // len
    m.extend_from_slice(&0u16.to_ne_bytes()); // flags
    m.extend_from_slice(&op.to_ne_bytes());
    m
}

/// Open and subscribe. Fails with EPERM when unprivileged.
pub fn open() -> io::Result<NlSocket> {
    let s = NlSocket::open(libc::SOCK_DGRAM, libc::NETLINK_CONNECTOR, CN_IDX_PROC)?;
    s.send(&subscribe_msg(PROC_CN_MCAST_LISTEN))?;
    Ok(s)
}

/// Sensor loop. Captures process details immediately on exec so short-lived
/// processes are still described.
pub fn run(ctx: Ctx, sock: NlSocket, emit_exit: bool) {
    let proc = Proc::default();
    let me = std::process::id() as i32;
    let mut buf = vec![0u8; 64 * 1024];
    ctx.status(
        "process",
        Severity::Info,
        "process sensor: netlink proc connector active",
    );
    while !ctx.stopped() {
        let n = match sock.recv(&mut buf) {
            Ok(0) => continue,
            Ok(n) => n,
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                ctx.status(
                    "process",
                    Severity::Low,
                    "proc connector overrun: events were lost (ENOBUFS)",
                );
                continue;
            }
            Err(e) => {
                ctx.status(
                    "process",
                    Severity::Medium,
                    format!("proc connector failed: {e}"),
                );
                break;
            }
        };
        for (ty, _flags, payload) in netlink::messages(&buf[..n]) {
            if ty == netlink::NLMSG_ERROR || ty == netlink::NLMSG_OVERRUN {
                continue;
            }
            match decode(payload) {
                Some(ProcEvent::Exec { pid, tgid }) if pid == tgid && tgid != me => {
                    ctx.send(Raw::Exec {
                        pid: tgid,
                        info: proc.process_info(tgid),
                    });
                }
                Some(ProcEvent::Exit { pid, tgid, code }) if pid == tgid && emit_exit => {
                    ctx.send(Raw::Exit {
                        pid: tgid,
                        code: (code >> 8) as i32,
                    });
                }
                Some(ProcEvent::Exit { pid, tgid, .. }) if pid == tgid => {
                    // Still forward so the pipeline cache is pruned; pipeline decides not to emit.
                    ctx.send(Raw::Exit {
                        pid: tgid,
                        code: i32::MIN,
                    });
                }
                Some(ProcEvent::Fork {
                    parent_tgid,
                    child_pid,
                    child_tgid,
                }) if child_pid == child_tgid => {
                    ctx.send(Raw::Fork {
                        parent: parent_tgid,
                        child: child_tgid,
                    });
                }
                Some(ProcEvent::Uid {
                    pid,
                    tgid,
                    ruid,
                    euid,
                }) if pid == tgid => {
                    ctx.send(Raw::Cred {
                        pid: tgid,
                        ruid,
                        euid,
                    });
                }
                _ => {}
            }
        }
    }
    let _ = sock.send(&subscribe_msg(PROC_CN_MCAST_IGNORE));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(what: u32, union: &[u32]) -> Vec<u8> {
        let mut p = Vec::new();
        for v in [CN_IDX_PROC, CN_VAL_PROC, 0, 0] {
            p.extend_from_slice(&v.to_ne_bytes());
        }
        p.extend_from_slice(&0u16.to_ne_bytes());
        p.extend_from_slice(&0u16.to_ne_bytes());
        p.extend_from_slice(&what.to_ne_bytes());
        p.extend_from_slice(&0u32.to_ne_bytes());
        p.extend_from_slice(&0u64.to_ne_bytes());
        for v in union {
            p.extend_from_slice(&v.to_ne_bytes());
        }
        p
    }

    #[test]
    fn decodes_events() {
        assert_eq!(
            decode(&ev(PROC_EVENT_EXEC, &[10, 10])),
            Some(ProcEvent::Exec { pid: 10, tgid: 10 })
        );
        assert_eq!(
            decode(&ev(PROC_EVENT_FORK, &[1, 1, 20, 20])),
            Some(ProcEvent::Fork {
                parent_tgid: 1,
                child_pid: 20,
                child_tgid: 20
            })
        );
        assert_eq!(
            decode(&ev(PROC_EVENT_UID, &[5, 5, 1000, 0])),
            Some(ProcEvent::Uid {
                pid: 5,
                tgid: 5,
                ruid: 1000,
                euid: 0
            })
        );
        assert_eq!(
            decode(&ev(PROC_EVENT_EXIT, &[7, 7, 256, 17, 1, 1])),
            Some(ProcEvent::Exit {
                pid: 7,
                tgid: 7,
                code: 256
            })
        );
        let mut bad = ev(PROC_EVENT_EXEC, &[1, 1]);
        bad[0] = 9;
        assert_eq!(decode(&bad), None);
        assert_eq!(decode(&[0u8; 3]), None);
    }

    #[test]
    fn subscribe_layout() {
        let m = subscribe_msg(PROC_CN_MCAST_LISTEN);
        assert_eq!(m.len(), 40);
        assert_eq!(u32::from_ne_bytes(m[0..4].try_into().unwrap()), 40);
        assert_eq!(u32::from_ne_bytes(m[36..40].try_into().unwrap()), 1);
    }
}

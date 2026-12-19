//! Network sensor: diffs the kernel socket tables every `poll` interval and
//! merges conntrack tuples (when available). Each connection is attributed to a
//! process through socket inode → `/proc/<pid>/fd` ownership.

use super::conntrack::Tuple;
use super::{Ctx, Raw};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};
use vigil_core::event::{Event, EventKind, NetInfo, ProcessInfo, Severity};
use vigil_core::net::{self, Socket, TcpState};
use vigil_core::procfs::Proc;

#[derive(Debug, Clone)]
pub struct NetCfg {
    pub poll: Duration,
    pub ignore_loopback: bool,
    pub emit_listen: bool,
}

/// Local interface addresses (to decide conntrack direction).
pub fn local_addrs() -> HashSet<IpAddr> {
    let mut out = HashSet::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills ifap with a linked list we free below.
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
        return out;
    }
    let mut cur = ifap;
    while !cur.is_null() {
        // SAFETY: cur is a valid node of the list returned by getifaddrs.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null() {
            // SAFETY: ifa_addr is non-null and its family determines the concrete type.
            let fam = unsafe { (*ifa.ifa_addr).sa_family } as i32;
            if fam == libc::AF_INET {
                // SAFETY: family is AF_INET so this is a sockaddr_in.
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                out.insert(IpAddr::from(
                    u32::from_be(sin.sin_addr.s_addr).to_be_bytes(),
                ));
            } else if fam == libc::AF_INET6 {
                // SAFETY: family is AF_INET6 so this is a sockaddr_in6.
                let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                out.insert(IpAddr::from(sin6.sin6_addr.s6_addr));
            }
        }
        cur = ifa.ifa_next;
    }
    // SAFETY: ifap came from getifaddrs.
    unsafe { libc::freeifaddrs(ifap) };
    out
}

#[allow(clippy::too_many_arguments)]
fn conn_event(
    s_proto: &str,
    src: IpAddr,
    sport: u16,
    dst: IpAddr,
    dport: u16,
    dir: &str,
    inode: Option<u64>,
    pid: Option<i32>,
) -> Event {
    let kind = if dir == "listen" {
        EventKind::NetListen
    } else {
        EventKind::NetConnect
    };
    let mut e = Event::new("vigil-mon", kind);
    e.net = Some(NetInfo {
        proto: s_proto.trim_end_matches('6').to_string(),
        src_ip: net::unmap(src).to_string(),
        src_port: sport,
        dst_ip: net::unmap(dst).to_string(),
        dst_port: dport,
        direction: dir.to_string(),
        inode,
    });
    e.process = pid.map(|pid| ProcessInfo {
        pid,
        ..Default::default()
    });
    e
}

/// Lower bound of the kernel's ephemeral port range (default 32768).
pub fn ephemeral_start() -> u16 {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|x| x.parse().ok()))
        .unwrap_or(32768)
}

/// A bound-but-unconnected UDP socket on an ephemeral port is a client socket
/// (DNS, QUIC, WebRTC), not a service; only lower ports count as listeners.
fn is_service_listen(s: &Socket, eph: u16) -> bool {
    match s.proto {
        "udp" | "udp6" => s.local_port < eph,
        _ => true,
    }
}

/// Is this socket an active connection worth reporting?
fn is_conn(s: &Socket) -> bool {
    match s.proto {
        "tcp" | "tcp6" => matches!(
            s.state,
            TcpState::Established | TcpState::SynSent | TcpState::SynRecv
        ),
        _ => !s.remote.is_unspecified() && s.remote_port != 0,
    }
}

/// Stateful differ (separate from the thread loop for testability).
pub struct Tracker {
    cfg: NetCfg,
    proc: Proc,
    known: HashSet<u64>,
    recent: HashMap<String, Instant>,
    owners: HashMap<u64, i32>,
    locals: HashSet<IpAddr>,
    locals_at: Instant,
    primed: bool,
    eph: u16,
}

fn key(proto: &str, a: IpAddr, ap: u16, b: IpAddr, bp: u16) -> String {
    // Direction-independent key.
    let (x, y) = ((net::unmap(a), ap), (net::unmap(b), bp));
    let (lo, hi) = if x <= y { (x, y) } else { (y, x) };
    format!(
        "{}|{}|{}|{}|{}",
        proto.trim_end_matches('6'),
        lo.0,
        lo.1,
        hi.0,
        hi.1
    )
}

impl Tracker {
    pub fn new(cfg: NetCfg, proc: Proc) -> Self {
        Tracker {
            cfg,
            proc,
            known: HashSet::new(),
            recent: HashMap::new(),
            owners: HashMap::new(),
            locals: local_addrs(),
            locals_at: Instant::now(),
            primed: false,
            eph: ephemeral_start(),
        }
    }

    fn skip_loop(&self, a: IpAddr, b: IpAddr) -> bool {
        self.cfg.ignore_loopback && net::unmap(a).is_loopback() && net::unmap(b).is_loopback()
    }

    fn owner(&mut self, inode: u64) -> Option<i32> {
        if let Some(p) = self.owners.get(&inode) {
            return Some(*p);
        }
        self.owners = self.proc.socket_owners();
        self.owners.get(&inode).copied()
    }

    /// One poll step; returns events to emit.
    pub fn step(&mut self, tuples: Vec<Tuple>) -> Vec<Event> {
        let now = Instant::now();
        if now.duration_since(self.locals_at) > Duration::from_secs(60) {
            self.locals = local_addrs();
            self.locals_at = now;
        }
        self.recent
            .retain(|_, t| now.duration_since(*t) < Duration::from_secs(120));
        let socks = net::sockets(self.proc.root());
        let listen_ports: Vec<u16> = socks
            .iter()
            .filter(|s| s.is_listen())
            .map(|s| s.local_port)
            .collect();
        let mut out = Vec::new();
        let mut current = HashSet::with_capacity(socks.len());
        let fresh: Vec<&Socket> = socks
            .iter()
            .filter(|s| s.inode != 0 && !self.known.contains(&s.inode))
            .collect();
        if !fresh.is_empty() && self.primed {
            self.owners = self.proc.socket_owners();
        }
        // Outbound sides first so a local↔local connection is reported once, from the initiator.
        let mut ordered: Vec<&Socket> = socks.iter().collect();
        ordered.sort_by_key(|s| s.direction(&listen_ports) == "inbound");
        for s in ordered {
            if s.inode == 0 {
                continue;
            }
            current.insert(s.inode);
            if !self.primed || self.known.contains(&s.inode) {
                continue;
            }
            if s.is_listen() {
                if self.cfg.emit_listen
                    && is_service_listen(s, self.eph)
                    && !(self.cfg.ignore_loopback && net::unmap(s.local).is_loopback())
                {
                    let pid = self.owners.get(&s.inode).copied();
                    out.push(conn_event(
                        s.proto,
                        s.local,
                        s.local_port,
                        s.remote,
                        s.remote_port,
                        "listen",
                        Some(s.inode),
                        pid,
                    ));
                }
            } else if is_conn(s) && !self.skip_loop(s.local, s.remote) {
                let k = key(s.proto, s.local, s.local_port, s.remote, s.remote_port);
                if self.recent.insert(k, now).is_none() {
                    let dir = s.direction(&listen_ports);
                    let pid = self.owners.get(&s.inode).copied();
                    let (src, sp, dst, dp) = if dir == "inbound" {
                        (s.remote, s.remote_port, s.local, s.local_port)
                    } else {
                        (s.local, s.local_port, s.remote, s.remote_port)
                    };
                    out.push(conn_event(
                        s.proto,
                        src,
                        sp,
                        dst,
                        dp,
                        dir,
                        Some(s.inode),
                        pid,
                    ));
                }
            }
        }
        // Conntrack tuples that polling did not already report.
        for t in tuples {
            if self.skip_loop(t.src, t.dst) {
                continue;
            }
            let k = key(t.proto_name(), t.src, t.sport, t.dst, t.dport);
            if self.recent.contains_key(&k) {
                continue;
            }
            self.recent.insert(k.clone(), now);
            let m = socks
                .iter()
                .find(|s| key(s.proto, s.local, s.local_port, s.remote, s.remote_port) == k)
                .map(|s| s.inode);
            let pid = m.and_then(|ino| self.owner(ino));
            let dir = if self.locals.contains(&net::unmap(t.src)) {
                "outbound"
            } else if self.locals.contains(&net::unmap(t.dst)) {
                "inbound"
            } else {
                "forwarded"
            };
            out.push(conn_event(
                t.proto_name(),
                t.src,
                t.sport,
                t.dst,
                t.dport,
                dir,
                m,
                pid,
            ));
        }
        self.known = current;
        self.primed = true;
        out
    }
}

pub fn run(ctx: Ctx, cfg: NetCfg, ct: Option<Receiver<Tuple>>) {
    let poll = cfg.poll;
    let mut tr = Tracker::new(cfg, Proc::default());
    tr.step(Vec::new());
    ctx.status(
        "network",
        Severity::Info,
        format!(
            "network sensor: socket polling every {} ms",
            poll.as_millis()
        ),
    );
    while !ctx.stopped() {
        std::thread::sleep(poll);
        let tuples: Vec<Tuple> = ct
            .as_ref()
            .map(|r| r.try_iter().take(10_000).collect())
            .unwrap_or_default();
        for e in tr.step(tuples) {
            ctx.send(Raw::Ready(e));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn sees_new_connection_with_owner() {
        let cfg = NetCfg {
            poll: Duration::from_millis(10),
            ignore_loopback: false,
            emit_listen: true,
        };
        let mut tr = Tracker::new(cfg, Proc::default());
        tr.step(vec![]);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let _c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (_s, _) = l.accept().unwrap();
        let ev = tr.step(vec![]);
        let me = std::process::id() as i32;
        assert!(ev.iter().any(|e| e.kind == EventKind::NetListen && e.net.as_ref().unwrap().src_port == port), "{ev:#?}");
        let out = ev
            .iter()
            .find(|e| {
                e.kind == EventKind::NetConnect
                    && e.net.as_ref().unwrap().dst_port == port
                    && e.net.as_ref().unwrap().direction == "outbound"
            })
            .expect("outbound");
        assert_eq!(out.process.as_ref().unwrap().pid, me);
        let conns = ev
            .iter()
            .filter(|e| {
                e.kind == EventKind::NetConnect
                    && (e.net.as_ref().unwrap().dst_port == port
                        || e.net.as_ref().unwrap().src_port == port)
            })
            .count();
        assert_eq!(conns, 1, "one event per connection, not one per end");
        // Second step: nothing new, and a conntrack duplicate is suppressed.
        let n = out.net.clone().unwrap();
        let dup = Tuple {
            proto: 6,
            src: n.src_ip.parse().unwrap(),
            sport: n.src_port,
            dst: n.dst_ip.parse().unwrap(),
            dport: n.dst_port,
        };
        assert!(tr.step(vec![dup]).is_empty());
    }

    #[test]
    fn conntrack_only_tuple_is_reported() {
        let cfg = NetCfg {
            poll: Duration::from_millis(10),
            ignore_loopback: true,
            emit_listen: false,
        };
        let mut tr = Tracker::new(cfg, Proc::default());
        tr.step(vec![]);
        let t = Tuple {
            proto: 6,
            src: "10.9.8.7".parse().unwrap(),
            sport: 1,
            dst: "10.9.8.6".parse().unwrap(),
            dport: 2,
        };
        let ev = tr.step(vec![t.clone()]);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].net.as_ref().unwrap().direction, "forwarded");
        assert!(tr.step(vec![t]).is_empty());
    }
}

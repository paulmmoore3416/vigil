//! New-connection events from netfilter conntrack (`NETLINK_NETFILTER`,
//! group `NF_NETLINK_CONNTRACK_NEW`). Catches connections too short-lived for
//! socket-table polling, plus container/forwarded traffic. Needs `CAP_NET_ADMIN`.

use super::netlink::{self, NlSocket};
use super::Ctx;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::mpsc::SyncSender;
use vigil_core::event::Severity;

const NF_NETLINK_CONNTRACK_NEW: u32 = 1;
const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_NEW: u16 = 0;
const NLM_F_CREATE: u16 = 0x400;

const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V6_DST: u16 = 4;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;

/// Original-direction 5-tuple of a new conntrack entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tuple {
    pub proto: u8,
    pub src: IpAddr,
    pub sport: u16,
    pub dst: IpAddr,
    pub dport: u16,
}

impl Tuple {
    pub fn proto_name(&self) -> &'static str {
        match self.proto {
            6 => "tcp",
            17 => "udp",
            1 => "icmp",
            58 => "icmp6",
            132 => "sctp",
            _ => "other",
        }
    }
}

fn ip(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))),
        16 => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(b).ok()?))),
        _ => None,
    }
}

/// Decode one ctnetlink message payload (after nlmsghdr). Returns `None` for
/// non-NEW messages or unparsable data.
pub fn decode(ty: u16, flags: u16, payload: &[u8]) -> Option<Tuple> {
    if ty >> 8 != NFNL_SUBSYS_CTNETLINK
        || ty & 0xff != IPCTNL_MSG_CT_NEW
        || flags & NLM_F_CREATE == 0
    {
        return None;
    }
    let attrs = netlink::attrs(payload.get(4..)?); // skip nfgenmsg
    let orig = attrs.iter().find(|(t, _)| *t == CTA_TUPLE_ORIG)?.1;
    let (mut src, mut dst, mut proto, mut sport, mut dport) = (None, None, None, 0u16, 0u16);
    for (t, v) in netlink::attrs(orig) {
        match t {
            CTA_TUPLE_IP => {
                for (t2, v2) in netlink::attrs(v) {
                    match t2 {
                        CTA_IP_V4_SRC | CTA_IP_V6_SRC => src = ip(v2),
                        CTA_IP_V4_DST | CTA_IP_V6_DST => dst = ip(v2),
                        _ => {}
                    }
                }
            }
            CTA_TUPLE_PROTO => {
                for (t2, v2) in netlink::attrs(v) {
                    match t2 {
                        CTA_PROTO_NUM => proto = v2.first().copied(),
                        CTA_PROTO_SRC_PORT if v2.len() >= 2 => {
                            sport = u16::from_be_bytes([v2[0], v2[1]])
                        }
                        CTA_PROTO_DST_PORT if v2.len() >= 2 => {
                            dport = u16::from_be_bytes([v2[0], v2[1]])
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Some(Tuple {
        proto: proto?,
        src: src?,
        sport,
        dst: dst?,
        dport,
    })
}

pub fn open() -> io::Result<NlSocket> {
    NlSocket::open(
        libc::SOCK_RAW,
        libc::NETLINK_NETFILTER,
        NF_NETLINK_CONNTRACK_NEW,
    )
}

/// Forward decoded tuples (filtered by protocol) to the network sensor.
pub fn run(ctx: Ctx, sock: NlSocket, out: SyncSender<Tuple>, protocols: Vec<String>) {
    let mut buf = vec![0u8; 256 * 1024];
    ctx.status(
        "network",
        Severity::Info,
        format!("conntrack sensor active ({})", protocols.join(",")),
    );
    while !ctx.stopped() {
        let n = match sock.recv(&mut buf) {
            Ok(0) => continue,
            Ok(n) => n,
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => continue,
            Err(e) => {
                ctx.status(
                    "network",
                    Severity::Medium,
                    format!("conntrack socket failed: {e}"),
                );
                break;
            }
        };
        for (ty, flags, payload) in netlink::messages(&buf[..n]) {
            if let Some(t) = decode(ty, flags, payload) {
                if protocols.iter().any(|p| p == t.proto_name()) && out.try_send(t).is_err() {
                    ctx.dropped
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(ty: u16, payload: &[u8]) -> Vec<u8> {
        let len = 4 + payload.len();
        let mut v = Vec::new();
        v.extend_from_slice(&(len as u16).to_ne_bytes());
        v.extend_from_slice(&ty.to_ne_bytes());
        v.extend_from_slice(payload);
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v
    }

    #[test]
    fn decodes_new_tcp() {
        let ipn = [
            attr(CTA_IP_V4_SRC, &[192, 168, 1, 20]),
            attr(CTA_IP_V4_DST, &[1, 1, 1, 1]),
        ]
        .concat();
        let pr = [
            attr(CTA_PROTO_NUM, &[6]),
            attr(CTA_PROTO_SRC_PORT, &50000u16.to_be_bytes()),
            attr(CTA_PROTO_DST_PORT, &443u16.to_be_bytes()),
        ]
        .concat();
        let orig = [
            attr(CTA_TUPLE_IP | 0x8000, &ipn),
            attr(CTA_TUPLE_PROTO | 0x8000, &pr),
        ]
        .concat();
        let mut payload = vec![2, 0, 0, 0]; // nfgenmsg AF_INET
        payload.extend(attr(CTA_TUPLE_ORIG | 0x8000, &orig));
        let ty = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW;
        let t = decode(ty, NLM_F_CREATE, &payload).unwrap();
        assert_eq!(t.proto_name(), "tcp");
        assert_eq!(t.src.to_string(), "192.168.1.20");
        assert_eq!(t.dst.to_string(), "1.1.1.1");
        assert_eq!((t.sport, t.dport), (50000, 443));
        assert!(decode(ty, 0, &payload).is_none(), "updates are ignored");
    }
}

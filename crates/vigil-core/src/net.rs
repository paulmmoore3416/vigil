//! Socket tables (`/proc/net/{tcp,tcp6,udp,udp6}`) and IP/CIDR helpers.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// One row of a `/proc/net/*` socket table.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Socket {
    /// `tcp`, `tcp6`, `udp`, `udp6`.
    pub proto: &'static str,
    pub local: IpAddr,
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
    pub state: TcpState,
    pub uid: u32,
    pub inode: u64,
}

impl Socket {
    pub fn is_listen(&self) -> bool {
        match self.proto {
            "tcp" | "tcp6" => self.state == TcpState::Listen,
            // An unconnected UDP socket bound to a port is effectively "listening".
            _ => self.remote.is_unspecified() && self.remote_port == 0,
        }
    }

    /// Heuristic direction: if the local port is one we listen on, the connection is inbound.
    pub fn direction(&self, listening_ports: &[u16]) -> &'static str {
        if self.is_listen() {
            "listen"
        } else if listening_ports.contains(&self.local_port) {
            "inbound"
        } else {
            "outbound"
        }
    }

    /// Normalised 5-tuple key used for correlation (`proto|lip|lport|rip|rport`).
    pub fn key(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            self.proto.trim_end_matches('6'),
            unmap(self.local),
            self.local_port,
            unmap(self.remote),
            self.remote_port
        )
    }
}

/// Collapse IPv4-mapped IPv6 (`::ffff:1.2.3.4`) into plain IPv4.
pub fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// TCP connection state as encoded in `/proc/net/tcp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TcpState {
    Established,
    SynSent,
    SynRecv,
    FinWait1,
    FinWait2,
    TimeWait,
    Close,
    CloseWait,
    LastAck,
    Listen,
    Closing,
    NewSynRecv,
    Unknown(u8),
}

impl TcpState {
    pub fn from_hex(v: u8) -> Self {
        use TcpState::*;
        match v {
            0x01 => Established,
            0x02 => SynSent,
            0x03 => SynRecv,
            0x04 => FinWait1,
            0x05 => FinWait2,
            0x06 => TimeWait,
            0x07 => Close,
            0x08 => CloseWait,
            0x09 => LastAck,
            0x0A => Listen,
            0x0B => Closing,
            0x0C => NewSynRecv,
            x => Unknown(x),
        }
    }

    pub fn as_str(self) -> &'static str {
        use TcpState::*;
        match self {
            Established => "ESTABLISHED",
            SynSent => "SYN_SENT",
            SynRecv => "SYN_RECV",
            FinWait1 => "FIN_WAIT1",
            FinWait2 => "FIN_WAIT2",
            TimeWait => "TIME_WAIT",
            Close => "CLOSE",
            CloseWait => "CLOSE_WAIT",
            LastAck => "LAST_ACK",
            Listen => "LISTEN",
            Closing => "CLOSING",
            NewSynRecv => "NEW_SYN_RECV",
            Unknown(_) => "UNKNOWN",
        }
    }
}

/// Read all four socket tables under `proc_root` (normally `/proc`).
pub fn sockets(proc_root: &Path) -> Vec<Socket> {
    let mut out = Vec::new();
    for proto in ["tcp", "tcp6", "udp", "udp6"] {
        if let Ok(raw) = fs::read_to_string(proc_root.join("net").join(proto)) {
            out.extend(parse_table(proto, &raw));
        }
    }
    out
}

/// Parse one `/proc/net/<proto>` table.
pub fn parse_table(proto: &'static str, raw: &str) -> Vec<Socket> {
    raw.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 10 {
                return None;
            }
            let (local, local_port) = parse_addr(f[1])?;
            let (remote, remote_port) = parse_addr(f[2])?;
            let state = TcpState::from_hex(u8::from_str_radix(f[3], 16).ok()?);
            Some(Socket {
                proto,
                local,
                local_port,
                remote,
                remote_port,
                state,
                uid: f[7].parse().ok()?,
                inode: f[9].parse().ok()?,
            })
        })
        .collect()
}

/// Parse `0100007F:0035` (IPv4) or the 32-hex-digit IPv6 form.
fn parse_addr(s: &str) -> Option<(IpAddr, u16)> {
    let (a, p) = s.split_once(':')?;
    let port = u16::from_str_radix(p, 16).ok()?;
    let ip = match a.len() {
        8 => {
            let n = u32::from_str_radix(a, 16).ok()?;
            IpAddr::V4(Ipv4Addr::from(n.swap_bytes()))
        }
        32 => {
            let mut bytes = [0u8; 16];
            for w in 0..4 {
                let word = u32::from_str_radix(&a[w * 8..w * 8 + 8], 16).ok()?;
                bytes[w * 4..w * 4 + 4].copy_from_slice(&word.to_le_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    Some((ip, port))
}

/// An IPv4 or IPv6 network in CIDR notation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl std::str::FromStr for Cidr {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = a.trim().parse().map_err(|e| format!("bad ip '{a}': {e}"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            Some(p) => p
                .trim()
                .parse::<u8>()
                .map_err(|e| format!("bad prefix '{p}': {e}"))?,
            None => max,
        };
        if prefix > max {
            return Err(format!("prefix /{prefix} too long"));
        }
        Ok(Cidr { addr, prefix })
    }
}

impl Cidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, unmap(ip)) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix)
                };
                (u32::from(n) & mask) == (u32::from(i) & mask)
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix)
                };
                (u128::from(n) & mask) == (u128::from(i) & mask)
            }
            _ => false,
        }
    }
}

/// True for loopback, RFC1918, link-local, CGNAT (Tailscale) and ULA addresses.
pub fn is_private(ip: IpAddr) -> bool {
    match unmap(ip) {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0
   1: 1401A8C0:B3F2 22D8B85D:01BB 01 00000000:00000000 02:000A7B4E 00000000  1000        0 67890 2 0000000000000000 20 4 30 10 -1";

    #[test]
    fn parses_ipv4_table() {
        let s = parse_table("tcp", TCP);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].local.to_string(), "127.0.0.1");
        assert_eq!(s[0].local_port, 53);
        assert!(s[0].is_listen());
        assert_eq!(s[1].local.to_string(), "192.168.1.20");
        assert_eq!(s[1].remote.to_string(), "93.184.216.34");
        assert_eq!(s[1].remote_port, 443);
        assert_eq!(s[1].state, TcpState::Established);
        assert_eq!(s[1].uid, 1000);
        assert_eq!(s[1].inode, 67890);
        assert_eq!(s[1].direction(&[53]), "outbound");
    }

    #[test]
    fn parses_ipv6() {
        let (ip, port) = parse_addr("00000000000000000000000001000000:0016").unwrap();
        assert_eq!(ip.to_string(), "::1");
        assert_eq!(port, 22);
        let (ip, _) = parse_addr("0000000000000000FFFF00001401A8C0:0016").unwrap();
        assert_eq!(unmap(ip).to_string(), "192.168.1.20");
    }

    #[test]
    fn cidr_contains() {
        let c: Cidr = "192.168.0.0/16".parse().unwrap();
        assert!(c.contains("192.168.10.20".parse().unwrap()));
        assert!(!c.contains("10.0.0.1".parse().unwrap()));
        assert!(c.contains("::ffff:192.168.1.1".parse().unwrap()));
        let all: Cidr = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains("8.8.8.8".parse().unwrap()));
        let six: Cidr = "fd00::/8".parse().unwrap();
        assert!(six.contains("fd12::1".parse().unwrap()));
        assert!("1.2.3.4/33".parse::<Cidr>().is_err());
    }

    #[test]
    fn private_ranges() {
        assert!(is_private("100.100.1.2".parse().unwrap()));
        assert!(is_private("192.168.1.20".parse().unwrap()));
        assert!(!is_private("1.1.1.1".parse().unwrap()));
        assert!(is_private("fe80::1".parse().unwrap()));
    }
}

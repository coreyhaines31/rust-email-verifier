//! A stub DNS resolver that asks one recursive nameserver over UDP, retries on silence, and
//! repeats the question over TCP when the answer comes back truncated. `route` turns the
//! answers into where mail for a domain goes.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Instant;

use crate::dns::{self, Message, Mx};
use crate::netio;

/// Which nameserver to ask and how patiently.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub server: SocketAddr,
    /// Per attempt.
    pub timeout_ms: u64,
    pub attempts: u32,
}

impl Options {
    pub fn new(server: SocketAddr) -> Options {
        Options { server, timeout_ms: 5000, attempts: 2 }
    }
}

/// Why a lookup has no answer. None of these says the domain doesn't exist; that's
/// `MailRoute::NoDomain`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    Timeout,
    Network(String),
    BadReply(String),
    ServerFailure { rcode: u8 },
}

impl Failure {
    pub fn describe(&self) -> String {
        match self {
            Failure::Timeout => "the nameserver didn't answer in time".into(),
            Failure::Network(detail) => format!("couldn't reach the nameserver: {detail}"),
            Failure::BadReply(detail) => format!("the nameserver's answer was unreadable: {detail}"),
            Failure::ServerFailure { rcode } => {
                let name = match *rcode {
                    dns::RCODE_SERVFAIL => "SERVFAIL".to_string(),
                    dns::RCODE_REFUSED => "REFUSED".to_string(),
                    other => format!("rcode {other}"),
                };
                format!("the nameserver couldn't answer ({name})")
            }
        }
    }
}

/// Where mail for a domain goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MailRoute {
    /// MX records, lowest preference first.
    Mx(Vec<Mx>),
    /// No MX records, but the domain has an address, so it is its own mail server
    /// (RFC 5321 section 5.1).
    Implicit,
    /// The domain publishes a null MX: it accepts no mail (RFC 7505).
    NullMx,
    /// The domain doesn't exist (NXDOMAIN).
    NoDomain,
    /// The domain exists but has no MX records and no address.
    NoMailHosts,
}

/// The first IPv4 `nameserver` in resolv.conf text, on port 53.
pub fn nameserver_of(conf: &str) -> Option<SocketAddr> {
    conf.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        if words.next() != Some("nameserver") {
            return None;
        }
        let ip: Ipv4Addr = words.next()?.parse().ok()?;
        Some(SocketAddr::new(IpAddr::V4(ip), 53))
    })
}

/// The system's nameserver from `/etc/resolv.conf`.
pub fn system_nameserver() -> Option<SocketAddr> {
    nameserver_of(&std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default())
}

/// Asks for `name`'s `qtype` records. Succeeds with the message for NOERROR and NXDOMAIN;
/// other response codes fail with `ServerFailure`.
pub fn lookup(opts: &Options, name: &str, qtype: u16) -> Result<Message, Failure> {
    let id = u16::from_be_bytes(crate::random_bytes());
    let query = dns::query(id, name, qtype);
    let m = parse_reply(&udp_exchange(opts, &query, id)?, id)?;
    let m = if m.truncated { parse_reply(&tcp_exchange(opts, &query)?, id)? } else { m };
    if m.rcode != dns::RCODE_NOERROR && m.rcode != dns::RCODE_NXDOMAIN {
        return Err(Failure::ServerFailure { rcode: m.rcode });
    }
    Ok(m)
}

/// Where mail for `domain` goes.
pub fn route(opts: &Options, domain: &str) -> Result<MailRoute, Failure> {
    let m = lookup(opts, domain, dns::TYPE_MX)?;
    if m.rcode == dns::RCODE_NXDOMAIN {
        return Ok(MailRoute::NoDomain);
    }
    if !m.mx.is_empty() {
        if m.mx.len() == 1 && m.mx[0].host.is_empty() {
            return Ok(MailRoute::NullMx);
        }
        let mut records: Vec<Mx> = m.mx.into_iter().filter(|r| !r.host.is_empty()).collect();
        // Stable, so servers with equal preference keep the nameserver's order.
        records.sort_by_key(|r| r.preference);
        return Ok(MailRoute::Mx(records));
    }
    if addresses(opts, domain)?.is_empty() { Ok(MailRoute::NoMailHosts) } else { Ok(MailRoute::Implicit) }
}

/// `host`'s IPv4 addresses, then its IPv6 addresses.
pub fn addresses(opts: &Options, host: &str) -> Result<Vec<IpAddr>, Failure> {
    let a = lookup(opts, host, dns::TYPE_A)?;
    let mut out: Vec<IpAddr> = a.ipv4.iter().map(|&ip| IpAddr::V4(ip)).collect();
    if a.rcode == dns::RCODE_NXDOMAIN {
        return Ok(out);
    }
    let aaaa = lookup(opts, host, dns::TYPE_AAAA)?;
    out.extend(aaaa.ipv6.iter().map(|&ip| IpAddr::V6(ip)));
    Ok(out)
}

fn parse_reply(bytes: &[u8], id: u16) -> Result<Message, Failure> {
    let m = dns::parse(bytes).map_err(|e| Failure::BadReply(format!("malformed at byte {}", e.at)))?;
    if !m.is_response || m.id != id {
        return Err(Failure::BadReply("the reply doesn't match the question".into()));
    }
    Ok(m)
}

fn network(e: &std::io::Error) -> Failure {
    Failure::Network(netio::describe(e))
}

/// Sends `query` and waits for a datagram from the server with the same ID. The socket is
/// connected, so datagrams from other addresses never arrive; ones with other IDs are dropped.
fn udp_exchange(opts: &Options, query: &[u8], id: u16) -> Result<Vec<u8>, Failure> {
    let local: SocketAddr = if opts.server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }.parse().expect("literal");
    let sock = UdpSocket::bind(local).map_err(|e| network(&e))?;
    sock.connect(opts.server).map_err(|e| network(&e))?;
    for _ in 0..opts.attempts {
        sock.send(query).map_err(|e| network(&e))?;
        let deadline = Instant::now() + netio::ms(opts.timeout_ms);
        for _ in 0..16 {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            sock.set_read_timeout(Some(left)).map_err(|e| network(&e))?;
            let mut buf = [0u8; 4096];
            match sock.recv(&mut buf) {
                Ok(n) if n >= 2 && u16::from_be_bytes([buf[0], buf[1]]) == id => return Ok(buf[..n].to_vec()),
                Ok(_) => continue,
                Err(e) if netio::is_timeout(&e) => break,
                Err(e) => return Err(network(&e)),
            }
        }
    }
    Err(Failure::Timeout)
}

/// Sends `query` over TCP with its two-byte length prefix and reads one framed reply.
fn tcp_exchange(opts: &Options, query: &[u8]) -> Result<Vec<u8>, Failure> {
    let mut s = netio::connect(opts.server, opts.timeout_ms).map_err(|e| network(&e))?;
    let io = |e: std::io::Error| {
        if netio::is_timeout(&e) {
            Failure::Timeout
        } else if e.kind() == ErrorKind::UnexpectedEof {
            Failure::BadReply("the TCP answer ended early".into())
        } else {
            network(&e)
        }
    };
    s.set_read_timeout(Some(netio::ms(opts.timeout_ms))).map_err(io)?;
    s.set_write_timeout(Some(netio::ms(opts.timeout_ms))).map_err(io)?;
    let mut framed = (query.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(query);
    s.write_all(&framed).map_err(io)?;
    let mut len = [0u8; 2];
    s.read_exact(&mut len).map_err(io)?;
    let mut reply = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut reply).map_err(io)?;
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_first_ipv4_nameserver_from_resolv_conf() {
        let conf =
            "# generated\nsearch corp.example\nnameserver fe80::1\nnameserver   10.0.0.53\nnameserver 10.0.0.54\n";
        assert_eq!(nameserver_of(conf), Some("10.0.0.53:53".parse().unwrap()));
        assert_eq!(nameserver_of("search x\n"), None);
    }

    #[test]
    fn failures_read_as_sentences() {
        assert_eq!(Failure::ServerFailure { rcode: 2 }.describe(), "the nameserver couldn't answer (SERVFAIL)");
        assert_eq!(Failure::ServerFailure { rcode: 5 }.describe(), "the nameserver couldn't answer (REFUSED)");
        assert_eq!(Failure::ServerFailure { rcode: 4 }.describe(), "the nameserver couldn't answer (rcode 4)");
    }
}

//! A fake nameserver and a scripted fake SMTP server for tests, both on loopback. Each runs in
//! its own thread. The SMTP server records every command line it receives, so tests can check
//! what the probe said, and can offer STARTTLS with the test certificate for mx.example.test.
#![allow(dead_code)]

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use email_verifier::dns;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

const IDLE: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------------------------
// Fake nameserver

/// One record the fake nameserver gives. `name` is lowercase.
#[derive(Clone)]
pub struct Rr {
    pub name: String,
    pub rtype: u16,
    pub rdata: Vec<u8>,
}

/// What the fake nameserver knows. A name in `nxdomain`, `servfail` or `silent` gets that
/// treatment for every type; a name in `truncate` gets an empty TC=1 answer over UDP and its
/// records over TCP.
#[derive(Clone, Default)]
pub struct Zone {
    pub records: Vec<Rr>,
    pub nxdomain: Vec<&'static str>,
    pub servfail: Vec<&'static str>,
    pub silent: Vec<&'static str>,
    pub truncate: Vec<&'static str>,
}

pub fn mx(name: &str, preference: u16, host: &str) -> Rr {
    let mut rdata = preference.to_be_bytes().to_vec();
    dns::push_name(&mut rdata, host);
    Rr { name: name.into(), rtype: dns::TYPE_MX, rdata }
}

pub fn a(name: &str, ip: &str) -> Rr {
    let v4: std::net::Ipv4Addr = ip.parse().unwrap();
    Rr { name: name.into(), rtype: dns::TYPE_A, rdata: v4.octets().to_vec() }
}

pub fn aaaa(name: &str, ip: &str) -> Rr {
    let v6: std::net::Ipv6Addr = ip.parse().unwrap();
    Rr { name: name.into(), rtype: dns::TYPE_AAAA, rdata: v6.octets().to_vec() }
}

/// The reply to `query` from `zone`, or `None` when the name is silent or the query is
/// unreadable.
pub fn answer(zone: &Zone, query: &[u8], over_tcp: bool) -> Option<Vec<u8>> {
    let q = dns::parse(query).ok()?;
    let name = q.question_name.as_str();
    if zone.silent.contains(&name) {
        return None;
    }
    let rcode: u16 = if zone.nxdomain.contains(&name) {
        3
    } else if zone.servfail.contains(&name) {
        2
    } else {
        0
    };
    let tc = !over_tcp && zone.truncate.contains(&name);
    let matching: Vec<&Rr> = if rcode == 0 && !tc {
        zone.records.iter().filter(|rr| rr.name == name && rr.rtype == q.question_type).collect()
    } else {
        Vec::new()
    };
    let flags = 0x8180 | rcode | if tc { 0x0200 } else { 0 };
    let mut b = Vec::new();
    for v in [q.id, flags, 1, matching.len() as u16, 0, 0] {
        b.extend_from_slice(&v.to_be_bytes());
    }
    dns::push_name(&mut b, name);
    b.extend_from_slice(&q.question_type.to_be_bytes());
    b.extend_from_slice(&dns::CLASS_IN.to_be_bytes());
    for rr in matching {
        dns::push_name(&mut b, &rr.name);
        b.extend_from_slice(&rr.rtype.to_be_bytes());
        b.extend_from_slice(&dns::CLASS_IN.to_be_bytes());
        b.extend_from_slice(&60u32.to_be_bytes());
        b.extend_from_slice(&(rr.rdata.len() as u16).to_be_bytes());
        b.extend_from_slice(&rr.rdata);
    }
    Some(b)
}

/// A fake nameserver answering from a `Zone` on a loopback UDP port. It stops on `stop`, or
/// after sitting idle for 10 seconds.
pub struct DnsServer {
    pub port: u16,
    udp: JoinHandle<u64>,
    tcp: Option<JoinHandle<bool>>,
}

impl DnsServer {
    pub fn start(zone: Zone) -> DnsServer {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = sock.local_addr().unwrap().port();
        let udp = std::thread::spawn(move || serve_dns_udp(sock, &zone));
        DnsServer { port, udp, tcp: None }
    }

    /// Like `start`, and also serves one TCP connection on the same port, for truncation
    /// fallback.
    pub fn start_with_tcp(zone: Zone) -> DnsServer {
        let mut s = DnsServer::start(zone.clone());
        let listener = TcpListener::bind(("127.0.0.1", s.port)).unwrap();
        s.tcp = Some(std::thread::spawn(move || serve_dns_tcp_once(listener, &zone)));
        s
    }

    pub fn addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }

    /// Stops the server. Returns how many UDP queries it answered and whether it answered one
    /// over TCP.
    pub fn stop(self) -> (u64, bool) {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let _ = s.send_to(b"STOP", self.addr());
        let answered = self.udp.join().unwrap();
        let tcp = self.tcp.map(|t| t.join().unwrap()).unwrap_or(false);
        (answered, tcp)
    }
}

fn serve_dns_udp(sock: UdpSocket, zone: &Zone) -> u64 {
    sock.set_read_timeout(Some(IDLE)).unwrap();
    let mut answered = 0;
    let mut buf = [0u8; 1500];
    while let Ok((n, from)) = sock.recv_from(&mut buf) {
        if &buf[..n] == b"STOP" {
            break;
        }
        let Some(reply) = answer(zone, &buf[..n], false) else { continue };
        let _ = sock.send_to(&reply, from);
        answered += 1;
    }
    answered
}

fn serve_dns_tcp_once(listener: TcpListener, zone: &Zone) -> bool {
    listener.set_nonblocking(true).unwrap();
    let deadline = std::time::Instant::now() + IDLE;
    let mut conn = loop {
        match listener.accept() {
            Ok((c, _)) => break c,
            Err(e) if e.kind() == ErrorKind::WouldBlock && std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return false,
        }
    };
    conn.set_nonblocking(false).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut len = [0u8; 2];
    if conn.read_exact(&mut len).is_err() {
        return false;
    }
    let mut query = vec![0u8; u16::from_be_bytes(len) as usize];
    if conn.read_exact(&mut query).is_err() {
        return false;
    }
    let Some(reply) = answer(zone, &query, true) else { return false };
    let mut framed = (reply.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&reply);
    conn.write_all(&framed).is_ok()
}

// ---------------------------------------------------------------------------------------------
// Fake SMTP server

/// How the fake server behaves. Replies are raw text without the final CRLF; put "\r\n"
/// between the lines of a multi-line reply.
#[derive(Clone)]
pub struct SmtpScript {
    pub greeting: String,
    pub ehlo: String,
    pub helo: String,
    pub mail: String,
    /// The reply to RCPT TO for each address (lowercase, without angle brackets).
    pub rcpt: Vec<(String, String)>,
    pub rcpt_default: String,
    /// The reply to STARTTLS. A reply starting with 220 starts a TLS handshake. Offer the
    /// extension by listing it in `ehlo`.
    pub starttls: String,
    /// The reply to EHLO once the session is encrypted.
    pub ehlo_tls: String,
    /// Accept the connection but never say anything.
    pub silent: bool,
}

impl Default for SmtpScript {
    fn default() -> SmtpScript {
        SmtpScript {
            greeting: "220 fake.test ESMTP ready".into(),
            ehlo: "250-fake.test hello\r\n250-SIZE 10240000\r\n250 8BITMIME".into(),
            helo: "250 fake.test".into(),
            mail: "250 2.1.0 Sender OK".into(),
            rcpt: Vec::new(),
            rcpt_default: "550 5.1.1 No such user here".into(),
            starttls: "502 5.5.1 STARTTLS not supported".into(),
            ehlo_tls: "250-fake.test hello again\r\n250 8BITMIME".into(),
            silent: false,
        }
    }
}

impl SmtpScript {
    /// A script whose RCPT TO for `address` gets `reply`.
    pub fn accepting(address: &str, reply: &str) -> SmtpScript {
        SmtpScript { rcpt: vec![(address.into(), reply.into())], ..SmtpScript::default() }
    }

    /// Offers STARTTLS in EHLO and agrees to it.
    pub fn with_starttls(mut self) -> SmtpScript {
        self.ehlo = EHLO_STARTTLS.into();
        self.starttls = "220 2.0.0 Ready to start TLS".into();
        self
    }
}

/// An EHLO reply that offers STARTTLS.
pub const EHLO_STARTTLS: &str = "250-fake.test hello\r\n250-SIZE 10240000\r\n250-STARTTLS\r\n250 8BITMIME";

/// What the fake server records when its TLS handshake finished, and when it failed.
pub const SEEN_TLS: &str = "(tls established)";
pub const SEEN_TLS_FAILED: &str = "(tls failed)";

/// The name on the test leaf certificate.
pub const TEST_TLS_HOST: &str = "mx.example.test";

const TEST_ROOT_DER: &[u8] = include_bytes!("../fixtures/test_root.der");
const TEST_LEAF_DER: &[u8] = include_bytes!("../fixtures/test_leaf.der");
const TEST_LEAF_KEY: &[u8] = include_bytes!("../fixtures/test_leaf_key.der");

/// The CAs that trust the fake server's certificate.
pub fn test_roots() -> Arc<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(TEST_ROOT_DER)).unwrap();
    Arc::new(roots)
}

fn test_tls_server() -> Arc<ServerConfig> {
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_LEAF_KEY));
    let cfg = ServerConfig::builder_with_provider(email_verifier::netio::crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(TEST_LEAF_DER)], key)
        .unwrap();
    Arc::new(cfg)
}

/// A fake SMTP server on a loopback listener, serving connections one after another.
pub struct SmtpServer {
    pub port: u16,
    handle: JoinHandle<Vec<String>>,
}

impl SmtpServer {
    /// Serves one connection on an ephemeral port of 127.0.0.1.
    pub fn start(script: SmtpScript) -> SmtpServer {
        SmtpServer::start_on("127.0.0.1", 0, script, 1)
    }

    /// Serves up to `connections` connections on `ip` (such as "127.0.0.2") and `port`
    /// (0 picks one).
    pub fn start_on(ip: &str, port: u16, script: SmtpScript, connections: usize) -> SmtpServer {
        let listener = TcpListener::bind((ip.parse::<IpAddr>().unwrap(), port)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || serve_smtp(listener, &script, connections));
        SmtpServer { port, handle }
    }

    /// Connects and hangs up, so a server nobody used stops waiting.
    pub fn poke(&self) {
        let _ = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], self.port)), Duration::from_secs(1));
    }

    /// Waits for the server to finish. Returns the command lines received, in order, with
    /// `SEEN_TLS` or `SEEN_TLS_FAILED` after a STARTTLS that it agreed to.
    pub fn join(self) -> Vec<String> {
        self.handle.join().unwrap()
    }
}

/// A loopback port with nothing listening on it.
pub fn closed_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn serve_smtp(listener: TcpListener, script: &SmtpScript, connections: usize) -> Vec<String> {
    listener.set_nonblocking(true).unwrap();
    let mut seen = Vec::new();
    for _ in 0..connections {
        let deadline = std::time::Instant::now() + IDLE;
        let sock = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == ErrorKind::WouldBlock && std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return seen,
            }
        };
        sock.set_nonblocking(false).unwrap();
        sock.set_read_timeout(Some(IDLE)).unwrap();
        sock.set_write_timeout(Some(IDLE)).unwrap();
        converse(sock, script, &mut seen);
    }
    seen
}

trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

fn converse(sock: TcpStream, script: &SmtpScript, seen: &mut Vec<String>) {
    if script.silent {
        // Hold the connection until the client gives up.
        let _ = (&sock).read(&mut [0u8; 64]);
        return;
    }
    let mut conn: Box<dyn Stream> = Box::new(sock.try_clone().unwrap());
    if say(&mut conn, &script.greeting).is_err() {
        return;
    }
    let mut inbox: Vec<u8> = Vec::new();
    let mut encrypted = false;
    loop {
        let Some(nl) = inbox.iter().position(|&b| b == b'\n') else {
            let mut buf = [0u8; 4096];
            match conn.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => inbox.extend_from_slice(&buf[..n]),
            }
            continue;
        };
        let line = String::from_utf8_lossy(&inbox[..nl]).trim().to_string();
        inbox.drain(..=nl);
        seen.push(line.clone());
        let verb = line.split(' ').next().unwrap_or("").to_ascii_uppercase();
        let reply = if verb == "EHLO" {
            if encrypted { script.ehlo_tls.clone() } else { script.ehlo.clone() }
        } else if verb == "HELO" {
            script.helo.clone()
        } else if verb == "STARTTLS" {
            if say(&mut conn, &script.starttls).is_err() {
                return;
            }
            if !script.starttls.starts_with("220") {
                continue;
            }
            drop(conn);
            let mut tls = ServerConnection::new(test_tls_server()).unwrap();
            let mut raw = sock.try_clone().unwrap();
            let mut ok = true;
            while tls.is_handshaking() {
                if tls.complete_io(&mut raw).is_err() {
                    ok = false;
                    break;
                }
            }
            if !ok {
                seen.push(SEEN_TLS_FAILED.into());
                return;
            }
            seen.push(SEEN_TLS.into());
            encrypted = true;
            inbox.clear();
            conn = Box::new(StreamOwned::new(tls, raw));
            continue;
        } else if verb.starts_with("MAIL") {
            script.mail.clone()
        } else if verb.starts_with("RCPT") {
            rcpt_reply(script, &line)
        } else if verb == "RSET" || verb == "NOOP" {
            "250 2.0.0 OK".into()
        } else if verb == "DATA" {
            "354 go ahead".into()
        } else if verb == "QUIT" {
            let _ = say(&mut conn, "221 2.0.0 bye");
            return;
        } else {
            "502 5.5.2 command not recognized".into()
        };
        if say(&mut conn, &reply).is_err() {
            return;
        }
    }
}

fn rcpt_reply(script: &SmtpScript, line: &str) -> String {
    let open = line.find('<').unwrap_or(0);
    let close = line.rfind('>').unwrap_or(line.len());
    let address = if close > open { line[open + 1..close].to_ascii_lowercase() } else { String::new() };
    script
        .rcpt
        .iter()
        .find(|(a, _)| *a == address)
        .map(|(_, r)| r.clone())
        .unwrap_or_else(|| script.rcpt_default.clone())
}

fn say(conn: &mut Box<dyn Stream>, reply: &str) -> std::io::Result<()> {
    conn.write_all(format!("{reply}\r\n").as_bytes())?;
    conn.flush()
}

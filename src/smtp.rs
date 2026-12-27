//! The SMTP probe. It connects to a domain's mail servers in preference order, says EHLO,
//! switches to TLS with STARTTLS when the server offers it, gives a sender with MAIL FROM, and
//! asks RCPT TO for the address. It never sends DATA, so no message is ever sent, and it ends
//! every session with QUIT.
//!
//! When the server accepts the address, the probe asks RCPT TO once more for a random address
//! at the same domain. A server that accepts that too accepts every address ("catch-all"), so
//! its yes says nothing about the real mailbox.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use rustls::RootCertStore;

use crate::netio::{self, Conn, ConnError};

/// Replies longer than this per line are refused as garbage.
pub const MAX_LINE: usize = 4096;
/// Multi-line replies longer than this are refused as garbage.
pub const MAX_LINES: usize = 128;

/// How to probe.
#[derive(Clone)]
pub struct Options {
    pub port: u16,
    /// The name given in EHLO. Many servers check that it resolves; use a name you control.
    pub helo: String,
    /// The MAIL FROM address. Empty sends the null reverse path `<>`.
    pub mail_from: String,
    /// For connecting and for each reply.
    pub timeout_ms: u64,
    /// How many MX hosts to try before giving up.
    pub max_hosts: usize,
    pub check_catch_all: bool,
    /// The CAs a STARTTLS certificate must chain to. When the check fails, the probe reconnects
    /// and goes on without TLS, so an empty store means every session ends up in the clear.
    pub roots: Arc<RootCertStore>,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            port: 25,
            helo: String::new(),
            mail_from: String::new(),
            timeout_ms: 15000,
            max_hosts: 3,
            check_catch_all: true,
            roots: Arc::new(RootCertStore::empty()),
        }
    }
}

/// A mail server and its addresses, in the order to try them.
#[derive(Debug, Clone)]
pub struct Target {
    pub host: String,
    pub addrs: Vec<IpAddr>,
}

/// One server reply. `enhanced` is the RFC 3463 status code, such as "5.1.1", or "".
/// `text` is every line's text joined by spaces, without the enhanced code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub code: u16,
    pub enhanced: String,
    pub text: String,
}

impl Reply {
    /// The reply as the server would show it, such as "550 5.1.1 no such user".
    pub fn summary(&self) -> String {
        let mut s = self.code.to_string();
        for part in [&self.enhanced, &self.text] {
            if !part.is_empty() {
                s.push(' ');
                s.push_str(part);
            }
        }
        s
    }
}

/// What the server said about the mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mailbox {
    /// RCPT TO got 250 or 251.
    Accepted,
    /// RCPT TO got a permanent "no such mailbox" kind of failure.
    Rejected,
    /// RCPT TO got a temporary failure that mentions greylisting. Try again later.
    Greylisted,
    /// A temporary (4xx) failure. Try again later.
    TempFailure,
    /// The server refused the probe by policy (5.7.x, a 554, or it refused the session), so it
    /// said nothing about the mailbox.
    Blocked,
    /// No server could be reached or none finished the greeting in time.
    Unreachable,
    /// A server replied with something that isn't SMTP.
    ProtocolError,
    /// The probe didn't run.
    Skipped,
}

impl Mailbox {
    pub fn label(self) -> &'static str {
        match self {
            Mailbox::Accepted => "accepted",
            Mailbox::Rejected => "rejected",
            Mailbox::Greylisted => "greylisted",
            Mailbox::TempFailure => "temporary_failure",
            Mailbox::Blocked => "blocked",
            Mailbox::Unreachable => "unreachable",
            Mailbox::ProtocolError => "protocol_error",
            Mailbox::Skipped => "skipped",
        }
    }
}

/// Whether the server accepts mail for any address at the domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatchAll {
    /// It accepted a random address too, so the mailbox's status is unknown.
    Yes,
    /// It rejected a random address.
    No,
    /// The check ran but got no clear answer.
    Unknown,
    /// The check didn't run, because the address wasn't accepted or the check is off.
    NotChecked,
}

impl CatchAll {
    pub fn label(self) -> &'static str {
        match self {
            CatchAll::Yes => "yes",
            CatchAll::No => "no",
            CatchAll::Unknown => "unknown",
            CatchAll::NotChecked => "not_checked",
        }
    }
}

/// What happened with STARTTLS (RFC 3207) on the server that decided the probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartTls {
    /// The session switched to TLS 1.3, with a verified certificate, before MAIL FROM.
    Encrypted,
    /// The server didn't offer STARTTLS, so the probe went on without encryption.
    NotOffered,
    /// The server offered STARTTLS but refused the command, so the probe went on without
    /// encryption.
    Refused,
    /// The TLS handshake failed (an untrusted certificate, or a server without TLS 1.3, for
    /// example), so the probe reconnected and went on without encryption.
    Failed,
    /// No session got as far as EHLO.
    NotChecked,
}

impl StartTls {
    pub fn label(self) -> &'static str {
        match self {
            StartTls::Encrypted => "encrypted",
            StartTls::NotOffered => "not_offered",
            StartTls::Refused => "refused",
            StartTls::Failed => "failed",
            StartTls::NotChecked => "not_checked",
        }
    }
}

/// Whether an EHLO reply lists the STARTTLS extension.
pub fn offers_starttls(ehlo: &Reply) -> bool {
    ehlo.code == 250 && ehlo.text.split(' ').any(|w| w.eq_ignore_ascii_case("STARTTLS"))
}

/// One connection attempt and how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt {
    pub host: String,
    pub ip: String,
    pub outcome: String,
}

/// The probe's result. `host` and `reply` come from the server that decided `mailbox`, if any.
#[derive(Debug, Clone)]
pub struct Probe {
    pub mailbox: Mailbox,
    pub catch_all: CatchAll,
    pub tls: StartTls,
    pub host: String,
    pub reply: Option<Reply>,
    pub attempts: Vec<Attempt>,
}

/// A reply line that isn't SMTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadReply {
    pub line: String,
}

/// Splits a byte stream into SMTP replies, handling multi-line replies (`250-...`) and replies
/// split across reads.
#[derive(Debug, Default)]
pub struct Reader {
    inbox: Vec<u8>,
    code: u16,
    lines: Vec<String>,
    enhanced: String,
}

impl Reader {
    pub fn new() -> Reader {
        Reader::default()
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        self.inbox.extend_from_slice(bytes);
    }

    /// Whether bytes past the last whole reply are waiting.
    pub fn has_pending(&self) -> bool {
        !self.inbox.is_empty()
    }

    /// The next whole reply in what has been fed, or `None` when it needs more bytes.
    pub fn next_reply(&mut self) -> Result<Option<Reply>, BadReply> {
        loop {
            let Some(nl) = self.inbox.iter().position(|&b| b == b'\n') else {
                if self.inbox.len() > MAX_LINE {
                    return Err(BadReply { line: format!("(a line longer than {MAX_LINE} bytes)") });
                }
                return Ok(None);
            };
            let end = if nl > 0 && self.inbox[nl - 1] == b'\r' { nl - 1 } else { nl };
            let line = String::from_utf8_lossy(&self.inbox[..end]).into_owned();
            self.inbox.drain(..=nl);
            if line.len() > MAX_LINE {
                return Err(BadReply { line: line.chars().take(80).collect() });
            }
            let b = line.as_bytes();
            if b.len() < 3 || !b[..3].iter().all(u8::is_ascii_digit) {
                return Err(BadReply { line });
            }
            let code = b[..3].iter().fold(0u16, |n, d| n * 10 + u16::from(d - b'0'));
            if !(200..=599).contains(&code) || (!self.lines.is_empty() && code != self.code) {
                return Err(BadReply { line });
            }
            let sep = b.get(3).copied().unwrap_or(b' ');
            if sep != b' ' && sep != b'-' {
                return Err(BadReply { line });
            }
            let text = line.get(4..).unwrap_or("").trim();
            let (enhanced, rest) = split_enhanced(text, code);
            if self.lines.is_empty() {
                self.code = code;
                self.enhanced = enhanced;
            }
            self.lines.push(rest);
            if sep == b'-' {
                if self.lines.len() > MAX_LINES {
                    return Err(BadReply { line: format!("(more than {MAX_LINES} lines in one reply)") });
                }
                continue;
            }
            let lines = std::mem::take(&mut self.lines);
            let enhanced = std::mem::take(&mut self.enhanced);
            return Ok(Some(Reply { code, enhanced, text: lines.join(" ").trim().to_string() }));
        }
    }
}

/// The mailbox status a RCPT TO reply means.
pub fn classify_rcpt(r: &Reply) -> Mailbox {
    match r.code {
        250 | 251 => Mailbox::Accepted,
        400..=499 => temporary(r),
        500.. if r.enhanced.starts_with("5.7.") => Mailbox::Blocked,
        554 if r.enhanced.is_empty() => Mailbox::Blocked,
        500.. => Mailbox::Rejected,
        // 252 "cannot verify" and anything else in 2xx or 3xx: the server won't say.
        _ => Mailbox::Blocked,
    }
}

/// What a RCPT TO reply for the random decoy address says about catch-all.
pub fn classify_decoy(r: &Reply) -> CatchAll {
    match classify_rcpt(r) {
        Mailbox::Accepted => CatchAll::Yes,
        Mailbox::Rejected => CatchAll::No,
        _ => CatchAll::Unknown,
    }
}

/// Probes `address` at each target in turn. `decoy` is the random address for the catch-all
/// check, at the same domain.
pub fn probe(opts: &Options, targets: &[Target], address: &str, decoy: &str) -> Probe {
    let tls_config = netio::client_config(opts.roots.clone());
    let mut attempts = Vec::new();
    let mut refusal: Option<Reply> = None;
    let mut refusal_tls = StartTls::NotChecked;
    let mut saw_garbage = false;
    for t in targets.iter().take(opts.max_hosts) {
        let attempt = |ip: &str, outcome: String| Attempt { host: t.host.clone(), ip: ip.to_string(), outcome };
        if t.addrs.is_empty() {
            attempts.push(attempt("", "no address records".into()));
            continue;
        }
        // At most two addresses per host, so one dead host can't eat the whole budget.
        for &ip_addr in t.addrs.iter().take(2) {
            let addr = SocketAddr::new(ip_addr, opts.port);
            let ip = addr.to_string();
            let session_with = |starttls| session(opts, &tls_config, &t.host, addr, address, decoy, starttls);
            let mut s = session_with(true);
            // A failed handshake leaves nothing to talk to, so reconnect and go on in the clear,
            // as mail servers do with each other.
            let mut tls_failed = false;
            if let Ok(Session::TlsFailed { detail }) = &s {
                attempts.push(attempt(&ip, format!("STARTTLS failed: {detail}; retrying without TLS")));
                tls_failed = true;
                s = session_with(false);
            }
            let tls_of = |tls| if tls_failed { StartTls::Failed } else { tls };
            match s {
                Err(e) => {
                    saw_garbage |= matches!(e, SessionError::Protocol(_));
                    attempts.push(attempt(&ip, e.describe()));
                }
                Ok(Session::Decided { mailbox, catch_all, reply, tls }) => {
                    attempts.push(attempt(&ip, format!("RCPT TO: {}", reply.summary())));
                    return Probe {
                        mailbox,
                        catch_all,
                        tls: tls_of(tls),
                        host: t.host.clone(),
                        reply: Some(reply),
                        attempts,
                    };
                }
                Ok(Session::Refused { reply, stage, tls }) => {
                    attempts.push(attempt(&ip, format!("{stage}: {}", reply.summary())));
                    refusal = Some(reply);
                    refusal_tls = tls_of(tls);
                    break;
                }
                Ok(Session::TlsFailed { detail }) => {
                    attempts.push(attempt(&ip, format!("STARTTLS failed: {detail}")));
                }
            }
        }
    }
    let mailbox = match &refusal {
        Some(r) if (400..500).contains(&r.code) => temporary(r),
        Some(_) => Mailbox::Blocked,
        None if saw_garbage => Mailbox::ProtocolError,
        None => Mailbox::Unreachable,
    };
    Probe { mailbox, catch_all: CatchAll::NotChecked, tls: refusal_tls, host: String::new(), reply: refusal, attempts }
}

/// Why a session ended before the server said anything about the mailbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    Network(String),
    Timeout { stage: String },
    Closed { stage: String },
    Protocol(String),
}

impl SessionError {
    pub fn describe(&self) -> String {
        match self {
            SessionError::Network(detail) | SessionError::Protocol(detail) => detail.clone(),
            SessionError::Timeout { stage } => format!("no reply to {stage} in time"),
            SessionError::Closed { stage } => format!("the server closed the connection before replying to {stage}"),
        }
    }
}

enum Session {
    Decided {
        mailbox: Mailbox,
        catch_all: CatchAll,
        reply: Reply,
        tls: StartTls,
    },
    Refused {
        reply: Reply,
        stage: &'static str,
        tls: StartTls,
    },
    /// The server agreed to STARTTLS but the handshake failed, which leaves the connection
    /// unusable.
    TlsFailed {
        detail: String,
    },
}

/// One SMTP session with the server at `addr`, named `host`. With `starttls`, it switches to TLS
/// when the server offers it.
fn session(
    opts: &Options,
    tls_config: &Arc<rustls::ClientConfig>,
    host: &str,
    addr: SocketAddr,
    rcpt: &str,
    decoy: &str,
    starttls: bool,
) -> Result<Session, SessionError> {
    let sock = netio::connect(addr, opts.timeout_ms).map_err(|e| SessionError::Network(netio::describe(&e)))?;
    let mut s = Dialog { c: Conn::Clear(sock), r: Reader::new(), timeout_ms: opts.timeout_ms };
    let res = s.run(opts, tls_config, host, rcpt, decoy, starttls);
    s.c.close();
    res
}

struct Dialog {
    c: Conn,
    r: Reader,
    timeout_ms: u64,
}

impl Dialog {
    fn run(
        &mut self,
        opts: &Options,
        tls_config: &Arc<rustls::ClientConfig>,
        host: &str,
        rcpt: &str,
        decoy: &str,
        starttls: bool,
    ) -> Result<Session, SessionError> {
        let greeting = self.read_reply("the greeting")?;
        if greeting.code != 220 {
            return Ok(Session::Refused { reply: greeting, stage: "greeting", tls: StartTls::NotChecked });
        }
        let mut tls = StartTls::NotOffered;
        let hello = self.command(&format!("EHLO {}", opts.helo), "EHLO")?;
        if hello.code != 250 {
            let helo = self.command(&format!("HELO {}", opts.helo), "HELO")?;
            if helo.code != 250 {
                self.quit();
                return Ok(Session::Refused { reply: helo, stage: "HELO", tls: StartTls::NotChecked });
            }
        } else if starttls && offers_starttls(&hello) {
            let answer = self.command("STARTTLS", "STARTTLS")?;
            if answer.code == 220 {
                // Anything after the 220 arrived in the clear, before TLS, so trusting it would
                // let an attacker inject replies into the encrypted session (RFC 3207 §4.2).
                if self.r.has_pending() {
                    return Ok(Session::TlsFailed { detail: "the server sent more after its STARTTLS reply".into() });
                }
                if let Err(e) = self.c.start_tls_client(host, tls_config.clone(), self.timeout_ms) {
                    return Ok(Session::TlsFailed { detail: conn_detail(&e) });
                }
                tls = StartTls::Encrypted;
                // RFC 3207 §4.2: forget what the server said before TLS and greet it again.
                self.r = Reader::new();
                let again = self.command(&format!("EHLO {}", opts.helo), "EHLO after STARTTLS")?;
                if again.code != 250 {
                    self.quit();
                    return Ok(Session::Refused { reply: again, stage: "EHLO after STARTTLS", tls });
                }
            } else {
                tls = StartTls::Refused;
            }
        }
        let mail = self.command(&format!("MAIL FROM:<{}>", opts.mail_from), "MAIL FROM")?;
        if mail.code != 250 {
            self.quit();
            return Ok(Session::Refused { reply: mail, stage: "MAIL FROM", tls });
        }
        let reply = self.command(&format!("RCPT TO:<{rcpt}>"), "RCPT TO")?;
        let mailbox = classify_rcpt(&reply);
        let mut catch_all = CatchAll::NotChecked;
        if mailbox == Mailbox::Accepted && opts.check_catch_all {
            catch_all = match self.command(&format!("RCPT TO:<{decoy}>"), "RCPT TO") {
                Ok(r) => classify_decoy(&r),
                Err(_) => CatchAll::Unknown,
            };
        }
        self.quit();
        Ok(Session::Decided { mailbox, catch_all, reply, tls })
    }

    fn command(&mut self, line: &str, stage: &str) -> Result<Reply, SessionError> {
        self.command_within(line, stage, self.timeout_ms)
    }

    fn command_within(&mut self, line: &str, stage: &str, timeout_ms: u64) -> Result<Reply, SessionError> {
        self.c.send(format!("{line}\r\n").as_bytes(), timeout_ms).map_err(|e| session_error(e, stage))?;
        self.read_reply_within(stage, timeout_ms)
    }

    fn read_reply(&mut self, stage: &str) -> Result<Reply, SessionError> {
        self.read_reply_within(stage, self.timeout_ms)
    }

    fn read_reply_within(&mut self, stage: &str, timeout_ms: u64) -> Result<Reply, SessionError> {
        loop {
            match self.r.next_reply() {
                Err(BadReply { line }) => {
                    return Err(SessionError::Protocol(format!("the reply to {stage} isn't SMTP: {line}")));
                }
                Ok(Some(reply)) => return Ok(reply),
                Ok(None) => {}
            }
            let mut buf = Vec::with_capacity(4096);
            let n = self.c.recv(&mut buf, timeout_ms).map_err(|e| session_error(e, stage))?;
            if n == 0 {
                return Err(SessionError::Closed { stage: stage.to_string() });
            }
            self.r.feed(&buf);
        }
    }

    /// Says QUIT and waits briefly for the goodbye. The session's answer is already in hand, so
    /// a server that hangs up instead of saying goodbye changes nothing.
    fn quit(&mut self) {
        let _ = self.command_within("QUIT", "QUIT", 2000);
    }
}

fn session_error(e: ConnError, stage: &str) -> SessionError {
    match e {
        ConnError::Timeout => SessionError::Timeout { stage: stage.to_string() },
        ConnError::Closed => SessionError::Closed { stage: stage.to_string() },
        ConnError::Failed(detail) => SessionError::Network(detail),
    }
}

fn conn_detail(e: &ConnError) -> String {
    match e {
        ConnError::Timeout => "no TLS handshake in time".into(),
        ConnError::Closed => "the server closed the connection".into(),
        ConnError::Failed(detail) => detail.clone(),
    }
}

fn temporary(r: &Reply) -> Mailbox {
    let t = r.text.to_ascii_lowercase();
    if ["greylist", "graylist", "grey-list", "gray-list"].iter().any(|w| t.contains(w)) {
        Mailbox::Greylisted
    } else {
        Mailbox::TempFailure
    }
}

/// Splits a leading RFC 3463 code like "5.1.1" off `text` when its class matches `code`.
fn split_enhanced(text: &str, code: u16) -> (String, String) {
    let (first, rest) = text.split_once(' ').unwrap_or((text, ""));
    let parts: Vec<&str> = first.split('.').collect();
    let well_formed =
        parts.len() == 3 && parts.iter().all(|p| (1..=3).contains(&p.len()) && p.bytes().all(|c| c.is_ascii_digit()));
    let class = char::from(b'0' + (code / 100) as u8).to_string();
    if !well_formed || parts[0] != class {
        return (String::new(), text.to_string());
    }
    (first.to_string(), rest.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply_of(raw: &str) -> Reply {
        let mut r = Reader::new();
        r.feed(raw.as_bytes());
        r.next_reply().unwrap().expect("a whole reply")
    }

    fn is_bad(raw: &str) -> bool {
        let mut r = Reader::new();
        r.feed(raw.as_bytes());
        loop {
            match r.next_reply() {
                Err(_) => return true,
                Ok(None) => return false,
                Ok(Some(_)) => {}
            }
        }
    }

    fn reply(code: u16, enhanced: &str, text: &str) -> Reply {
        Reply { code, enhanced: enhanced.into(), text: text.into() }
    }

    #[test]
    fn starttls_shows_up_as_an_ehlo_keyword_in_any_case() {
        assert!(offers_starttls(&reply_of("250-mx.example hello\r\n250-STARTTLS\r\n250 8BITMIME\r\n")));
        assert!(offers_starttls(&reply_of("250-mx.example\r\n250 starttls\r\n")));
        assert!(!offers_starttls(&reply_of("250-mx.example hello\r\n250-SIZE 100\r\n250 8BITMIME\r\n")));
        assert!(!offers_starttls(&reply_of("250-mx.example\r\n250 STARTTLSX\r\n")));
        assert!(!offers_starttls(&reply_of("502 STARTTLS\r\n")));
    }

    #[test]
    fn multi_line_replies_split_across_reads() {
        let mut r = Reader::new();
        r.feed(b"250-mx.example hello\r\n25");
        assert_eq!(r.next_reply().unwrap(), None);
        r.feed(b"0-SIZE 100\r\n250 8BITMIME\r\n");
        assert_eq!(r.next_reply().unwrap(), Some(reply(250, "", "mx.example hello SIZE 100 8BITMIME")));
        assert_eq!(r.next_reply().unwrap(), None);
    }

    #[test]
    fn pipelined_replies_come_out_one_at_a_time_in_order() {
        let mut r = Reader::new();
        r.feed(b"250 2.1.0 ok\r\n550 5.1.1 nope\n");
        assert_eq!(r.next_reply().unwrap(), Some(reply(250, "2.1.0", "ok")));
        assert_eq!(r.next_reply().unwrap(), Some(reply(550, "5.1.1", "nope")));
    }

    #[test]
    fn enhanced_codes_only_count_when_their_class_matches_the_reply() {
        assert_eq!(
            reply_of("550 5.1.1 <a@b.c>: Recipient address rejected\r\n"),
            reply(550, "5.1.1", "<a@b.c>: Recipient address rejected")
        );
        assert_eq!(reply_of("550 2.1.5 odd\r\n"), reply(550, "", "2.1.5 odd"));
        assert_eq!(reply_of("451 4.7.1\r\n"), reply(451, "4.7.1", ""));
        assert_eq!(reply_of("250\r\n"), reply(250, "", ""));
        assert_eq!(reply_of("550 5.1.10 RESOLVER.ADR.RecipientNotFound\r\n").enhanced, "5.1.10");
    }

    #[test]
    fn summary_puts_the_parts_back_together() {
        assert_eq!(reply_of("550 5.1.1 no such user\r\n").summary(), "550 5.1.1 no such user");
        assert_eq!(reply_of("250 ok\r\n").summary(), "250 ok");
    }

    #[test]
    fn non_smtp_lines_are_refused() {
        assert!(is_bad("hello there\r\n"));
        assert!(is_bad("2x0 nope\r\n"));
        assert!(is_bad("250_bad separator\r\n"));
        assert!(is_bad("999 out of range\r\n"));
        // A continuation line must keep the first line's code.
        assert!(is_bad("250-first\r\n251 second\r\n"));
        assert!(is_bad(&"x".repeat(MAX_LINE + 1)));
        assert!(!is_bad("250 ok\r\n"));
    }

    #[test]
    fn rcpt_replies_map_to_mailbox_states() {
        let c = |raw: &str| classify_rcpt(&reply_of(raw));
        assert_eq!(c("250 2.1.5 OK\r\n"), Mailbox::Accepted);
        assert_eq!(c("251 forwarding\r\n"), Mailbox::Accepted);
        assert_eq!(c("550 5.1.1 no such user\r\n"), Mailbox::Rejected);
        assert_eq!(c("550 mailbox unavailable\r\n"), Mailbox::Rejected);
        assert_eq!(c("553 5.1.3 bad address\r\n"), Mailbox::Rejected);
        assert_eq!(c("550 5.7.1 Client host blocked using zen.spamhaus.org\r\n"), Mailbox::Blocked);
        assert_eq!(c("554 Transaction failed\r\n"), Mailbox::Blocked);
        assert_eq!(c("554 5.1.1 unknown user\r\n"), Mailbox::Rejected);
        assert_eq!(
            c("450 4.2.0 Recipient address rejected: Greylisted, see https://postgrey.schweikert.ch/\r\n"),
            Mailbox::Greylisted
        );
        assert_eq!(c("451 4.7.1 Please try again later (graylisting)\r\n"), Mailbox::Greylisted);
        assert_eq!(c("452 4.3.1 Insufficient system storage\r\n"), Mailbox::TempFailure);
        assert_eq!(c("252 2.1.5 Cannot VRFY user, but will accept message\r\n"), Mailbox::Blocked);
    }

    #[test]
    fn decoy_replies_map_to_catch_all() {
        assert_eq!(classify_decoy(&reply_of("250 OK\r\n")), CatchAll::Yes);
        assert_eq!(classify_decoy(&reply_of("550 5.1.1 nope\r\n")), CatchAll::No);
        assert_eq!(classify_decoy(&reply_of("451 4.3.0 later\r\n")), CatchAll::Unknown);
    }
}

//! Socket helpers shared by the DNS and SMTP clients: connect and read with time limits,
//! describe socket errors in words, and a connection that can switch to TLS for STARTTLS.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

/// Opens a TCP connection to `addr`, giving up after `timeout_ms`.
pub fn connect(addr: SocketAddr, timeout_ms: u64) -> io::Result<TcpStream> {
    TcpStream::connect_timeout(&addr, ms(timeout_ms))
}

/// A duration of `timeout_ms`, at least 1 ms, since sockets refuse a zero timeout.
pub fn ms(timeout_ms: u64) -> Duration {
    Duration::from_millis(timeout_ms.max(1))
}

/// Whether an I/O error means a time limit ran out.
pub fn is_timeout(e: &io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

/// A socket error in words, such as "connection refused".
pub fn describe(e: &io::Error) -> String {
    let s = match e.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => "timed out",
        ErrorKind::BrokenPipe | ErrorKind::UnexpectedEof => "connection closed by the server",
        ErrorKind::PermissionDenied => "permission denied",
        ErrorKind::ConnectionRefused => "connection refused",
        ErrorKind::ConnectionReset => "connection reset by the server",
        ErrorKind::NetworkUnreachable => "network unreachable",
        ErrorKind::HostUnreachable => "host unreachable",
        kind => {
            return match e.raw_os_error() {
                Some(code) => format!("socket error (errno {code})"),
                None => format!("socket error ({kind:?})"),
            };
        }
    };
    s.to_string()
}

/// A TLS failure in words, such as "certificate not trusted (UnknownIssuer)".
pub fn describe_tls(e: &rustls::Error) -> String {
    match e {
        rustls::Error::InvalidCertificate(c) => {
            let fault = match c {
                rustls::CertificateError::NotValidForName | rustls::CertificateError::NotValidForNameContext { .. } => {
                    "NotValidForName".to_string()
                }
                other => format!("{other:?}"),
            };
            format!("certificate not trusted ({fault})")
        }
        rustls::Error::AlertReceived(a) => format!("the server sent TLS alert {}", u8::from(*a)),
        other => format!("TLS protocol error ({other:?})"),
    }
}

/// The TLS 1.3 client settings for STARTTLS, checking certificates against `roots`.
pub fn client_config(roots: Arc<RootCertStore>) -> Arc<ClientConfig> {
    let cfg = ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("ring supports TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(cfg)
}

/// The ring crypto backend. rustls deprecates it for lacking post-quantum key exchange; the
/// alternative, aws-lc-rs, needs CMake and a much larger C build, and an opportunistic STARTTLS
/// probe that never carries a message gains little from post-quantum protection.
#[allow(deprecated)]
pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// The system's CA certificates, or an empty store when there are none.
pub fn system_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    roots
}

/// Why a connection step failed, in words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnError {
    Timeout,
    Closed,
    Failed(String),
}

impl ConnError {
    fn of(e: &io::Error) -> ConnError {
        if is_timeout(e) { ConnError::Timeout } else { ConnError::Failed(describe_io_or_tls(e)) }
    }
}

/// A TCP connection that starts in the clear and can switch to TLS 1.3 in place, as SMTP's
/// STARTTLS does (RFC 3207).
pub enum Conn {
    Clear(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
    /// A failed handshake already closed the socket.
    Gone,
}

impl Conn {
    fn socket(&self) -> Option<&TcpStream> {
        match self {
            Conn::Clear(s) => Some(s),
            Conn::Tls(t) => Some(&t.sock),
            Conn::Gone => None,
        }
    }

    /// Sends all of `bytes`.
    pub fn send(&mut self, bytes: &[u8], timeout_ms: u64) -> Result<(), ConnError> {
        let sock = self.socket().ok_or(ConnError::Closed)?;
        sock.set_write_timeout(Some(ms(timeout_ms))).map_err(|e| ConnError::of(&e))?;
        let res = match self {
            Conn::Clear(s) => s.write_all(bytes).and_then(|_| s.flush()),
            Conn::Tls(t) => t.write_all(bytes).and_then(|_| t.flush()),
            Conn::Gone => unreachable!(),
        };
        res.map_err(|e| ConnError::of(&e))
    }

    /// Appends what arrives within `timeout_ms` to `into` and returns how many bytes that was,
    /// 0 when the peer closed the connection.
    pub fn recv(&mut self, into: &mut Vec<u8>, timeout_ms: u64) -> Result<usize, ConnError> {
        let Some(sock) = self.socket() else { return Ok(0) };
        sock.set_read_timeout(Some(ms(timeout_ms))).map_err(|e| ConnError::of(&e))?;
        let mut buf = [0u8; 4096];
        let res = match self {
            Conn::Clear(s) => s.read(&mut buf),
            Conn::Tls(t) => match t.read(&mut buf) {
                // A peer that hangs up without close_notify just ended the session.
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => Ok(0),
                r => r,
            },
            Conn::Gone => unreachable!(),
        };
        let n = res.map_err(|e| ConnError::of(&e))?;
        into.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    /// Runs a TLS 1.3 client handshake on the clear connection, checking the server's
    /// certificate for `host` with `config`. On failure the socket is closed and every later
    /// step fails.
    pub fn start_tls_client(
        &mut self,
        host: &str,
        config: Arc<ClientConfig>,
        timeout_ms: u64,
    ) -> Result<(), ConnError> {
        let name = ServerName::try_from(host.to_string())
            .map_err(|_| ConnError::Failed(format!("{host} isn't a name TLS can check")))?;
        let Conn::Clear(sock) = std::mem::replace(self, Conn::Gone) else {
            return Err(ConnError::Failed("the connection isn't in the clear".into()));
        };
        let mut tls = ClientConnection::new(config, name).map_err(|e| ConnError::Failed(describe_tls(&e)))?;
        let mut sock = sock;
        let res = sock
            .set_read_timeout(Some(ms(timeout_ms)))
            .and_then(|_| sock.set_write_timeout(Some(ms(timeout_ms))))
            .and_then(|_| {
                while tls.is_handshaking() {
                    tls.complete_io(&mut sock)?;
                }
                Ok(())
            });
        match res {
            Ok(()) => {
                *self = Conn::Tls(Box::new(StreamOwned::new(tls, sock)));
                Ok(())
            }
            Err(e) => {
                // Tell the server why, if the alert is pending, then hang up.
                let _ = tls.write_tls(&mut sock);
                let _ = sock.shutdown(Shutdown::Both);
                Err(if is_timeout(&e) { ConnError::Timeout } else { ConnError::Failed(describe_io_or_tls(&e)) })
            }
        }
    }

    /// Ends the connection, saying close_notify first on a TLS session.
    pub fn close(self) {
        match self {
            Conn::Clear(s) => {
                let _ = s.shutdown(Shutdown::Both);
            }
            Conn::Tls(mut t) => {
                t.conn.send_close_notify();
                let _ = t.conn.write_tls(&mut t.sock);
                let _ = t.sock.shutdown(Shutdown::Both);
            }
            Conn::Gone => {}
        }
    }
}

/// An I/O error from a TLS stream in words: the TLS failure inside it when there is one.
pub fn describe_io_or_tls(e: &io::Error) -> String {
    if let Some(t) = e.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>()) {
        return describe_tls(t);
    }
    if e.kind() == ErrorKind::UnexpectedEof {
        return "the server closed the connection during TLS".into();
    }
    describe(e)
}

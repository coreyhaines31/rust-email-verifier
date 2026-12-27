//! An email verification engine: checks an address's syntax, its domain and mail servers,
//! whether the domain is a known disposable-email domain, and whether its mail server accepts
//! the mailbox (an SMTP RCPT TO probe that never sends a message).
//!
//! The `email-verifier` binary is a thin wrapper around [`cli::run`].

pub mod address;
pub mod cli;
pub mod disposable;
pub mod dns;
pub mod netio;
pub mod render;
pub mod resolver;
pub mod smtp;
pub mod verify;

/// `N` bytes from the operating system's random source.
pub(crate) fn random_bytes<const N: usize>() -> [u8; N] {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut out = [0u8; N];
    SystemRandom::new().fill(&mut out).expect("the system random source works");
    out
}

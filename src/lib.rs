//! An email verification engine: checks an address's syntax, its domain and mail servers,
//! whether the domain is a known disposable-email domain, and whether its mail server accepts
//! the mailbox (an SMTP RCPT TO probe that never sends a message).
//!
//! The `email-verifier` binary is a thin wrapper around [`cli::run`].

pub mod address;
pub mod disposable;
pub mod dns;
pub mod netio;

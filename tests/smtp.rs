//! The real SMTP probe against a scripted fake SMTP server on loopback.

mod common;

use std::net::IpAddr;
use std::sync::Arc;

use common::{SEEN_TLS, SEEN_TLS_FAILED, SmtpScript, SmtpServer, closed_port, test_roots};
use email_verifier::smtp::{CatchAll, Mailbox, Options, Probe, StartTls, Target, probe};

fn opts(port: u16, timeout_ms: u64) -> Options {
    Options { port, helo: "verifier.test".into(), timeout_ms, ..Options::default() }
}

fn local_target(host: &str, ip: &str) -> Target {
    Target { host: host.into(), addrs: vec![ip.parse::<IpAddr>().unwrap()] }
}

/// Probes "user@example.test" at `host` (127.0.0.1) with `o`, against a fake server that runs
/// `script` for up to `connections` connections. `o.port` is replaced by the server's.
fn probe_tls(script: SmtpScript, mut o: Options, host: &str, connections: usize) -> (Probe, Vec<String>) {
    let server = SmtpServer::start_on("127.0.0.1", 0, script, connections);
    o.port = server.port;
    let p = probe(&o, &[local_target(host, "127.0.0.1")], "user@example.test", "decoy-123@example.test");
    (p, server.join())
}

/// Probes "user@example.test" against one fake server running `script`.
fn probe_fake(script: SmtpScript, timeout_ms: u64) -> (Probe, Vec<String>) {
    probe_tls(script, opts(0, timeout_ms), "mx.example.test", 1)
}

/// Options that trust the fake server's test CA.
fn tls_opts() -> Options {
    Options { roots: test_roots(), ..opts(0, 3000) }
}

fn starttls_script() -> SmtpScript {
    SmtpScript::accepting("user@example.test", "250 2.1.5 OK").with_starttls()
}

#[test]
fn an_accepted_address_with_a_rejected_decoy_is_not_catch_all_and_data_is_never_sent() {
    let (p, seen) = probe_fake(SmtpScript::accepting("user@example.test", "250 2.1.5 Recipient OK"), 3000);
    assert_eq!(p.mailbox, Mailbox::Accepted);
    assert_eq!(p.catch_all, CatchAll::No);
    assert_eq!(p.host, "mx.example.test");
    assert_eq!(p.reply.unwrap().summary(), "250 2.1.5 Recipient OK");
    // The server didn't offer STARTTLS, so the probe went on in the clear and says so.
    assert_eq!(p.tls, StartTls::NotOffered);
    assert_eq!(
        seen,
        vec![
            "EHLO verifier.test",
            "MAIL FROM:<>",
            "RCPT TO:<user@example.test>",
            "RCPT TO:<decoy-123@example.test>",
            "QUIT"
        ]
    );
    assert!(!seen.iter().any(|l| l.eq_ignore_ascii_case("DATA")));
}

#[test]
fn a_server_that_accepts_the_decoy_too_is_catch_all() {
    let (p, _) = probe_fake(SmtpScript { rcpt_default: "250 OK".into(), ..SmtpScript::default() }, 3000);
    assert_eq!(p.mailbox, Mailbox::Accepted);
    assert_eq!(p.catch_all, CatchAll::Yes);
}

#[test]
fn a_rejected_address_skips_the_catch_all_check() {
    let (p, seen) = probe_fake(SmtpScript::default(), 3000);
    assert_eq!(p.mailbox, Mailbox::Rejected);
    assert_eq!(p.catch_all, CatchAll::NotChecked);
    assert_eq!(seen.len(), 4);
    assert_eq!(seen[2], "RCPT TO:<user@example.test>");
    assert_eq!(seen[3], "QUIT");
}

#[test]
fn greylisting_is_reported_as_greylisted() {
    let script = SmtpScript {
        rcpt_default: "450 4.2.0 <user@example.test>: Recipient address rejected: Greylisted for 5 minutes".into(),
        ..SmtpScript::default()
    };
    let (p, _) = probe_fake(script, 3000);
    assert_eq!(p.mailbox, Mailbox::Greylisted);
    assert_eq!(p.catch_all, CatchAll::NotChecked);
}

#[test]
fn falls_back_to_helo_when_ehlo_is_refused_and_sends_the_configured_sender() {
    let script = SmtpScript {
        ehlo: "502 5.5.1 EHLO not supported".into(),
        rcpt_default: "250 OK".into(),
        ..SmtpScript::default()
    };
    let server = SmtpServer::start(script);
    let o = Options { mail_from: "probe@verifier.test".into(), check_catch_all: false, ..opts(server.port, 3000) };
    let p = probe(&o, &[local_target("mx.example.test", "127.0.0.1")], "user@example.test", "decoy@example.test");
    let seen = server.join();
    assert_eq!(p.mailbox, Mailbox::Accepted);
    assert_eq!(p.catch_all, CatchAll::NotChecked);
    assert_eq!(
        seen,
        vec![
            "EHLO verifier.test",
            "HELO verifier.test",
            "MAIL FROM:<probe@verifier.test>",
            "RCPT TO:<user@example.test>",
            "QUIT"
        ]
    );
}

#[test]
fn nobody_listening_is_unreachable_with_the_reason_per_attempt() {
    let port = closed_port();
    let p = probe(
        &opts(port, 2000),
        &[local_target("mx.example.test", "127.0.0.1")],
        "user@example.test",
        "d@example.test",
    );
    assert_eq!(p.mailbox, Mailbox::Unreachable);
    assert_eq!(p.attempts.len(), 1);
    assert_eq!(p.attempts[0].outcome, "connection refused");
    assert_eq!(p.attempts[0].ip, format!("127.0.0.1:{port}"));
}

#[test]
fn a_host_without_addresses_is_recorded_and_skipped() {
    let targets = [Target { host: "mx.example.test".into(), addrs: vec![] }];
    let p = probe(&opts(25, 2000), &targets, "user@example.test", "d@example.test");
    assert_eq!(p.mailbox, Mailbox::Unreachable);
    assert_eq!(p.attempts[0].outcome, "no address records");
    assert_eq!(p.attempts[0].ip, "");
}

#[test]
fn a_server_that_never_greets_times_out_as_unreachable() {
    let (p, _) = probe_fake(SmtpScript { silent: true, ..SmtpScript::default() }, 300);
    assert_eq!(p.mailbox, Mailbox::Unreachable);
    assert_eq!(p.attempts[0].outcome, "no reply to the greeting in time");
}

#[test]
fn a_server_that_talks_garbage_is_a_protocol_error() {
    let (p, _) = probe_fake(SmtpScript { greeting: "SSH-2.0-OpenSSH_9.6".into(), ..SmtpScript::default() }, 3000);
    assert_eq!(p.mailbox, Mailbox::ProtocolError);
    assert!(p.attempts[0].outcome.starts_with("the reply to the greeting isn't SMTP"));
}

#[test]
fn a_blank_reply_mid_session_is_a_protocol_error() {
    // An empty MAIL reply is just a blank line, which isn't SMTP.
    let (p, _) = probe_fake(SmtpScript { mail: String::new(), ..SmtpScript::default() }, 3000);
    assert_eq!(p.mailbox, Mailbox::ProtocolError);
    assert!(p.attempts[0].outcome.starts_with("the reply to MAIL FROM isn't SMTP"));
}

// 127.0.0.2 answers on Linux loopback without setup; macOS needs an alias.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore)]
fn a_refusing_first_mx_moves_on_to_the_next_one() {
    // Both servers share a port on two loopback addresses, since the port is per probe.
    let refusing =
        SmtpScript { greeting: "554 5.7.1 mx1.example.test refuses your IP".into(), ..SmtpScript::default() };
    let s1 = SmtpServer::start_on("127.0.0.1", 0, refusing, 1);
    let s2 = SmtpServer::start_on(
        "127.0.0.2",
        s1.port,
        SmtpScript { rcpt_default: "250 OK".into(), ..SmtpScript::default() },
        1,
    );
    let targets = [local_target("mx1.example.test", "127.0.0.1"), local_target("mx2.example.test", "127.0.0.2")];
    let p = probe(&opts(s1.port, 3000), &targets, "user@example.test", "d@example.test");
    s1.join();
    s2.join();
    assert_eq!(p.mailbox, Mailbox::Accepted);
    assert_eq!(p.host, "mx2.example.test");
    assert_eq!(p.attempts.len(), 2);
    assert_eq!(p.attempts[0].outcome, "greeting: 554 5.7.1 mx1.example.test refuses your IP");
}

#[test]
fn when_every_mx_refuses_the_session_the_probe_is_blocked() {
    let (p, _) = probe_fake(SmtpScript { mail: "553 5.7.1 Sender rejected".into(), ..SmtpScript::default() }, 3000);
    assert_eq!(p.mailbox, Mailbox::Blocked);
    assert_eq!(p.reply.unwrap().code, 553);
}

#[test]
fn a_temporary_refusal_of_the_session_is_a_temporary_failure() {
    let (p, _) =
        probe_fake(SmtpScript { greeting: "421 4.3.2 Service not available".into(), ..SmtpScript::default() }, 3000);
    assert_eq!(p.mailbox, Mailbox::TempFailure);
    assert_eq!(p.tls, StartTls::NotChecked);
}

#[test]
fn starttls_when_offered_tls_before_mail_from_then_ehlo_again() {
    let (p, seen) = probe_tls(starttls_script(), tls_opts(), "mx.example.test", 1);
    assert_eq!(p.tls, StartTls::Encrypted);
    assert_eq!(p.mailbox, Mailbox::Accepted);
    assert_eq!(p.catch_all, CatchAll::No);
    // The fake server reads everything after SEEN_TLS through TLS, so MAIL FROM and both RCPT
    // TOs went over the encrypted session.
    assert_eq!(
        seen,
        vec![
            "EHLO verifier.test",
            "STARTTLS",
            SEEN_TLS,
            "EHLO verifier.test",
            "MAIL FROM:<>",
            "RCPT TO:<user@example.test>",
            "RCPT TO:<decoy-123@example.test>",
            "QUIT",
        ]
    );
    assert_eq!(p.attempts.len(), 1);
}

#[test]
fn an_untrusted_certificate_reconnects_and_checks_in_the_clear_saying_starttls_failed() {
    // No roots, so the test CA isn't trusted.
    let o = Options { roots: Arc::new(rustls::RootCertStore::empty()), ..opts(0, 3000) };
    let (p, seen) = probe_tls(starttls_script(), o, "mx.example.test", 2);
    assert_eq!(p.tls, StartTls::Failed);
    assert_eq!(p.mailbox, Mailbox::Accepted);
    assert_eq!(p.attempts.len(), 2);
    assert_eq!(p.attempts[0].outcome, "STARTTLS failed: certificate not trusted (UnknownIssuer); retrying without TLS");
    assert_eq!(p.attempts[1].outcome, "RCPT TO: 250 2.1.5 OK");
    assert_eq!(
        seen,
        vec![
            "EHLO verifier.test",
            "STARTTLS",
            SEEN_TLS_FAILED,
            "EHLO verifier.test",
            "MAIL FROM:<>",
            "RCPT TO:<user@example.test>",
            "RCPT TO:<decoy-123@example.test>",
            "QUIT",
        ]
    );
}

#[test]
fn a_certificate_for_another_name_fails_starttls_too() {
    // The test CA is trusted, but its certificate names mx.example.test, not this host.
    let (p, seen) = probe_tls(starttls_script(), tls_opts(), "mx2.example.test", 2);
    assert_eq!(p.tls, StartTls::Failed);
    assert_eq!(p.mailbox, Mailbox::Accepted);
    assert_eq!(
        p.attempts[0].outcome,
        "STARTTLS failed: certificate not trusted (NotValidForName); retrying without TLS"
    );
    assert!(seen.iter().any(|l| l == SEEN_TLS_FAILED));
    assert!(!seen.iter().any(|l| l == SEEN_TLS));
}

#[test]
fn a_refused_starttls_goes_on_in_the_clear_on_the_same_connection() {
    let mut script = starttls_script();
    script.starttls = "454 4.7.0 TLS not available due to temporary reason".into();
    let (p, seen) = probe_tls(script, tls_opts(), "mx.example.test", 1);
    assert_eq!(p.tls, StartTls::Refused);
    assert_eq!(p.mailbox, Mailbox::Accepted);
    assert_eq!(
        seen,
        vec![
            "EHLO verifier.test",
            "STARTTLS",
            "MAIL FROM:<>",
            "RCPT TO:<user@example.test>",
            "RCPT TO:<decoy-123@example.test>",
            "QUIT"
        ]
    );
}

#[test]
fn replies_sent_in_the_clear_after_the_starttls_220_arent_trusted() {
    // A man in the middle could append these to be read as if they came over TLS.
    let mut script = starttls_script();
    script.starttls = "220 2.0.0 Ready to start TLS\r\n250 2.1.5 injected".into();
    let (p, seen) = probe_tls(script, tls_opts(), "mx.example.test", 2);
    assert_eq!(p.tls, StartTls::Failed);
    assert_eq!(
        p.attempts[0].outcome,
        "STARTTLS failed: the server sent more after its STARTTLS reply; retrying without TLS"
    );
    assert!(!seen.iter().any(|l| l == SEEN_TLS));
    assert_eq!(p.mailbox, Mailbox::Accepted);
}

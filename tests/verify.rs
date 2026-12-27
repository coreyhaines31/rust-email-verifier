//! Every check for one address, end to end: the real resolver and probe against a fake
//! nameserver and a fake SMTP server on loopback.

mod common;

use common::{DnsServer, SEEN_TLS, SmtpScript, SmtpServer, Zone, a, closed_port, mx, test_roots};
use email_verifier::verify::{Options, Report, check};
use email_verifier::{resolver, smtp};

/// The usual fixture: example.test has one MX, mx.example.test, at 127.0.0.1.
fn example_zone() -> Zone {
    Zone {
        records: vec![
            mx("example.test", 10, "mx.example.test"),
            a("mx.example.test", "127.0.0.1"),
            mx("mailinator.com", 10, "mx.example.test"),
            a("implicit.test", "127.0.0.1"),
            mx("nomail.test", 0, ""),
        ],
        nxdomain: vec!["gone.test"],
        servfail: vec!["broken.test"],
        ..Zone::default()
    }
}

struct Run {
    report: Report,
    /// The commands the fake SMTP server received.
    smtp_seen: Vec<String>,
}

/// Checks `address` against the fake nameserver serving `zone` and a fake SMTP server running
/// `script`. With `smtp_port_override`, the probe uses that port instead of the fake server's.
fn run(zone: Zone, script: SmtpScript, address: &str, probe_smtp: bool, smtp_port_override: Option<u16>) -> Run {
    let dns = DnsServer::start(zone);
    let smtp_server = SmtpServer::start(script);
    let opts = Options {
        dns: resolver::Options { server: dns.addr(), timeout_ms: 2000, attempts: 1 },
        smtp: smtp::Options {
            port: smtp_port_override.unwrap_or(smtp_server.port),
            helo: "verifier.test".into(),
            timeout_ms: 2000,
            roots: test_roots(),
            ..smtp::Options::default()
        },
        probe_smtp,
    };
    let report = check(&opts, address, "decoy-abc");
    dns.stop();
    smtp_server.poke();
    Run { report, smtp_seen: smtp_server.join() }
}

fn accept_user() -> SmtpScript {
    SmtpScript::accepting("user@example.test", "250 2.1.5 OK")
}

#[test]
fn an_accepted_mailbox_on_a_domain_that_rejects_random_addresses_is_deliverable() {
    let r = run(example_zone(), accept_user(), " User@Example.TEST ", true, None);
    let rep = r.report;
    assert_eq!(rep.verdict, "deliverable");
    assert_eq!(rep.address, "User@example.test");
    assert!(rep.syntax.valid);
    assert_eq!(rep.domain.status, "ok");
    assert_eq!(rep.domain.mx_source, "mx");
    assert_eq!(rep.domain.mail_servers.len(), 1);
    assert_eq!(rep.domain.mail_servers[0].host, "mx.example.test");
    assert_eq!(rep.domain.mail_servers[0].addresses, vec!["127.0.0.1"]);
    assert!(!rep.disposable.disposable);
    assert_eq!(rep.smtp.mailbox, "accepted");
    assert_eq!(rep.smtp.catch_all, "no");
    assert_eq!(rep.smtp.server, "mx.example.test");
    assert_eq!(rep.smtp.code, Some(250));
    assert_eq!(rep.smtp.enhanced_code, "2.1.5");
    assert_eq!(rep.smtp.tls, "not_offered");
    assert_eq!(
        r.smtp_seen,
        vec![
            "EHLO verifier.test",
            "MAIL FROM:<>",
            "RCPT TO:<User@example.test>",
            "RCPT TO:<decoy-abc@example.test>",
            "QUIT"
        ]
    );
}

#[test]
fn a_server_that_offers_starttls_is_probed_over_tls_checked_against_its_mx_name() {
    let r = run(example_zone(), accept_user().with_starttls(), "user@example.test", true, None);
    assert_eq!(r.report.verdict, "deliverable");
    assert_eq!(r.report.smtp.tls, "encrypted");
    assert!(r.smtp_seen.iter().any(|l| l == SEEN_TLS));
    assert!(serde_json::to_string(&r.report).unwrap().contains(r#""tls":"encrypted""#));
}

#[test]
fn a_rejected_mailbox_is_undeliverable() {
    let r = run(example_zone(), SmtpScript::default(), "nobody@example.test", true, None);
    assert_eq!(r.report.verdict, "undeliverable");
    assert_eq!(r.report.smtp.mailbox, "rejected");
    assert_eq!(r.report.reason, "the mail server rejected the address (550 5.1.1 No such user here)");
}

#[test]
fn a_catch_all_domain_is_unknown_not_deliverable() {
    let script = SmtpScript { rcpt_default: "250 OK".into(), ..SmtpScript::default() };
    let r = run(example_zone(), script, "anyone@example.test", true, None);
    assert_eq!(r.report.verdict, "unknown");
    assert_eq!(r.report.smtp.mailbox, "accepted");
    assert_eq!(r.report.smtp.catch_all, "yes");
}

#[test]
fn greylisting_is_unknown_with_a_retry_hint() {
    let script =
        SmtpScript { rcpt_default: "451 4.7.1 Greylisted, please try again later".into(), ..SmtpScript::default() };
    let r = run(example_zone(), script, "user@example.test", true, None);
    assert_eq!(r.report.verdict, "unknown");
    assert_eq!(r.report.smtp.mailbox, "greylisted");
    assert!(r.report.reason.contains("try again in a few minutes"));
}

#[test]
fn an_unreachable_mail_server_is_unknown_with_the_attempt_recorded() {
    let dead = closed_port();
    let r = run(example_zone(), SmtpScript::default(), "user@example.test", true, Some(dead));
    assert_eq!(r.report.verdict, "unknown");
    assert_eq!(r.report.smtp.mailbox, "unreachable");
    assert_eq!(r.report.smtp.attempts.len(), 1);
    assert_eq!(r.report.smtp.attempts[0].outcome, "connection refused");
    assert!(r.smtp_seen.is_empty());
}

#[test]
fn a_domain_that_doesnt_exist_is_undeliverable_without_an_smtp_probe() {
    let r = run(example_zone(), SmtpScript::default(), "user@gone.test", true, None);
    assert_eq!(r.report.verdict, "undeliverable");
    assert_eq!(r.report.domain.status, "not_found");
    assert_eq!(r.report.smtp.mailbox, "skipped");
    // Only the poke reached the server: it never got a command.
    assert!(r.smtp_seen.is_empty());
}

#[test]
fn a_null_mx_is_undeliverable() {
    let r = run(example_zone(), SmtpScript::default(), "user@nomail.test", true, None);
    assert_eq!(r.report.verdict, "undeliverable");
    assert_eq!(r.report.domain.status, "null_mx");
}

#[test]
fn a_domain_without_mx_records_is_probed_at_its_own_address() {
    let r =
        run(example_zone(), SmtpScript::accepting("user@implicit.test", "250 OK"), "user@implicit.test", true, None);
    assert_eq!(r.report.domain.mx_source, "implicit");
    assert_eq!(r.report.domain.mail_servers[0].host, "implicit.test");
    assert_eq!(r.report.domain.mail_servers[0].preference, 0);
    assert_eq!(r.report.verdict, "deliverable");
}

#[test]
fn a_disposable_domain_is_risky_even_when_the_mailbox_is_accepted() {
    let r =
        run(example_zone(), SmtpScript::accepting("temp@mailinator.com", "250 OK"), "temp@mailinator.com", true, None);
    assert!(r.report.disposable.disposable);
    assert_eq!(r.report.disposable.matched, "mailinator.com");
    assert_eq!(r.report.smtp.catch_all, "no");
    assert_eq!(r.report.verdict, "risky");
    assert!(r.report.reason.starts_with("disposable domain (matches mailinator.com); "));
}

#[test]
fn a_disposable_domain_that_rejects_the_mailbox_stays_undeliverable() {
    let r = run(example_zone(), SmtpScript::default(), "temp@mailinator.com", true, None);
    assert!(r.report.disposable.disposable);
    assert_eq!(r.report.verdict, "undeliverable");
}

#[test]
fn a_dns_failure_is_unknown_not_undeliverable() {
    let r = run(example_zone(), SmtpScript::default(), "user@broken.test", true, None);
    assert_eq!(r.report.verdict, "unknown");
    assert_eq!(r.report.domain.status, "dns_error");
    assert_eq!(r.report.domain.error, "the nameserver couldn't answer (SERVFAIL)");
}

#[test]
fn without_the_smtp_probe_a_good_domain_is_unknown_and_no_server_is_contacted() {
    let r = run(example_zone(), accept_user(), "user@example.test", false, None);
    assert_eq!(r.report.verdict, "unknown");
    assert_eq!(r.report.domain.mail_servers[0].addresses, vec!["127.0.0.1"]);
    assert_eq!(r.report.smtp.mailbox, "skipped");
    assert!(r.smtp_seen.is_empty());
}

#[test]
fn bad_syntax_stops_before_the_network_and_the_json_shape_is_stable() {
    let r = run(example_zone(), SmtpScript::default(), "not-an-address", true, None);
    assert_eq!(r.report.verdict, "undeliverable");
    assert!(r.smtp_seen.is_empty());
    let want = r#"{"address":"not-an-address","verdict":"undeliverable","reason":"invalid syntax: the address has no @","syntax":{"valid":false,"local":"","domain":"","reason":"the address has no @"},"domain":{"status":"skipped","mx_source":"","mail_servers":[],"error":""},"disposable":{"disposable":false,"matched":""},"smtp":{"mailbox":"skipped","catch_all":"not_checked","tls":"not_checked","server":"","code":null,"enhanced_code":"","reply":"","attempts":[]}}"#;
    assert_eq!(serde_json::to_string(&r.report).unwrap(), want);
}

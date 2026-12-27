//! The built `email-verifier` binary, end to end. Nothing leaves the machine: nameservers are a
//! closed loopback port or the fake nameserver, and the mail server is the fake SMTP server.

mod common;

use std::process::Command;

use common::{DnsServer, SmtpScript, SmtpServer, Zone, a, mx};

/// A loopback port with nothing on it, so DNS questions go nowhere.
const DEAD_DNS: &str = "127.0.0.1:9";

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

fn email_verifier(args: &[&str]) -> Out {
    let out = Command::new(env!("CARGO_BIN_EXE_email-verifier")).args(args).output().unwrap();
    Out {
        code: out.status.code().unwrap(),
        stdout: String::from_utf8(out.stdout).unwrap(),
        stderr: String::from_utf8(out.stderr).unwrap(),
    }
}

#[test]
fn help_shows_usage_and_the_default_ehlo_name() {
    let o = email_verifier(&["--help"]);
    assert_eq!(o.code, 0);
    assert!(o.stdout.contains("Usage: email-verifier [options] ADDRESS..."));
    assert!(o.stdout.contains("else verifier.local"));
    assert_eq!(email_verifier(&["-h"]).stdout, o.stdout);
}

#[test]
fn version_names_the_bundled_list() {
    let o = email_verifier(&["--version"]);
    assert_eq!(o.code, 0);
    assert!(o.stdout.starts_with("email-verifier 0.1.0 ("), "{}", o.stdout);
    assert!(o.stdout.ends_with(" disposable domains bundled)\n"));
}

#[test]
fn usage_errors_exit_64_with_a_reason() {
    for (args, want) in [
        (&["--json"][..], "give at least one address"),
        (&["--frobnicate", "a@example.com"][..], "unknown option --frobnicate"),
        (&["--helo", "a b", "a@example.com"][..], "--helo needs a host name"),
        (&["--timeout", "0", "a@example.com"][..], "--timeout needs a number of seconds from 1 to 300"),
    ] {
        let o = email_verifier(args);
        assert_eq!(o.code, 64, "{args:?}");
        assert!(o.stderr.contains(want), "{args:?}: {}", o.stderr);
        assert!(o.stderr.contains("Run 'email-verifier --help' for usage."));
        assert!(o.stdout.is_empty());
    }
}

#[test]
fn bad_syntax_is_undeliverable_in_json_and_text() {
    let o = email_verifier(&["--json", "--dns-server", DEAD_DNS, "no-at-sign.example.com"]);
    assert_eq!(o.code, 1);
    assert!(o.stdout.contains(r#""verdict": "undeliverable""#), "{}", o.stdout);
    let o = email_verifier(&["--dns-server", DEAD_DNS, "no-at-sign.example.com"]);
    assert_eq!(o.code, 1);
    assert!(o.stdout.contains("invalid: the address has no @"));
}

#[test]
fn an_unreachable_nameserver_is_unknown() {
    let o = email_verifier(&["--json", "--timeout", "1", "--dns-server", DEAD_DNS, "someone@example.com"]);
    assert_eq!(o.code, 2);
    assert!(o.stdout.contains(r#""status": "dns_error""#), "{}", o.stdout);
}

#[test]
fn several_addresses_print_a_json_array() {
    let o = email_verifier(&["--json", "--dns-server", DEAD_DNS, "a@@x", "b@"]);
    assert_eq!(o.code, 1);
    let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
    let list = v.as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[1]["address"], "b@");
    assert!(o.stdout.contains(r#""address": "b@""#));
}

/// Example.test's mail server is a fake SMTP server; the binary finds it through the fake
/// nameserver and probes it on its port.
fn against_fakes(script: SmtpScript, extra: &[&str], address: &str) -> (Out, Vec<String>) {
    let dns = DnsServer::start(Zone {
        records: vec![mx("example.test", 10, "mx.example.test"), a("mx.example.test", "127.0.0.1")],
        ..Zone::default()
    });
    let smtp = SmtpServer::start(script);
    let dns_addr = dns.addr().to_string();
    let port = smtp.port.to_string();
    let mut args = vec!["--dns-server", &dns_addr, "--smtp-port", &port, "--helo", "verifier.test", "--timeout", "3"];
    args.extend_from_slice(extra);
    args.push(address);
    let o = email_verifier(&args);
    dns.stop();
    smtp.poke();
    (o, smtp.join())
}

#[test]
fn a_deliverable_address_exits_0_with_a_text_report() {
    let (o, seen) = against_fakes(SmtpScript::accepting("user@example.test", "250 2.1.5 OK"), &[], "user@example.test");
    assert_eq!(o.code, 0, "{}", o.stdout);
    assert!(o.stdout.starts_with("user@example.test\n  verdict      DELIVERABLE\n"), "{}", o.stdout);
    assert!(o.stdout.contains("  mail servers 10 mx.example.test  127.0.0.1\n"));
    assert!(o.stdout.contains("  mailbox      accepted by mx.example.test: 250 2.1.5 OK\n"));
    assert!(o.stdout.contains("  catch-all    no\n"));
    assert!(o.stdout.contains("  tls          not offered by the server; checked without encryption\n"));
    assert!(seen.contains(&"RCPT TO:<user@example.test>".to_string()));
    assert!(!seen.iter().any(|l| l.eq_ignore_ascii_case("DATA")));
}

#[test]
fn no_smtp_and_no_catch_all_change_what_the_probe_does() {
    let (o, seen) = against_fakes(
        SmtpScript::accepting("user@example.test", "250 OK"),
        &["--no-smtp", "--json"],
        "user@example.test",
    );
    assert_eq!(o.code, 2);
    assert!(o.stdout.contains(r#""mailbox": "skipped""#));
    assert!(seen.is_empty());

    let (o, seen) = against_fakes(
        SmtpScript::accepting("user@example.test", "250 OK"),
        &["--no-catch-all", "--from", "probe@verifier.test"],
        "user@example.test",
    );
    assert_eq!(o.code, 2);
    assert!(o.stdout.contains("catch-all check was off"));
    assert_eq!(
        seen,
        vec!["EHLO verifier.test", "MAIL FROM:<probe@verifier.test>", "RCPT TO:<user@example.test>", "QUIT"]
    );
}

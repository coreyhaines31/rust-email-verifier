//! The readable text form of a report. The JSON form is the report serialized with serde.

use crate::verify::{DomainReport, Report, SmtpReport};

/// A report as indented lines under the address, ending with a newline.
pub fn text(r: &Report) -> String {
    let mut s = format!("{}\n", r.address);
    row(&mut s, "verdict", &r.verdict.to_ascii_uppercase());
    row(&mut s, "reason", &r.reason);
    let syntax = if r.syntax.valid { "valid".to_string() } else { format!("invalid: {}", r.syntax.reason) };
    row(&mut s, "syntax", &syntax);
    row(&mut s, "domain", &domain_line(&r.domain));
    let servers: Vec<String> = r
        .domain
        .mail_servers
        .iter()
        .map(|m| {
            let addrs = if m.addresses.is_empty() { String::new() } else { format!("  {}", m.addresses.join(", ")) };
            format!("{} {}{addrs}", m.preference, m.host)
        })
        .collect();
    rows(&mut s, "mail servers", &servers);
    let disposable =
        if r.disposable.disposable { format!("yes (matches {})", r.disposable.matched) } else { "no".to_string() };
    row(&mut s, "disposable", &disposable);
    row(&mut s, "mailbox", &mailbox_line(&r.smtp));
    row(&mut s, "catch-all", catch_all_line(&r.smtp.catch_all));
    row(&mut s, "tls", tls_line(&r.smtp.tls));
    let attempts: Vec<String> = r
        .smtp
        .attempts
        .iter()
        .map(|a| {
            let at = if a.ip.is_empty() { a.host.clone() } else { format!("{} ({})", a.host, a.ip) };
            format!("{at}: {}", a.outcome)
        })
        .collect();
    rows(&mut s, "attempts", &attempts);
    s
}

fn domain_line(d: &DomainReport) -> String {
    let base = match d.status.as_str() {
        "ok" if d.mx_source == "implicit" => "exists; no MX records, so its own address takes mail",
        "ok" => "exists; mail servers from MX records",
        "not_found" => "doesn't exist (NXDOMAIN)",
        "null_mx" => "accepts no mail (null MX)",
        "no_mail_servers" => "exists but has no mail servers",
        "dns_error" => "lookup failed",
        _ => "not checked",
    };
    if d.error.is_empty() { base.to_string() } else { format!("{base} ({})", d.error) }
}

fn mailbox_line(m: &SmtpReport) -> String {
    if m.mailbox == "skipped" {
        return "not checked".into();
    }
    let state = m.mailbox.replace('_', " ");
    match (m.reply.is_empty(), m.server.is_empty()) {
        (true, _) => state,
        (false, true) => format!("{state}: {}", m.reply),
        (false, false) => format!("{state} by {}: {}", m.server, m.reply),
    }
}

fn tls_line(t: &str) -> &str {
    match t {
        "encrypted" => "STARTTLS (TLS 1.3, certificate verified)",
        "not_offered" => "not offered by the server; checked without encryption",
        "refused" => "the server refused STARTTLS; checked without encryption",
        "failed" => "STARTTLS failed (see attempts); checked without encryption",
        _ => "not checked",
    }
}

fn catch_all_line(c: &str) -> &str {
    match c {
        "yes" => "yes (the server accepts any address)",
        "not_checked" => "not checked",
        other => other,
    }
}

fn row(s: &mut String, label: &str, value: &str) {
    s.push_str(&format!("  {label:<12} {value}\n"));
}

fn rows(s: &mut String, label: &str, values: &[String]) {
    for (i, v) in values.iter().enumerate() {
        row(s, if i == 0 { label } else { "" }, v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::*;

    fn sample() -> Report {
        Report {
            address: "user@example.test".into(),
            verdict: "unknown".into(),
            reason: "the domain accepts mail for any address (catch-all), so this mailbox can't be confirmed".into(),
            syntax: SyntaxReport {
                valid: true,
                local: "user".into(),
                domain: "example.test".into(),
                reason: String::new(),
            },
            domain: DomainReport {
                status: "ok".into(),
                mx_source: "mx".into(),
                mail_servers: vec![
                    MailServer {
                        preference: 10,
                        host: "mx1.example.test".into(),
                        addresses: vec!["192.0.2.1".into(), "2001:db8::1".into()],
                    },
                    MailServer { preference: 20, host: "mx2.example.test".into(), addresses: vec![] },
                ],
                error: String::new(),
            },
            disposable: DisposableReport { disposable: false, matched: String::new() },
            smtp: SmtpReport {
                mailbox: "accepted".into(),
                catch_all: "yes".into(),
                tls: "encrypted".into(),
                server: "mx1.example.test".into(),
                code: Some(250),
                enhanced_code: "2.1.5".into(),
                reply: "250 2.1.5 OK".into(),
                attempts: vec![AttemptReport {
                    host: "mx1.example.test".into(),
                    ip: "192.0.2.1:25".into(),
                    outcome: "RCPT TO: 250 2.1.5 OK".into(),
                }],
            },
        }
    }

    #[test]
    fn text_output_lists_every_check_under_the_address() {
        let want = "\
user@example.test
  verdict      UNKNOWN
  reason       the domain accepts mail for any address (catch-all), so this mailbox can't be confirmed
  syntax       valid
  domain       exists; mail servers from MX records
  mail servers 10 mx1.example.test  192.0.2.1, 2001:db8::1
               20 mx2.example.test
  disposable   no
  mailbox      accepted by mx1.example.test: 250 2.1.5 OK
  catch-all    yes (the server accepts any address)
  tls          STARTTLS (TLS 1.3, certificate verified)
  attempts     mx1.example.test (192.0.2.1:25): RCPT TO: 250 2.1.5 OK
";
        assert_eq!(text(&sample()), want);
    }

    #[test]
    fn skipped_checks_read_as_not_checked() {
        let mut r = sample();
        r.domain = DomainReport {
            status: "skipped".into(),
            mx_source: String::new(),
            mail_servers: vec![],
            error: String::new(),
        };
        r.smtp.mailbox = "skipped".into();
        r.smtp.catch_all = "not_checked".into();
        r.smtp.attempts = vec![];
        let t = text(&r);
        assert!(t.contains("  domain       not checked\n"));
        assert!(t.contains("  mailbox      not checked\n"));
        assert!(t.contains("  catch-all    not checked\n"));
        assert!(!t.contains("mail servers"));
        assert!(!t.contains("attempts"));
    }

    #[test]
    fn a_refusal_without_a_server_and_a_dns_error_read_plainly() {
        let mut r = sample();
        r.smtp.server = String::new();
        r.smtp.mailbox = "temporary_failure".into();
        r.smtp.reply = "421 4.3.2 busy".into();
        r.domain.error = "couldn't resolve mx2.example.test: the nameserver didn't answer in time".into();
        let t = text(&r);
        assert!(t.contains("  mailbox      temporary failure: 421 4.3.2 busy\n"));
        assert!(t.contains("  domain       exists; mail servers from MX records (couldn't resolve mx2.example.test: "));
    }
}

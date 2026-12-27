//! Runs every check for one address and turns the results into a verdict:
//!
//! - `deliverable`: the mail server accepted the address and rejected a random one.
//! - `undeliverable`: bad syntax, no such domain, no mail servers, or the server rejected it.
//! - `risky`: the domain is on the disposable list, and nothing made it undeliverable.
//! - `unknown`: anything else, including catch-all domains, greylisting, timeouts and
//!   unreachable servers. The verifier never guesses.

use serde::Serialize;

use crate::dns::Mx;
use crate::resolver::{self, MailRoute};
use crate::smtp::{self, CatchAll, Mailbox, StartTls};
use crate::{address, disposable};

#[derive(Clone)]
pub struct Options {
    pub dns: resolver::Options,
    pub smtp: smtp::Options,
    pub probe_smtp: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Deliverable,
    Undeliverable,
    Risky,
    Unknown,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Deliverable => "deliverable",
            Verdict::Undeliverable => "undeliverable",
            Verdict::Risky => "risky",
            Verdict::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SyntaxReport {
    pub valid: bool,
    pub local: String,
    pub domain: String,
    /// Why it isn't valid, or "".
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MailServer {
    pub preference: u16,
    pub host: String,
    pub addresses: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DomainReport {
    /// "ok", "not_found", "null_mx", "no_mail_servers", "dns_error" or "skipped".
    pub status: String,
    /// "mx" when MX records name the servers, "implicit" when the domain's own address is
    /// used because it has no MX records, else "".
    pub mx_source: String,
    pub mail_servers: Vec<MailServer>,
    /// The DNS failure, or "".
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DisposableReport {
    pub disposable: bool,
    /// The list entry that matched, or "".
    pub matched: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AttemptReport {
    pub host: String,
    pub ip: String,
    pub outcome: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SmtpReport {
    /// A `smtp::Mailbox` label, such as "accepted" or "greylisted".
    pub mailbox: String,
    /// "yes", "no", "unknown" or "not_checked".
    pub catch_all: String,
    /// A `smtp::StartTls` label: "encrypted", "not_offered", "refused", "failed" or
    /// "not_checked". Anything but "encrypted" means the probe ran without encryption.
    pub tls: String,
    /// The MX host that gave the deciding reply, or "".
    pub server: String,
    pub code: Option<u16>,
    pub enhanced_code: String,
    pub reply: String,
    pub attempts: Vec<AttemptReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub address: String,
    pub verdict: String,
    pub reason: String,
    pub syntax: SyntaxReport,
    pub domain: DomainReport,
    pub disposable: DisposableReport,
    pub smtp: SmtpReport,
}

/// Checks `input`. `decoy_local` is the local part to use for the catch-all check.
pub fn check(opts: &Options, input: &str, decoy_local: &str) -> Report {
    let address = input.trim();
    let parsed = match address::parse(address) {
        Ok(p) => p,
        Err(p) => {
            return Report {
                address: address.to_string(),
                verdict: Verdict::Undeliverable.label().into(),
                reason: format!("invalid syntax: {}", p.describe()),
                syntax: SyntaxReport {
                    valid: false,
                    local: String::new(),
                    domain: String::new(),
                    reason: p.describe().into(),
                },
                domain: domain_report("skipped", "", Vec::new(), String::new()),
                disposable: DisposableReport { disposable: false, matched: String::new() },
                smtp: skipped_smtp(),
            };
        }
    };
    let syntax =
        SyntaxReport { valid: true, local: parsed.local.clone(), domain: parsed.domain.clone(), reason: String::new() };
    let matched = disposable::match_of(&parsed.domain);
    let disposable = DisposableReport { disposable: matched.is_some(), matched: matched.unwrap_or("").into() };
    let canonical = format!("{}@{}", parsed.local, parsed.domain);
    let report = |verdict: Verdict, reason: String, domain: DomainReport, smtp: SmtpReport| Report {
        address: canonical.clone(),
        verdict: verdict.label().into(),
        reason,
        syntax: syntax.clone(),
        domain,
        disposable: disposable.clone(),
        smtp,
    };

    let route = match resolver::route(&opts.dns, &parsed.domain) {
        Ok(r) => r,
        Err(f) => {
            let domain = domain_report("dns_error", "", Vec::new(), f.describe());
            let (verdict, reason) =
                with_disposable(Verdict::Unknown, format!("DNS lookup failed: {}", f.describe()), &disposable);
            return report(verdict, reason, domain, skipped_smtp());
        }
    };
    let (status, dead_reason, source, hosts) = match route {
        MailRoute::NoDomain => ("not_found", "the domain doesn't exist", "", Vec::new()),
        MailRoute::NullMx => ("null_mx", "the domain says it accepts no mail (null MX)", "", Vec::new()),
        MailRoute::NoMailHosts => ("no_mail_servers", "the domain has no mail servers", "", Vec::new()),
        MailRoute::Implicit => ("ok", "", "implicit", vec![Mx { preference: 0, host: parsed.domain.clone() }]),
        MailRoute::Mx(records) => ("ok", "", "mx", records),
    };
    if status != "ok" {
        let domain = domain_report(status, "", Vec::new(), String::new());
        return report(Verdict::Undeliverable, dead_reason.into(), domain, skipped_smtp());
    }

    // Resolve the hosts the probe may try; list the rest without addresses.
    let mut servers = Vec::new();
    let mut targets = Vec::new();
    let mut dns_note = String::new();
    for (i, mx) in hosts.iter().enumerate() {
        let probed = i < opts.smtp.max_hosts;
        let addrs = if probed {
            resolver::addresses(&opts.dns, &mx.host).unwrap_or_else(|f| {
                dns_note = format!("couldn't resolve {}: {}", mx.host, f.describe());
                Vec::new()
            })
        } else {
            Vec::new()
        };
        let addresses = addrs.iter().map(|ip| ip.to_string()).collect();
        servers.push(MailServer { preference: mx.preference, host: mx.host.clone(), addresses });
        if probed {
            targets.push(smtp::Target { host: mx.host.clone(), addrs });
        }
    }
    let domain = domain_report("ok", source, servers, dns_note);

    if !opts.probe_smtp {
        let (verdict, reason) =
            with_disposable(Verdict::Unknown, "mail servers found; the mailbox wasn't probed".into(), &disposable);
        return report(verdict, reason, domain, skipped_smtp());
    }
    let decoy = format!("{decoy_local}@{}", parsed.domain);
    let p = smtp::probe(&opts.smtp, &targets, &canonical, &decoy);
    let (base, why) = decide(&p);
    let (verdict, reason) = with_disposable(base, why, &disposable);
    let attempts = p
        .attempts
        .iter()
        .map(|a| AttemptReport { host: a.host.clone(), ip: a.ip.clone(), outcome: a.outcome.clone() })
        .collect();
    let smtp = SmtpReport {
        mailbox: p.mailbox.label().into(),
        catch_all: p.catch_all.label().into(),
        tls: p.tls.label().into(),
        server: p.host.clone(),
        code: p.reply.as_ref().map(|r| r.code),
        enhanced_code: p.reply.as_ref().map(|r| r.enhanced.clone()).unwrap_or_default(),
        reply: p.reply.as_ref().map(|r| r.summary()).unwrap_or_default(),
        attempts,
    };
    report(verdict, reason, domain, smtp)
}

/// A random local part for the catch-all check, such as "verify-probe-1f2e3d4c5b6a".
pub fn random_decoy() -> String {
    let bytes: [u8; 6] = crate::random_bytes();
    let mut decoy = String::from("verify-probe-");
    for b in bytes {
        decoy.push_str(&format!("{b:02x}"));
    }
    decoy
}

/// The verdict a finished probe supports, and why.
pub fn decide(p: &smtp::Probe) -> (Verdict, String) {
    let said = p.reply.as_ref().map(|r| format!(" ({})", r.summary())).unwrap_or_default();
    let (v, why): (Verdict, String) = match p.mailbox {
        Mailbox::Accepted => match p.catch_all {
            CatchAll::No => {
                (Verdict::Deliverable, "the mail server accepted the address and rejected a random one".into())
            }
            CatchAll::Yes => (
                Verdict::Unknown,
                "the domain accepts mail for any address (catch-all), so this mailbox can't be confirmed".into(),
            ),
            CatchAll::Unknown => {
                (Verdict::Unknown, "the mail server accepted the address, but catch-all couldn't be ruled out".into())
            }
            CatchAll::NotChecked => (
                Verdict::Unknown,
                "the mail server accepted the address; the catch-all check was off, so it can't be confirmed".into(),
            ),
        },
        Mailbox::Rejected => (Verdict::Undeliverable, format!("the mail server rejected the address{said}")),
        Mailbox::Greylisted => {
            (Verdict::Unknown, format!("the mail server greylisted the probe{said}; try again in a few minutes"))
        }
        Mailbox::TempFailure => {
            (Verdict::Unknown, format!("the mail server had a temporary failure{said}; try again later"))
        }
        Mailbox::Blocked => (Verdict::Unknown, format!("the mail server refused to answer{said}")),
        Mailbox::Unreachable => (
            Verdict::Unknown,
            "couldn't reach any mail server on the SMTP port (many networks block outbound port 25)".into(),
        ),
        Mailbox::ProtocolError => (Verdict::Unknown, "a mail server replied with something that isn't SMTP".into()),
        Mailbox::Skipped => (Verdict::Unknown, "the mailbox wasn't probed".into()),
    };
    (v, why)
}

fn with_disposable(v: Verdict, reason: String, d: &DisposableReport) -> (Verdict, String) {
    if !d.disposable || v == Verdict::Undeliverable {
        return (v, reason);
    }
    (Verdict::Risky, format!("disposable domain (matches {}); {reason}", d.matched))
}

fn domain_report(status: &str, mx_source: &str, mail_servers: Vec<MailServer>, error: String) -> DomainReport {
    DomainReport { status: status.into(), mx_source: mx_source.into(), mail_servers, error }
}

fn skipped_smtp() -> SmtpReport {
    SmtpReport {
        mailbox: Mailbox::Skipped.label().into(),
        catch_all: CatchAll::NotChecked.label().into(),
        tls: StartTls::NotChecked.label().into(),
        server: String::new(),
        code: None,
        enhanced_code: String::new(),
        reply: String::new(),
        attempts: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(mailbox: Mailbox, catch_all: CatchAll, reply: Option<&str>) -> smtp::Probe {
        smtp::Probe {
            mailbox,
            catch_all,
            tls: StartTls::NotOffered,
            host: String::new(),
            reply: reply.map(|t| smtp::Reply { code: 451, enhanced: String::new(), text: t.into() }),
            attempts: Vec::new(),
        }
    }

    #[test]
    fn only_an_accepted_mailbox_with_a_rejected_decoy_is_deliverable() {
        assert_eq!(decide(&probe(Mailbox::Accepted, CatchAll::No, None)).0, Verdict::Deliverable);
        for c in [CatchAll::Yes, CatchAll::Unknown, CatchAll::NotChecked] {
            assert_eq!(decide(&probe(Mailbox::Accepted, c, None)).0, Verdict::Unknown);
        }
        assert_eq!(decide(&probe(Mailbox::Rejected, CatchAll::NotChecked, None)).0, Verdict::Undeliverable);
        assert_eq!(
            decide(&probe(Mailbox::TempFailure, CatchAll::NotChecked, Some("later"))).1,
            "the mail server had a temporary failure (451 later); try again later"
        );
    }

    #[test]
    fn disposable_makes_risky_unless_undeliverable() {
        let d = DisposableReport { disposable: true, matched: "mailinator.com".into() };
        assert_eq!(
            with_disposable(Verdict::Deliverable, "ok".into(), &d),
            (Verdict::Risky, "disposable domain (matches mailinator.com); ok".into())
        );
        assert_eq!(with_disposable(Verdict::Undeliverable, "no".into(), &d).0, Verdict::Undeliverable);
    }

    #[test]
    fn the_decoy_is_random_and_looks_like_a_plain_local_part() {
        let a = random_decoy();
        let b = random_decoy();
        assert_ne!(a, b);
        assert!(a.starts_with("verify-probe-"));
        assert_eq!(a.len(), 25);
        assert_eq!(address::parse(&format!("{a}@example.com")).unwrap().local, a);
    }
}

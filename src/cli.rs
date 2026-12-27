//! The `email-verifier` command: argument parsing, defaults, output and exit status.

use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use crate::verify::{self, Report};
use crate::{address, disposable, netio, render, resolver, smtp};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The EHLO name when `--helo` isn't given and the machine's hostname isn't a fully qualified
/// name. `.local` is reserved for local networks (RFC 6762), so it never names someone's domain.
pub const DEFAULT_HELO: &str = "verifier.local";

pub const HELP: &str = "\
email-verifier: check whether email addresses can receive mail

Usage: email-verifier [options] ADDRESS...

Checks each address's syntax, its domain and mail servers (MX), whether the domain
is a known disposable-email domain, and whether its mail server accepts the mailbox
(an SMTP RCPT TO probe that never sends a message). When the mail server offers
STARTTLS, the probe switches to TLS before asking about the mailbox.

Options:
  --json              Print JSON instead of text (an object, or an array for several addresses)
  --no-smtp           Skip the SMTP probe: syntax, DNS and disposable checks only
  --no-catch-all      Skip the random-address catch-all check
  --dns-server IP     Nameserver to ask, as IP or IP:PORT (default: /etc/resolv.conf)
  --helo NAME         Name to give in EHLO (default: this machine's hostname when it's a
                      fully qualified name, else verifier.local). Use a host name you control.
  --from ADDRESS      MAIL FROM address (default: the null sender <>)
  --smtp-port PORT    SMTP port to probe (default: 25)
  --timeout SECONDS   Time limit for each network step (default: 10)
  -h, --help          Show this help
  --version           Show the version

Exit status: 0 when every address is deliverable, 1 when any is undeliverable,
2 otherwise (risky or unknown), 64 for a usage error.
";

/// The exit status for a command line that can't be run.
pub const EXIT_USAGE: u8 = 64;

/// What the command line asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cli {
    pub addresses: Vec<String>,
    pub json: bool,
    pub probe_smtp: bool,
    pub catch_all: bool,
    pub dns_server: Option<SocketAddr>,
    /// The `--helo` value, or `None` for `default_helo()`.
    pub helo: Option<String>,
    pub mail_from: String,
    pub smtp_port: u16,
    pub timeout_secs: u64,
    pub help: bool,
    pub version: bool,
}

impl Default for Cli {
    fn default() -> Cli {
        Cli {
            addresses: Vec::new(),
            json: false,
            probe_smtp: true,
            catch_all: true,
            dns_server: None,
            helo: None,
            mail_from: String::new(),
            smtp_port: 25,
            timeout_secs: 10,
            help: false,
            version: false,
        }
    }
}

/// A command line that can't be run, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Usage(pub String);

fn usage<T>(message: impl Into<String>) -> Result<T, Usage> {
    Err(Usage(message.into()))
}

/// Reads options and addresses. Options take their value as the next argument or after `=`;
/// `--` ends the options.
pub fn parse_args<S: AsRef<str>>(args: &[S]) -> Result<Cli, Usage> {
    let mut cli = Cli::default();
    let mut options_done = false;
    let mut it = args.iter().map(AsRef::as_ref);
    while let Some(arg) = it.next() {
        if options_done || !arg.starts_with('-') || arg == "-" {
            cli.addresses.push(arg.to_string());
            continue;
        }
        if arg == "--" {
            options_done = true;
            continue;
        }
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (arg, None),
        };
        match name {
            "-h" | "--help" => cli.help = true,
            "--version" => cli.version = true,
            "--json" => cli.json = true,
            "--no-smtp" => cli.probe_smtp = false,
            "--no-catch-all" => cli.catch_all = false,
            "--dns-server" | "--helo" | "--from" | "--smtp-port" | "--timeout" => {
                let value = match inline.or_else(|| it.next()) {
                    Some(v) => v,
                    None => return usage(format!("{name} needs a value")),
                };
                set_value(&mut cli, name, value)?;
            }
            _ => return usage(format!("unknown option {name}")),
        }
    }
    Ok(cli)
}

fn set_value(cli: &mut Cli, name: &str, value: &str) -> Result<(), Usage> {
    match name {
        "--dns-server" => cli.dns_server = Some(parse_server(value)?),
        "--helo" => {
            if !is_host_name(value) {
                return usage("--helo needs a host name like mail.example.com");
            }
            cli.helo = Some(value.to_string());
        }
        "--from" => {
            if !value.is_empty() {
                let p = address::parse(value)
                    .or_else(|p| usage(format!("--from isn't a valid address: {}", p.describe())))?;
                cli.mail_from = format!("{}@{}", p.local, p.domain);
            }
        }
        "--smtp-port" => match value.parse::<u16>() {
            Ok(n) if n > 0 => cli.smtp_port = n,
            _ => return usage("--smtp-port needs a number from 1 to 65535"),
        },
        "--timeout" => match value.parse::<u64>() {
            Ok(n) if (1..=300).contains(&n) => cli.timeout_secs = n,
            _ => return usage("--timeout needs a number of seconds from 1 to 300"),
        },
        _ => unreachable!("set_value is only called for options with values"),
    }
    Ok(())
}

fn parse_server(value: &str) -> Result<SocketAddr, Usage> {
    if let Ok(addr) = value.parse::<SocketAddr>() {
        return Ok(addr);
    }
    match value.parse::<IpAddr>() {
        Ok(ip) => Ok(SocketAddr::new(ip, 53)),
        Err(_) => usage("--dns-server needs an IP address, like 1.1.1.1 or 127.0.0.1:5353"),
    }
}

/// The name to give in EHLO when `--helo` isn't given: `hostname` when it's a fully qualified
/// name other than localhost, else `DEFAULT_HELO`.
pub fn default_helo(hostname: &str) -> String {
    let host = hostname.trim().to_ascii_lowercase();
    let fqdn = is_host_name(&host) && host.contains('.') && !host.starts_with('.') && !host.ends_with('.');
    if !fqdn || host == "localhost" || host.starts_with("localhost.") {
        return DEFAULT_HELO.to_string();
    }
    host
}

/// This machine's host name, or "" when it can't be read.
pub fn hostname() -> String {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // SAFETY: the buffer is valid for its whole length, and gethostname writes at most that.
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
        if rc == 0 {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            return String::from_utf8_lossy(&buf[..end]).into_owned();
        }
    }
    String::new()
}

/// Letters, digits, hyphens and dots only, so the value can't break an SMTP command line.
fn is_host_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.')
}

/// The exit status for a set of verdicts.
pub fn exit_status<S: AsRef<str>>(verdicts: &[S]) -> u8 {
    if verdicts.iter().any(|v| v.as_ref() == "undeliverable") {
        1
    } else if verdicts.iter().all(|v| v.as_ref() == "deliverable") {
        0
    } else {
        2
    }
}

/// Runs the command with `args` (without the program name), writing the report to `out` and
/// problems to `err`, and returns its exit status.
pub fn run<S: AsRef<str>>(args: &[S], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let cli = match parse_args(args) {
        Ok(c) => c,
        Err(Usage(message)) => {
            let _ = writeln!(err, "email-verifier: {message}\nRun 'email-verifier --help' for usage.");
            return EXIT_USAGE;
        }
    };
    if cli.help {
        let _ = out.write_all(HELP.as_bytes());
        return 0;
    }
    if cli.version {
        let _ = writeln!(out, "email-verifier {VERSION} ({} disposable domains bundled)", disposable::count());
        return 0;
    }
    if cli.addresses.is_empty() {
        let _ = writeln!(err, "email-verifier: give at least one address\nRun 'email-verifier --help' for usage.");
        return EXIT_USAGE;
    }
    let Some(server) = cli.dns_server.or_else(resolver::system_nameserver) else {
        let _ = writeln!(err, "email-verifier: no IPv4 nameserver in /etc/resolv.conf; pass --dns-server");
        return EXIT_USAGE;
    };
    let timeout_ms = cli.timeout_secs * 1000;
    // Only load the system CAs when a probe may need them. Without them every STARTTLS
    // certificate check fails, and the probe goes on in the clear.
    let roots = if cli.probe_smtp { netio::system_roots() } else { rustls::RootCertStore::empty() };
    let opts = verify::Options {
        dns: resolver::Options { timeout_ms: timeout_ms.min(5000), ..resolver::Options::new(server) },
        smtp: smtp::Options {
            port: cli.smtp_port,
            helo: cli.helo.clone().unwrap_or_else(|| default_helo(&hostname())),
            mail_from: cli.mail_from.clone(),
            timeout_ms,
            check_catch_all: cli.catch_all,
            roots: Arc::new(roots),
            ..smtp::Options::default()
        },
        probe_smtp: cli.probe_smtp,
    };
    let mut reports: Vec<Report> = Vec::new();
    for a in &cli.addresses {
        let report = verify::check(&opts, a, &verify::random_decoy());
        if !cli.json {
            if !reports.is_empty() {
                let _ = out.write_all(b"\n");
            }
            let _ = out.write_all(render::text(&report).as_bytes());
            let _ = out.flush();
        }
        reports.push(report);
    }
    if cli.json {
        let encoded = if reports.len() == 1 {
            serde_json::to_string_pretty(&reports[0])
        } else {
            serde_json::to_string_pretty(&reports)
        };
        let _ = writeln!(out, "{}", encoded.expect("reports serialize"));
    }
    let verdicts: Vec<&str> = reports.iter().map(|r| r.verdict.as_str()).collect();
    exit_status(&verdicts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage_of(args: &[&str]) -> String {
        parse_args(args).err().map(|Usage(m)| m).unwrap_or_default()
    }

    #[test]
    fn defaults() {
        let cli = parse_args(&["a@example.com"]).unwrap();
        assert_eq!(cli, Cli { addresses: vec!["a@example.com".into()], ..Cli::default() });
        assert!(!cli.json);
        assert!(cli.probe_smtp);
        assert!(cli.catch_all);
        assert_eq!(cli.dns_server, None);
        assert_eq!(cli.helo, None);
        assert_eq!(cli.mail_from, "");
        assert_eq!(cli.smtp_port, 25);
        assert_eq!(cli.timeout_secs, 10);
    }

    #[test]
    fn options_take_values_separately_or_after_equals_in_any_order() {
        let cli = parse_args(&[
            "--json",
            "a@example.com",
            "--dns-server=127.0.0.1:5353",
            "--helo",
            "mail.example.org",
            "--from=Probe@Example.ORG",
            "--smtp-port",
            "2525",
            "--timeout=3",
            "--no-catch-all",
            "b@example.com",
        ])
        .unwrap();
        assert!(cli.json);
        assert!(!cli.catch_all);
        assert_eq!(cli.addresses, vec!["a@example.com", "b@example.com"]);
        assert_eq!(cli.dns_server.unwrap().to_string(), "127.0.0.1:5353");
        assert_eq!(cli.helo.as_deref(), Some("mail.example.org"));
        assert_eq!(cli.mail_from, "Probe@example.org");
        assert_eq!(cli.smtp_port, 2525);
        assert_eq!(cli.timeout_secs, 3);
    }

    #[test]
    fn a_bare_nameserver_ip_gets_port_53() {
        let cli = parse_args(&["--dns-server", "9.9.9.9", "x@example.com"]).unwrap();
        assert_eq!(cli.dns_server.unwrap().to_string(), "9.9.9.9:53");
        let cli = parse_args(&["--dns-server", "::1", "x@example.com"]).unwrap();
        assert_eq!(cli.dns_server.unwrap().to_string(), "[::1]:53");
    }

    #[test]
    fn double_dash_ends_the_options() {
        let cli = parse_args(&["--", "--json"]).unwrap();
        assert!(!cli.json);
        assert_eq!(cli.addresses, vec!["--json"]);
    }

    #[test]
    fn bad_command_lines_say_what_is_wrong() {
        assert_eq!(usage_of(&["--bogus"]), "unknown option --bogus");
        assert_eq!(usage_of(&["--helo"]), "--helo needs a value");
        assert_eq!(usage_of(&["--smtp-port", "70000"]), "--smtp-port needs a number from 1 to 65535");
        assert_eq!(usage_of(&["--smtp-port", "0"]), "--smtp-port needs a number from 1 to 65535");
        assert_eq!(usage_of(&["--timeout", "0"]), "--timeout needs a number of seconds from 1 to 300");
        assert_eq!(usage_of(&["--timeout", "301"]), "--timeout needs a number of seconds from 1 to 300");
        assert!(usage_of(&["--dns-server", "dns.google"]).starts_with("--dns-server needs an IP address"));
        assert_eq!(usage_of(&["--from", "nope"]), "--from isn't a valid address: the address has no @");
    }

    #[test]
    fn ehlo_and_mail_from_values_cant_smuggle_smtp_commands() {
        assert_eq!(usage_of(&["--helo", "x\r\nRCPT TO:<a@b.c>"]), "--helo needs a host name like mail.example.com");
        assert_eq!(usage_of(&["--helo", "two words"]), "--helo needs a host name like mail.example.com");
        assert!(usage_of(&["--from", "a\r\nDATA@example.com"]).starts_with("--from isn't a valid address"));
    }

    #[test]
    fn the_default_ehlo_name_is_the_machines_fqdn_never_localhost() {
        assert_eq!(default_helo("Build-1.Example.ORG"), "build-1.example.org");
        assert_eq!(default_helo("localhost"), DEFAULT_HELO);
        assert_eq!(default_helo("localhost.localdomain"), DEFAULT_HELO);
        // A bare name isn't fully qualified, so servers would distrust it.
        assert_eq!(default_helo("buildbox"), DEFAULT_HELO);
        assert_eq!(default_helo(""), DEFAULT_HELO);
        assert_eq!(default_helo("bad name.example.org"), DEFAULT_HELO);
        assert_eq!(default_helo("trailing.dot."), DEFAULT_HELO);
        assert_eq!(DEFAULT_HELO, "verifier.local");
    }

    #[test]
    fn exit_status_0_all_deliverable_1_any_undeliverable_else_2() {
        assert_eq!(exit_status(&["deliverable", "deliverable"]), 0);
        assert_eq!(exit_status(&["deliverable", "unknown", "undeliverable"]), 1);
        assert_eq!(exit_status(&["deliverable", "risky"]), 2);
        assert_eq!(exit_status(&["unknown"]), 2);
    }
}

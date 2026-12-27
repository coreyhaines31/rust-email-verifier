//! The real resolver against a fake nameserver on loopback.

mod common;

use std::time::Instant;

use common::{DnsServer, Zone, a, aaaa, mx};
use email_verifier::resolver::{self, Failure, MailRoute, Options};

/// Routes `domain` against a fake nameserver serving `zone`, with two attempts of `timeout_ms`.
fn route_with(zone: Zone, domain: &str, timeout_ms: u64) -> Result<MailRoute, Failure> {
    let server = DnsServer::start(zone);
    let opts = Options { server: server.addr(), timeout_ms, attempts: 2 };
    let r = resolver::route(&opts, domain);
    server.stop();
    r
}

fn hosts_of(r: &Result<MailRoute, Failure>) -> Vec<String> {
    match r {
        Ok(MailRoute::Mx(records)) => records.iter().map(|m| format!("{} {}", m.preference, m.host)).collect(),
        _ => Vec::new(),
    }
}

#[test]
fn mx_records_come_back_lowest_preference_first_ties_in_server_order() {
    let zone = Zone {
        records: vec![
            mx("example.test", 20, "b.example.test"),
            mx("example.test", 10, "a.example.test"),
            mx("example.test", 20, "c.example.test"),
        ],
        ..Zone::default()
    };
    let r = route_with(zone, "example.test", 2000);
    assert_eq!(hosts_of(&r), vec!["10 a.example.test", "20 b.example.test", "20 c.example.test"]);
}

#[test]
fn nxdomain_means_the_domain_doesnt_exist() {
    let zone = Zone { nxdomain: vec!["nope.test"], ..Zone::default() };
    assert_eq!(route_with(zone, "nope.test", 2000), Ok(MailRoute::NoDomain));
}

#[test]
fn a_null_mx_means_the_domain_takes_no_mail() {
    let zone = Zone { records: vec![mx("nomail.test", 0, "")], ..Zone::default() };
    assert_eq!(route_with(zone, "nomail.test", 2000), Ok(MailRoute::NullMx));
}

#[test]
fn no_mx_but_an_address_makes_the_domain_its_own_mail_server() {
    let zone = Zone { records: vec![aaaa("bare.test", "2001:db8::25")], ..Zone::default() };
    assert_eq!(route_with(zone, "bare.test", 2000), Ok(MailRoute::Implicit));
}

#[test]
fn no_mx_and_no_address_means_no_mail_hosts() {
    assert_eq!(route_with(Zone::default(), "empty.test", 2000), Ok(MailRoute::NoMailHosts));
}

#[test]
fn servfail_is_a_lookup_failure_not_a_missing_domain() {
    let zone = Zone { servfail: vec!["broken.test"], ..Zone::default() };
    assert_eq!(route_with(zone, "broken.test", 2000), Err(Failure::ServerFailure { rcode: 2 }));
}

#[test]
fn a_silent_nameserver_times_out_after_every_attempt() {
    let zone = Zone { silent: vec!["slow.test"], ..Zone::default() };
    let started = Instant::now();
    assert_eq!(route_with(zone, "slow.test", 150), Err(Failure::Timeout));
    // Two attempts of 150 ms each.
    assert!(started.elapsed().as_millis() >= 300);
}

#[test]
fn a_truncated_udp_answer_is_asked_again_over_tcp() {
    let zone = Zone { records: vec![mx("big.test", 5, "mx.big.test")], truncate: vec!["big.test"], ..Zone::default() };
    let server = DnsServer::start_with_tcp(zone);
    let opts = Options { server: server.addr(), timeout_ms: 2000, attempts: 1 };
    let r = resolver::route(&opts, "big.test");
    let (_, tcp_served) = server.stop();
    assert!(tcp_served);
    assert_eq!(hosts_of(&r), vec!["5 mx.big.test"]);
}

#[test]
fn addresses_lists_ipv4_before_ipv6() {
    let zone = Zone {
        records: vec![aaaa("mx.example.test", "2001:db8::1"), a("mx.example.test", "127.0.0.1")],
        ..Zone::default()
    };
    let server = DnsServer::start(zone);
    let opts = Options { server: server.addr(), timeout_ms: 2000, attempts: 1 };
    let got = resolver::addresses(&opts, "mx.example.test").unwrap();
    server.stop();
    let texts: Vec<String> = got.iter().map(|ip| ip.to_string()).collect();
    assert_eq!(texts, vec!["127.0.0.1", "2001:db8::1"]);
}

#[test]
fn a_closed_nameserver_port_is_a_network_failure_or_a_timeout() {
    let port = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let opts = Options { server: ([127, 0, 0, 1], port).into(), timeout_ms: 200, attempts: 1 };
    match resolver::route(&opts, "example.test") {
        Err(Failure::Network(detail)) => assert_eq!(detail, "connection refused"),
        Err(Failure::Timeout) => {}
        other => panic!("want a failure, got {other:?}"),
    }
}

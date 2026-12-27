//! The DNS wire format (RFC 1035), as much as an MX lookup needs: build a query and read the
//! MX, A and AAAA records out of the answer section. Names in answers may use compression
//! pointers; a pointer loop or a read past the end fails with `Malformed`.

use std::net::{Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_MX: u16 = 15;
pub const TYPE_AAAA: u16 = 28;
pub const CLASS_IN: u16 = 1;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_REFUSED: u8 = 5;

/// Names longer than this on the wire are refused (RFC 1035 section 2.3.4).
pub const MAX_NAME: usize = 255;
/// More compression jumps than this in one name is treated as a loop.
pub const MAX_JUMPS: usize = 32;

/// One MX record: lower `preference` is tried first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mx {
    pub preference: u16,
    pub host: String,
}

/// The parts of a DNS message the verifier reads. Names are lowercase without a trailing dot;
/// the root name is `""`.
#[derive(Debug, Clone, Default)]
pub struct Message {
    pub id: u16,
    pub is_response: bool,
    pub truncated: bool,
    pub rcode: u8,
    pub question_name: String,
    pub question_type: u16,
    pub mx: Vec<Mx>,
    pub ipv4: Vec<Ipv4Addr>,
    pub ipv6: Vec<Ipv6Addr>,
}

/// The message is cut short or doesn't follow the format. `at` is the byte offset where
/// reading stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed {
    pub at: usize,
}

/// A recursive query (RD set) for `name` and `qtype` in class IN.
pub fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut b = Vec::with_capacity(64);
    for v in [id, 0x0100, 1, 0, 0, 0] {
        b.extend_from_slice(&v.to_be_bytes());
    }
    push_name(&mut b, name);
    b.extend_from_slice(&qtype.to_be_bytes());
    b.extend_from_slice(&CLASS_IN.to_be_bytes());
    b
}

/// Writes `name` as length-prefixed labels and the closing zero. Empty labels, such as a
/// trailing dot, are skipped. Labels must be 63 bytes or shorter.
pub fn push_name(out: &mut Vec<u8>, name: &str) {
    for label in name.split('.').filter(|l| !l.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

/// Reads the header, the first question and every MX, A and AAAA record in the answer section.
/// Other record types, such as the CNAME a resolver puts before the records it followed, are
/// skipped.
pub fn parse(msg: &[u8]) -> Result<Message, Malformed> {
    if msg.len() < 12 {
        return Err(Malformed { at: msg.len() });
    }
    let flags = be16(msg, 2)?;
    let questions = be16(msg, 4)?;
    let answers = be16(msg, 6)?;
    let mut m = Message {
        id: be16(msg, 0)?,
        is_response: flags & 0x8000 != 0,
        truncated: flags & 0x0200 != 0,
        rcode: (flags & 0x000f) as u8,
        ..Message::default()
    };
    let mut pos = 12;
    for q in 0..questions {
        let (name, next) = read_name(msg, pos)?;
        if q == 0 {
            m.question_name = name;
            m.question_type = be16(msg, next)?;
        }
        pos = next + 4;
    }
    for _ in 0..answers {
        let (_, next) = read_name(msg, pos)?;
        let rtype = be16(msg, next)?;
        let rdlen = be16(msg, next + 8)? as usize;
        let rdata = next + 10;
        if rdata + rdlen > msg.len() {
            return Err(Malformed { at: rdata });
        }
        if rtype == TYPE_MX {
            if rdlen < 3 {
                return Err(Malformed { at: rdata });
            }
            let (host, _) = read_name(msg, rdata + 2)?;
            m.mx.push(Mx { preference: be16(msg, rdata)?, host });
        } else if rtype == TYPE_A && rdlen == 4 {
            let o: [u8; 4] = msg[rdata..rdata + 4].try_into().expect("4 bytes");
            m.ipv4.push(Ipv4Addr::from(o));
        } else if rtype == TYPE_AAAA && rdlen == 16 {
            let o: [u8; 16] = msg[rdata..rdata + 16].try_into().expect("16 bytes");
            m.ipv6.push(Ipv6Addr::from(o));
        }
        pos = rdata + rdlen;
    }
    Ok(m)
}

/// The name that starts at `start`, and the offset just past it where it was written (after
/// the first compression pointer, if any). The name is lowercase.
pub fn read_name(msg: &[u8], start: usize) -> Result<(String, usize), Malformed> {
    let mut name = String::new();
    let mut pos = start;
    let mut end: Option<usize> = None;
    let mut jumps = 0;
    loop {
        let Some(&len) = msg.get(pos) else {
            return Err(Malformed { at: pos });
        };
        let len = len as usize;
        if len == 0 {
            end.get_or_insert(pos + 1);
            break;
        }
        if len & 0xc0 == 0xc0 {
            if pos + 1 >= msg.len() {
                return Err(Malformed { at: pos });
            }
            end.get_or_insert(pos + 2);
            jumps += 1;
            if jumps > MAX_JUMPS {
                return Err(Malformed { at: pos });
            }
            pos = ((len & 0x3f) << 8) | msg[pos + 1] as usize;
            continue;
        }
        // 0x40 and 0x80 are reserved label types.
        if len & 0xc0 != 0 || pos + 1 + len > msg.len() {
            return Err(Malformed { at: pos });
        }
        if !name.is_empty() {
            name.push('.');
        }
        for (i, &c) in msg.iter().enumerate().skip(pos + 1).take(len) {
            if !(0x21..=0x7e).contains(&c) {
                return Err(Malformed { at: i });
            }
            name.push(c.to_ascii_lowercase() as char);
        }
        if name.len() + 1 > MAX_NAME {
            return Err(Malformed { at: pos });
        }
        pos += 1 + len;
    }
    Ok((name, end.unwrap_or(pos + 1)))
}

fn be16(msg: &[u8], at: usize) -> Result<u16, Malformed> {
    match msg.get(at..at + 2) {
        Some(b) => Ok(u16::from_be_bytes([b[0], b[1]])),
        None => Err(Malformed { at }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn malformed_at(msg: &[u8]) -> Option<usize> {
        parse(msg).err().map(|m| m.at)
    }

    #[test]
    fn query_bytes_for_an_mx_lookup() {
        let want: Vec<u8> = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
            1, b'a', 2, b'b', b'c', 0, //
            0x00, 0x0f, 0x00, 0x01,
        ];
        assert_eq!(query(0x1234, "a.bc", TYPE_MX), want);
    }

    #[test]
    fn a_trailing_dot_doesnt_add_an_empty_label() {
        assert_eq!(query(1, "a.bc.", TYPE_A), query(1, "a.bc", TYPE_A));
    }

    // A response to "MX example.com" with two answers. The first answer's owner is a pointer to
    // the question name (offset 12); its exchange is "mx1" plus a pointer to "example.com". The
    // second exchange is written in full, in capitals.
    fn mx_response() -> Vec<u8> {
        let mut m = vec![0xbe, 0xef, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00];
        // question at 12: example.com MX IN
        m.extend_from_slice(b"\x07example\x03com\x00\x00\x0f\x00\x01");
        // answer 1: owner -> 12, MX IN, ttl 300, rdlength 8, preference 20, "mx1" -> 12
        m.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x0f, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x08]);
        m.extend_from_slice(&[0x00, 0x14, 3, b'm', b'x', b'1', 0xc0, 0x0c]);
        // answer 2: owner -> 12, MX IN, ttl 300, rdlength 19, preference 10, "MX0.EXAMPLE.NET"
        m.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x0f, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x13]);
        m.extend_from_slice(b"\x00\x0a\x03MX0\x07EXAMPLE\x03NET\x00");
        m
    }

    #[test]
    fn reads_mx_answers_through_compression_pointers() {
        let m = parse(&mx_response()).unwrap();
        assert_eq!(m.id, 0xbeef);
        assert!(m.is_response);
        assert!(!m.truncated);
        assert_eq!(m.rcode, RCODE_NOERROR);
        assert_eq!(m.question_name, "example.com");
        assert_eq!(m.question_type, TYPE_MX);
        assert_eq!(
            m.mx,
            vec![
                Mx { preference: 20, host: "mx1.example.com".into() },
                Mx { preference: 10, host: "mx0.example.net".into() },
            ]
        );
    }

    #[test]
    fn reads_a_and_aaaa_answers_and_skips_others() {
        let mut msg = vec![0x00, 0x07, 0x81, 0x80, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00];
        msg.extend_from_slice(b"\x02mx\x01x\x00\x00\x01\x00\x01");
        // CNAME (skipped): owner -> 12, rdlength 2, pointer -> 12
        msg.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x02, 0xc0, 0x0c]);
        // A 192.0.2.7
        msg.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 192, 0, 2, 7]);
        // AAAA 2001:db8::1
        msg.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x10]);
        msg.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let m = parse(&msg).unwrap();
        assert!(m.mx.is_empty());
        assert_eq!(m.ipv4, vec!["192.0.2.7".parse::<Ipv4Addr>().unwrap()]);
        assert_eq!(m.ipv6.len(), 1);
        assert_eq!(m.ipv6[0].to_string(), "2001:db8::1");
    }

    #[test]
    fn reads_the_tc_bit_and_the_response_code() {
        let m = parse(&[0x00, 0x01, 0x83, 0x83, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        assert!(m.truncated);
        assert_eq!(m.rcode, RCODE_NXDOMAIN);
    }

    #[test]
    fn the_null_mxs_root_exchange_reads_as_an_empty_name() {
        let mut msg = vec![0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
        msg.extend_from_slice(b"\x01n\x02il\x00\x00\x0f\x00\x01");
        msg.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x0f, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x03, 0x00, 0x00, 0x00,
        ]);
        let m = parse(&msg).unwrap();
        assert_eq!(m.mx, vec![Mx { preference: 0, host: String::new() }]);
    }

    #[test]
    fn a_pointer_loop_fails_instead_of_spinning() {
        // The question name at 12 points at itself.
        let msg = [0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0x00, 0x0f, 0x00, 0x01];
        assert_eq!(malformed_at(&msg), Some(12));
    }

    #[test]
    fn cut_short_messages_fail_with_where_they_stopped() {
        let full = mx_response();
        assert_eq!(malformed_at(&full[..11]), Some(11));
        // Cut inside the second answer's rdata.
        assert_eq!(malformed_at(&full[..full.len() - 3]), Some(61));
        // Cut inside the question name.
        assert_eq!(malformed_at(&full[..16]), Some(12));
    }

    #[test]
    fn reserved_label_types_and_control_bytes_are_refused() {
        let reserved = [0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0x41, b'a', 0];
        assert_eq!(malformed_at(&reserved), Some(12));
        let control = [0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 2, b'a', b'\n', 0];
        assert_eq!(malformed_at(&control), Some(14));
    }
}

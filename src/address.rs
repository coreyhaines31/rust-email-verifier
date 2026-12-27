//! Address syntax. Accepts the dot-atom form of RFC 5321/5322, which is what real mail
//! systems hand out: `local@domain`, where `domain` is a DNS host name with at least two labels.
//! Quoted local parts, IP-literal domains and internationalized (non-ASCII) addresses are
//! refused with their own reason, because v1 can't probe them reliably.

/// RFC 5321 limits a path to 256 octets including the angle brackets, so 254 for the address.
pub const MAX_ADDRESS: usize = 254;
pub const MAX_LOCAL: usize = 64;
pub const MAX_DOMAIN: usize = 253;
pub const MAX_LABEL: usize = 63;

/// An address split at its last `@`. `domain` is lowercased. `local` keeps its case, because
/// only the receiving server decides whether its local parts are case-sensitive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub local: String,
    pub domain: String,
}

/// Why an address isn't valid syntax.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    Empty,
    TooLong,
    MissingAt,
    EmptyLocal,
    LocalTooLong,
    QuotedLocal,
    BadLocalChar,
    BadLocalDots,
    EmptyDomain,
    DomainTooLong,
    IpLiteral,
    NonAscii,
    EmptyLabel,
    LabelTooLong,
    BadDomainChar,
    BadHyphen,
    SingleLabel,
    NumericTld,
}

impl Problem {
    /// A short sentence for people.
    pub fn describe(self) -> &'static str {
        match self {
            Problem::Empty => "the address is empty",
            Problem::TooLong => "the address is longer than 254 characters",
            Problem::MissingAt => "the address has no @",
            Problem::EmptyLocal => "nothing comes before the @",
            Problem::LocalTooLong => "the part before the @ is longer than 64 characters",
            Problem::QuotedLocal => "quoted local parts are not supported in v1",
            Problem::BadLocalChar => "the part before the @ has a character that isn't allowed",
            Problem::BadLocalDots => "the part before the @ starts or ends with a dot, or has two dots in a row",
            Problem::EmptyDomain => "nothing comes after the @",
            Problem::DomainTooLong => "the domain is longer than 253 characters",
            Problem::IpLiteral => "IP-address domains like [192.0.2.1] are not supported in v1",
            Problem::NonAscii => "internationalized (non-ASCII) addresses are not supported in v1",
            Problem::EmptyLabel => "the domain has an empty label (two dots in a row, or a leading or trailing dot)",
            Problem::LabelTooLong => "a domain label is longer than 63 characters",
            Problem::BadDomainChar => "the domain has a character other than letters, digits, hyphens and dots",
            Problem::BadHyphen => "a domain label starts or ends with a hyphen",
            Problem::SingleLabel => "the domain needs at least two labels, like example.com",
            Problem::NumericTld => "the top-level domain is all digits",
        }
    }
}

/// Splits and checks `input` after trimming surrounding whitespace.
pub fn parse(input: &str) -> Result<Parsed, Problem> {
    let s = input.trim();
    if s.is_empty() {
        return Err(Problem::Empty);
    }
    if !s.is_ascii() {
        return Err(Problem::NonAscii);
    }
    if s.len() > MAX_ADDRESS {
        return Err(Problem::TooLong);
    }
    let at = s.rfind('@').ok_or(Problem::MissingAt)?;
    let local = &s[..at];
    let domain = s[at + 1..].to_ascii_lowercase();
    check_local(local)?;
    check_domain(&domain)?;
    Ok(Parsed { local: local.to_string(), domain })
}

/// Checks a host name the way `parse` checks the part after the `@`. `name` must be lowercase.
pub fn check_domain(name: &str) -> Result<(), Problem> {
    if name.is_empty() {
        return Err(Problem::EmptyDomain);
    }
    if name.starts_with('[') {
        return Err(Problem::IpLiteral);
    }
    if name.len() > MAX_DOMAIN {
        return Err(Problem::DomainTooLong);
    }
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() < 2 {
        check_label(labels[0])?;
        return Err(Problem::SingleLabel);
    }
    for label in &labels {
        check_label(label)?;
    }
    if labels[labels.len() - 1].bytes().all(|c| c.is_ascii_digit()) {
        return Err(Problem::NumericTld);
    }
    Ok(())
}

fn check_local(local: &str) -> Result<(), Problem> {
    if local.is_empty() {
        return Err(Problem::EmptyLocal);
    }
    if local.len() > MAX_LOCAL {
        return Err(Problem::LocalTooLong);
    }
    let b = local.as_bytes();
    if b[0] == b'"' {
        return Err(Problem::QuotedLocal);
    }
    let last = b.len() - 1;
    for (i, &c) in b.iter().enumerate() {
        if c == b'.' {
            if i == 0 || i == last || b[i - 1] == b'.' {
                return Err(Problem::BadLocalDots);
            }
        } else if !is_atext(c) {
            return Err(Problem::BadLocalChar);
        }
    }
    Ok(())
}

fn check_label(label: &str) -> Result<(), Problem> {
    if label.is_empty() {
        return Err(Problem::EmptyLabel);
    }
    if label.len() > MAX_LABEL {
        return Err(Problem::LabelTooLong);
    }
    if !label.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
        return Err(Problem::BadDomainChar);
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err(Problem::BadHyphen);
    }
    Ok(())
}

/// RFC 5322 `atext`: letters, digits and ``!#$%&'*+-/=?^_`{|}~``.
fn is_atext(c: u8) -> bool {
    c.is_ascii_alphanumeric() || br"!#$%&'*+-/=?^_`{|}~".contains(&c)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn problem_of(s: &str) -> Option<Problem> {
        parse(s).err()
    }

    #[test]
    fn splits_at_the_last_at_lowercases_only_the_domain() {
        let p = parse("  First.Last+Tag@Mail.Example.CO.uk ").unwrap();
        assert_eq!(p.local, "First.Last+Tag");
        assert_eq!(p.domain, "mail.example.co.uk");
    }

    #[test]
    fn a_second_at_belongs_to_the_local_part_which_refuses_it() {
        // Splitting at the first @ instead would blame the domain.
        assert_eq!(problem_of("a@b@example.com"), Some(Problem::BadLocalChar));
    }

    #[test]
    fn accepts_the_atext_specials() {
        let p = parse(r"o'brien!#$%&*/=?^_`{|}~-x@example.com").unwrap();
        assert_eq!(p.local, r"o'brien!#$%&*/=?^_`{|}~-x");
    }

    #[test]
    fn local_part_length_limit_is_64() {
        let local64 = "a".repeat(64);
        assert_eq!(parse(&format!("{local64}@example.com")).unwrap().local.len(), 64);
        let local65 = "a".repeat(65);
        assert_eq!(problem_of(&format!("{local65}@example.com")), Some(Problem::LocalTooLong));
    }

    #[test]
    fn label_length_limit_is_63() {
        let l63 = "b".repeat(63);
        assert_eq!(parse(&format!("x@{l63}.com")).unwrap().domain.len(), 67);
        let l64 = "b".repeat(64);
        assert_eq!(problem_of(&format!("x@{l64}.com")), Some(Problem::LabelTooLong));
    }

    #[test]
    fn whole_address_limit_is_254() {
        // 64 + 1 + 189 = 254 characters, with labels under 63.
        let domain189 = format!("{}.{}.{}.com", "c".repeat(60), "d".repeat(60), "e".repeat(63));
        assert_eq!(domain189.len(), 189);
        let local = "a".repeat(64);
        assert_eq!(parse(&format!("{local}@{domain189}")).unwrap().domain, domain189);
        assert_eq!(problem_of(&format!("{local}@x{domain189}")), Some(Problem::TooLong));
    }

    #[test]
    fn dot_rules_in_the_local_part() {
        assert_eq!(problem_of("a..b@example.com"), Some(Problem::BadLocalDots));
        assert_eq!(problem_of(".a@example.com"), Some(Problem::BadLocalDots));
        assert_eq!(problem_of("a.@example.com"), Some(Problem::BadLocalDots));
        assert_eq!(parse("a.b.c@example.com").unwrap().local, "a.b.c");
    }

    #[test]
    fn domain_label_rules() {
        assert_eq!(problem_of("a@-example.com"), Some(Problem::BadHyphen));
        assert_eq!(problem_of("a@example-.com"), Some(Problem::BadHyphen));
        assert_eq!(parse("a@xn--bcher-kva.example").unwrap().domain, "xn--bcher-kva.example");
        assert_eq!(problem_of("a@exa_mple.com"), Some(Problem::BadDomainChar));
        assert_eq!(problem_of("a@example..com"), Some(Problem::EmptyLabel));
        assert_eq!(problem_of("a@example.com."), Some(Problem::EmptyLabel));
        assert_eq!(problem_of("a@localhost"), Some(Problem::SingleLabel));
        assert_eq!(problem_of("a@192.168.0.1"), Some(Problem::NumericTld));
        assert_eq!(parse("a@1password.com").unwrap().domain, "1password.com");
    }

    #[test]
    fn each_missing_piece_has_its_own_reason() {
        assert_eq!(problem_of(""), Some(Problem::Empty));
        assert_eq!(problem_of("   "), Some(Problem::Empty));
        assert_eq!(problem_of("example.com"), Some(Problem::MissingAt));
        assert_eq!(problem_of("@example.com"), Some(Problem::EmptyLocal));
        assert_eq!(problem_of("a@"), Some(Problem::EmptyDomain));
    }

    #[test]
    fn unsupported_forms_say_so() {
        assert_eq!(problem_of("\"john doe\"@example.com"), Some(Problem::QuotedLocal));
        assert_eq!(problem_of("a@[192.0.2.1]"), Some(Problem::IpLiteral));
        assert_eq!(problem_of("jos\u{e9}@example.com"), Some(Problem::NonAscii));
    }

    #[test]
    fn whitespace_and_control_characters_inside_are_refused() {
        assert_eq!(problem_of("a b@example.com"), Some(Problem::BadLocalChar));
        assert_eq!(problem_of("a\r\nRCPT@example.com"), Some(Problem::BadLocalChar));
        assert_eq!(problem_of("a@exa mple.com"), Some(Problem::BadDomainChar));
    }
}

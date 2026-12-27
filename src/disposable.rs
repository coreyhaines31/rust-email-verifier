//! The bundled disposable-domain list (see `data/README.md`). A domain counts as disposable
//! when it or one of its parent domains is on the list, so `x.mailinator.com` matches
//! `mailinator.com`. Top-level domains alone never match.

use std::collections::HashSet;
use std::sync::OnceLock;

/// Every bundled disposable domain on its own line, lowercase and sorted. A test checks that
/// shape, so the list needs no cleaning at run time.
pub const LIST: &str = include_str!("../data/disposable_domains.txt");

fn set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| LIST.lines().filter(|l| !l.is_empty()).collect())
}

/// The list entry that `domain` matches, or `None`. `domain` must be lowercase.
pub fn match_of(domain: &str) -> Option<&'static str> {
    let mut candidate = domain;
    while candidate.contains('.') {
        if let Some(&entry) = set().get(candidate) {
            return Some(entry);
        }
        candidate = &candidate[candidate.find('.')? + 1..];
    }
    None
}

/// How many domains the bundled list has.
pub fn count() -> usize {
    set().len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_an_exact_entry() {
        assert_eq!(match_of("mailinator.com"), Some("mailinator.com"));
    }

    #[test]
    fn matches_a_subdomain_of_an_entry_naming_the_entry() {
        assert_eq!(match_of("inbox.mailinator.com"), Some("mailinator.com"));
    }

    #[test]
    fn a_domain_that_only_ends_with_an_entrys_text_doesnt_match() {
        // "mymailinator.com" ends with "mailinator.com" but is a different domain.
        assert_eq!(match_of("mymailinator.com"), None);
    }

    #[test]
    fn ordinary_domains_and_bare_tlds_dont_match() {
        assert_eq!(match_of("gmail.com"), None);
        assert_eq!(match_of("example.org"), None);
        assert_eq!(match_of("com"), None);
    }

    #[test]
    fn the_list_is_clean_sorted_and_its_ends_match() {
        let lines: Vec<&str> = LIST.lines().collect();
        for w in lines.windows(2) {
            assert!(w[0] < w[1], "not sorted and unique: {} then {}", w[0], w[1]);
        }
        for l in &lines {
            assert!(
                !l.is_empty()
                    && l.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-'),
                "not a plain lowercase host name: {l:?}"
            );
        }
        assert_eq!(match_of(lines[0]), Some(lines[0]));
        assert_eq!(match_of(lines[lines.len() - 1]), Some(lines[lines.len() - 1]));
        assert_eq!(count(), lines.len());
        assert!(count() > 10000);
    }
}

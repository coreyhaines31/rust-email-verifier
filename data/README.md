# Bundled data

`disposable_domains.txt` is `disposable_email_blocklist.conf` from
[disposable-email-domains/disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains)
at commit `5eb01f8b3f0a3b350f0a6100a70e99347e38e656` (2026-12-26), unchanged. That list is released under
[CC0 1.0](https://github.com/disposable-email-domains/disposable-email-domains/blob/main/LICENSE.txt).

The verifier doesn't read this file at run time. `src/disposable.rs` compiles it into the binary
with `include_str!`. A unit test checks that every line is a lowercase host name and that the
list is sorted with no duplicates, which is the shape the upstream file has. To update the list,
replace this file (sort it with `LC_ALL=C sort -u` if needed), run `cargo test`, and commit it.

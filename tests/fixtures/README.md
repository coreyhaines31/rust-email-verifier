# Test fixtures

Test-only TLS material for the fake STARTTLS server, made by `sh tools/gen_test_certs.sh`:

- `test_root.der`: an Ed25519 CA, "email-verifier test root"
- `test_leaf.der`: a certificate for `mx.example.test`, signed by that CA
- `test_leaf_key.der`: the leaf's private key, as PKCS#8

Both certificates are valid from 2026-12-01 to 2046-12-01. The key protects nothing; don't
trust this CA anywhere else.

#!/bin/sh
# Regenerates tests/fixtures/test_*.der: a throwaway Ed25519 test CA and a leaf certificate for
# mx.example.test, used only by the fake STARTTLS server in tests. Needs OpenSSL 3.4+.
# The key is test-only and protects nothing.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
out="$here/tests/fixtures"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"

from=20261201000000Z
until=20461201000000Z
openssl genpkey -algorithm ed25519 -out root.key
openssl req -x509 -key root.key -out root.pem -subj "/CN=email-verifier test root" \
  -not_before "$from" -not_after "$until" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash"
openssl genpkey -algorithm ed25519 -out leaf.key
openssl req -new -key leaf.key -subj "/CN=mx.example.test" -out leaf.csr
cat > leaf.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:mx.example.test
authorityKeyIdentifier=keyid
EOF
openssl x509 -req -in leaf.csr -CA root.pem -CAkey root.key -CAcreateserial -out leaf.pem \
  -not_before "$from" -not_after "$until" -extfile leaf.ext

mkdir -p "$out"
openssl x509 -in root.pem -outform DER -out "$out/test_root.der"
openssl x509 -in leaf.pem -outform DER -out "$out/test_leaf.der"
# PKCS#8, which rustls reads.
openssl pkey -in leaf.key -outform DER -out "$out/test_leaf_key.der"
echo "wrote $out/test_root.der, test_leaf.der and test_leaf_key.der"

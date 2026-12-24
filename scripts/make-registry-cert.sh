#!/usr/bin/env bash
# Adds the Consent Registry's own certificate to ./pki, under the CAWG test root that
# scripts/make-pki.sh made: consent-registry.key and consent-registry.chain.pem. The registry
# signs with it for people who consent with a mobile document. Changes nothing else there.
set -euo pipefail

OPENSSL="${OPENSSL:-$(brew --prefix openssl@3 2>/dev/null)/bin/openssl}"
[ -x "$OPENSSL" ] || OPENSSL=openssl
"$OPENSSL" version | grep -q '^OpenSSL 3' || { echo "OpenSSL 3 required"; exit 1; }

cd "$(dirname "$0")/../pki"
name=consent-registry
[ -e "$name.key" ] && { echo "pki/$name.key is already there"; exit 0; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

"$OPENSSL" genpkey -algorithm ED25519 -out "$work/key"
"$OPENSSL" req -new -key "$work/key" -out "$work/csr" -subj "/C=US/O=Consent Test/CN=Consent Registry"
cat > "$work/ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=emailProtection,1.3.6.1.5.5.7.3.36
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EOF
"$OPENSSL" x509 -req -in "$work/csr" -CA cawg-root.pem -CAkey cawg-root.key \
  -set_serial "0x$("$OPENSSL" rand -hex 16)" -out "$work/pem" -days 825 -extfile "$work/ext"
cat "$work/pem" cawg-root.pem > "$name.chain.pem"
mv "$work/key" "$name.key"
echo "Wrote pki/$name.key and pki/$name.chain.pem"

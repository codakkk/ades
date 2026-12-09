#!/usr/bin/env bash
# AIA / CDP fixtures (ticket 14), made with OpenSSL 3 only (ADR-0010). Touches no other
# fixture, so it can run on its own:
#
#   tool/fixtures/generate_aia.sh
#
# leaf-aia: issued by the intermediate CA (serial 1030), with authorityInfoAccess (OCSP and
# caIssuers URIs) and cRLDistributionPoints (two URIs). The URIs are fake (example.test).
# sources/rsa2048-ocsp-leaf-qsign.req: the OCSP request OpenSSL builds for leaf-qsign (no nonce).
# The private key is a public test key on purpose (ADR-0010).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/common.sh"
F="${FIXTURES_DIR:-$here/../../fixtures/tier1}"
F="$(cd "$F" && pwd)"
R="$F/pki/rsa2048"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

[ -f "$R/leaf-aia.key" ] || "$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$R/leaf-aia.key" 2>/dev/null
cat >"$TMP/ext" <<CNF
basicConstraints = critical,CA:FALSE
keyUsage = critical,nonRepudiation
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
authorityInfoAccess = OCSP;URI:http://ocsp.example.test/ocsp,caIssuers;URI:http://ca.example.test/intermediate.cer
crlDistributionPoints = URI:http://crl.example.test/a.crl,URI:http://crl.example.test/b.crl
CNF
"$OPENSSL" req -new -key "$R/leaf-aia.key" -subj "/C=IT/O=ADES Test Fixtures/CN=ADES Test Signer AIA RSA-2048" -sha256 -out "$TMP/csr"
"$OPENSSL" x509 -req -in "$TMP/csr" -CA "$R/intermediate.pem" -CAkey "$R/intermediate.key" -sha256 -set_serial 1030 \
  -not_before 20240101000000Z -not_after 20491231235959Z -extfile "$TMP/ext" -out "$R/leaf-aia.pem" 2>/dev/null
"$OPENSSL" x509 -in "$R/leaf-aia.pem" -outform DER -out "$R/leaf-aia.der"
"$OPENSSL" ocsp -issuer "$R/intermediate.pem" -cert "$R/leaf-qsign.pem" -no_nonce -reqout "$F/sources/rsa2048-ocsp-leaf-qsign.req"
echo "AIA fixtures written"

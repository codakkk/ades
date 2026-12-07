#!/usr/bin/env bash
# Revocation fixtures for past validation (ticket 10), made with OpenSSL 3 only (ADR-0010). Adds
# files to fixtures/tier1/sources/ and touches no other fixture, so it can run on its own:
#
#   tool/fixtures/generate_past.sh
#
# Like generate_ocsp.sh, thisUpdate is the generation time, which must be AFTER the timestamps of
# rsa2048-qsign-bt.p7m (sources/rsa2048-bt.tsr) and rsa2048-qsign-short-bt.p7m (sources/rsa2048-past.tsr,
# made by packages/ades_soft/tool/generate_past_fixtures.dart, which needs pki/rsa2048/leaf-qsign-short
# from generate.sh), except short-stale, which must be BEFORE the latter. Order:
#   tool/fixtures/generate_past.sh early   # only short-stale
#   dart run packages/ades_soft/tool/generate_past_fixtures.dart
#   tool/fixtures/generate_past.sh         # the rest
# Revocation dates are fixed: 2026-06-01 is before every timestamp, 2027-01-01 after.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/common.sh"
F="${FIXTURES_DIR:-$here/../../fixtures/tier1}"
F="$(cd "$F" && pwd)"
R="$F/pki/rsa2048"
S="$F/sources"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

serial_hex() { local h; h=$("$OPENSSL" x509 -in "$1" -noout -serial | cut -d= -f2); echo "${h#0x}"; }

# ocsp <index.txt> <cert.pem> <out>: answered by the delegated responder for the intermediate CA.
ocsp() {
  "$OPENSSL" ocsp -issuer "$R/intermediate.pem" -cert "$2" -no_nonce -reqout "$TMP/req.der"
  "$OPENSSL" ocsp -index "$1" -CA "$R/intermediate.pem" -rsigner "$R/ocsp-responder.pem" \
    -rkey "$R/ocsp-responder.key" -reqin "$TMP/req.der" -respout "$3" -ndays 36500 >/dev/null 2>&1
}
# answer <cert> <out-name> <V | R date,reason>
answer() {
  local cert=$1 out=$2 st=$3 when=${4:-}
  if [ "$st" = V ]; then printf 'V\t491231235959Z\t\t%s\tunknown\t/CN=x\n' "$(serial_hex "$R/$cert.pem")" >"$TMP/i.txt"
  else printf 'R\t491231235959Z\t%s\t%s\tunknown\t/CN=x\n' "$when" "$(serial_hex "$R/$cert.pem")" >"$TMP/i.txt"; fi
  ocsp "$TMP/i.txt" "$R/$cert.pem" "$S/rsa2048-ocsp-$out.der"
}

if [ "${1:-}" = early ]; then
  answer leaf-qsign-short short-stale V
  exit 0
fi
# The root vouches for the intermediate CA, issued after the timestamps (intermediate-good is older).
printf 'V\t491231235959Z\t\t%s\tunknown\t/CN=x\n' "$(serial_hex "$R/intermediate.pem")" >"$TMP/i.txt"
"$OPENSSL" ocsp -issuer "$R/root.pem" -cert "$R/intermediate.pem" -no_nonce -reqout "$TMP/req.der"
"$OPENSSL" ocsp -index "$TMP/i.txt" -CA "$R/root.pem" -rsigner "$R/root.pem" -rkey "$R/root.key" \
  -reqin "$TMP/req.der" -respout "$S/rsa2048-ocsp-intermediate-good-past.der" -ndays 36500 >/dev/null 2>&1
answer leaf-qsign revoked-before R 260601120000Z,keyCompromise
answer tsa tsa-revoked-before R 260601120000Z,keyCompromise
answer tsa tsa-revoked-later R 270101000000Z,keyCompromise
# The short-lived leaf: good, revoked before the timestamp, revoked after it (still before 2027-06-01).
answer leaf-qsign-short short-good V
answer leaf-qsign-short short-revoked-before R 260601120000Z,keyCompromise
answer leaf-qsign-short short-revoked-later R 270101000000Z,keyCompromise
echo "past-validation fixtures written to $S"

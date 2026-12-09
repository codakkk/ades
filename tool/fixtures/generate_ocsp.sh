#!/usr/bin/env bash
# More OCSP fixtures (ticket 08), made with OpenSSL 3 only (ADR-0010). Adds files to
# fixtures/tier1/sources/ and touches no other fixture, so it can run on its own:
#
#   tool/fixtures/generate_ocsp.sh
#
# Like generate_sources.sh, producedAt/thisUpdate are the generation time (OpenSSL cannot set
# them). The "late" and "revoked-later" responses must therefore be generated AFTER the
# timestamp of rsa2048-bt.tsr (genTime 2026-12-07T16:42:58Z), which is how the tests use them:
# issued after the best-signature-time of the B-T fixture. Review diffs of the .der files as
# expected churn, and re-check validate_ocsp_test.dart when regenerating.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/common.sh"
F="${FIXTURES_DIR:-$here/../../fixtures/tier1}"
F="$(cd "$F" && pwd)"
R="$F/pki/rsa2048"
S="$F/sources"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

serial_hex() { local h; h=$("$OPENSSL" x509 -in "$1" -noout -serial | cut -d= -f2); echo "${h#0x}"; }

# ocsp <index.txt> <issuer.pem> <cert.pem> <signer.pem> <signer.key> <out> [openssl ocsp args...]
ocsp() {
  local index=$1 issuer=$2 cert=$3 signer=$4 key=$5 out=$6
  shift 6
  "$OPENSSL" ocsp -issuer "$issuer" -cert "$cert" -no_nonce -reqout "$TMP/req.der"
  "$OPENSSL" ocsp -index "$index" -CA "$issuer" -rsigner "$signer" -rkey "$key" \
    -reqin "$TMP/req.der" -respout "$out" "$@" >/dev/null 2>&1
}

LEAF=$(serial_hex "$R/leaf-qsign.pem")
printf 'V\t491231235959Z\t\t%s\tunknown\t/CN=good\n' "$LEAF" >"$TMP/good.txt"
# leaf-qsign revoked on 2027-01-01 (after the timestamp of the B-T fixture), keyCompromise.
printf 'R\t491231235959Z\t270101000000Z,keyCompromise\t%s\tunknown\t/CN=revoked-later\n' "$LEAF" >"$TMP/later.txt"
printf 'V\t491231235959Z\t\t%s\tunknown\t/CN=good\n' "$(serial_hex "$R/intermediate.pem")" >"$TMP/ca.txt"

# Good, made after the timestamp of the B-T fixture.
ocsp "$TMP/good.txt" "$R/intermediate.pem" "$R/leaf-qsign.pem" "$R/ocsp-responder.pem" "$R/ocsp-responder.key" \
  "$S/rsa2048-ocsp-good-late.der" -ndays 36500
# Revoked after the timestamp of the B-T fixture.
ocsp "$TMP/later.txt" "$R/intermediate.pem" "$R/leaf-qsign.pem" "$R/ocsp-responder.pem" "$R/ocsp-responder.key" \
  "$S/rsa2048-ocsp-revoked-later.der" -ndays 36500
# Signed by the issuing CA itself (no delegated responder).
ocsp "$TMP/good.txt" "$R/intermediate.pem" "$R/leaf-qsign.pem" "$R/intermediate.pem" "$R/intermediate.key" \
  "$S/rsa2048-ocsp-ca-signed.der" -ndays 36500
# The intermediate CA, as its issuer (the root) says: signed by the root itself.
ocsp "$TMP/ca.txt" "$R/root.pem" "$R/intermediate.pem" "$R/root.pem" "$R/root.key" \
  "$S/rsa2048-ocsp-intermediate-good.der" -ndays 36500
# Unknown: the responder's database has no entry for leaf-qsign.
: >"$TMP/empty.txt"
ocsp "$TMP/empty.txt" "$R/intermediate.pem" "$R/leaf-qsign.pem" "$R/ocsp-responder.pem" "$R/ocsp-responder.key" \
  "$S/rsa2048-ocsp-unknown.der" -ndays 36500
# The TSA certificate (revocation data for the timestamp's chain), made after the timestamp.
printf 'V\t491231235959Z\t\t%s\tunknown\t/CN=tsa\n' "$(serial_hex "$R/tsa.pem")" >"$TMP/tsa.txt"
ocsp "$TMP/tsa.txt" "$R/intermediate.pem" "$R/tsa.pem" "$R/ocsp-responder.pem" "$R/ocsp-responder.key" \
  "$S/rsa2048-ocsp-tsa-good-late.der" -ndays 36500
# A delegated responder WITHOUT id-pkix-ocsp-nocheck (ocsp-responder-checked): the answer about
# leaf-qsign, and what the intermediate CA itself says about the responder (good, revoked).
ocsp "$TMP/good.txt" "$R/intermediate.pem" "$R/leaf-qsign.pem" "$R/ocsp-responder-checked.pem" "$R/ocsp-responder-checked.key" \
  "$S/rsa2048-ocsp-checked-responder.der" -ndays 36500
CHECKED=$(serial_hex "$R/ocsp-responder-checked.pem")
printf 'V\t491231235959Z\t\t%s\tunknown\t/CN=responder\n' "$CHECKED" >"$TMP/rgood.txt"
printf 'R\t491231235959Z\t240601120000Z,keyCompromise\t%s\tunknown\t/CN=responder\n' "$CHECKED" >"$TMP/rrev.txt"
printf 'R\t491231235959Z\t270101000000Z,keyCompromise\t%s\tunknown\t/CN=responder\n' "$CHECKED" >"$TMP/rrevlater.txt"
ocsp "$TMP/rgood.txt" "$R/intermediate.pem" "$R/ocsp-responder-checked.pem" "$R/intermediate.pem" "$R/intermediate.key" \
  "$S/rsa2048-ocsp-checked-responder-good.der" -ndays 36500
ocsp "$TMP/rrev.txt" "$R/intermediate.pem" "$R/ocsp-responder-checked.pem" "$R/intermediate.pem" "$R/intermediate.key" \
  "$S/rsa2048-ocsp-checked-responder-revoked.der" -ndays 36500
ocsp "$TMP/rrevlater.txt" "$R/intermediate.pem" "$R/ocsp-responder-checked.pem" "$R/intermediate.pem" "$R/intermediate.key" \
  "$S/rsa2048-ocsp-checked-responder-revoked-later.der" -ndays 36500
echo "OCSP fixtures written to $S"

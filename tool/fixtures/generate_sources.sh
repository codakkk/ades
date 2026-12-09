#!/usr/bin/env bash
# Timestamp, OCSP and CRL fixtures (ticket 06), made with OpenSSL 3 only (ADR-0010).
#
#   tool/fixtures/generate_sources.sh    # standalone: rewrites fixtures/tier1/sources/ only
#
# Called at the end of generate.sh. Needs the PKI from generate.sh (rsa2048 tsa,
# ocsp-responder, leaf-revoked, and the untrusted hierarchy).
# Deterministic: the CRLs (fixed thisUpdate/nextUpdate, RSA signatures).
# NOT deterministic: OCSP responses (producedAt/thisUpdate are the generation time, OpenSSL
# has no option to set them) and the timestamp response (genTime). Review such diffs as
# expected churn. "Stale" OCSP is therefore relative: nextUpdate is one minute after
# generation, so it is stale for any validation time later than that.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/common.sh"
F="${FIXTURES_DIR:-$here/../../fixtures/tier1}"
F="$(cd "$F" && pwd)"
R="$F/pki/rsa2048"
U="$F/pki/untrusted-rsa2048"
S="$F/sources"
mkdir -p "$S"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

REVOKED_AT=20240601120000Z   # leaf-revoked is revoked at this date, reason keyCompromise
LAST=20240701000000Z
NEXT=20491231000000Z

serial_hex() { # <cert.pem> -> even-length uppercase hex, as the CA database wants
  local h; h=$("$OPENSSL" x509 -in "$1" -noout -serial | cut -d= -f2)
  echo "${h#0x}"
}

# --- CRLs ---------------------------------------------------------------------------------
# crl <ca-dir> <out> <lastUpdate> <nextUpdate> [revoked-cert.pem]
crl() {
  local ca=$1 out=$2 last=$3 next=$4 rev=${5:-}
  : >"$TMP/index.txt"
  if [ -n "$rev" ]; then
    printf 'R\t491231235959Z\t%s,keyCompromise\t%s\tunknown\t/CN=revoked\n' \
      "${REVOKED_AT#20}" "$(serial_hex "$rev")" >>"$TMP/index.txt"
  fi
  echo 01 >"$TMP/crlnumber"
  cat >"$TMP/ca.cnf" <<EOF
[ca]
default_ca = ca_default
[ca_default]
database = $TMP/index.txt
crlnumber = $TMP/crlnumber
certificate = $ca/intermediate.pem
private_key = $ca/intermediate.key
default_md = sha256
default_crl_days = 1
unique_subject = no
crl_extensions = crl_ext
[crl_ext]
authorityKeyIdentifier = keyid
EOF
  "$OPENSSL" ca -config "$TMP/ca.cnf" -gencrl -crl_lastupdate "$last" -crl_nextupdate "$next" \
    -out "$TMP/out.pem" 2>/dev/null
  "$OPENSSL" crl -in "$TMP/out.pem" -outform DER -out "$out"
}
crl "$R" "$S/rsa2048-crl-good.crl" $LAST $NEXT
crl "$R" "$S/rsa2048-crl-revoked.crl" $LAST $NEXT "$R/leaf-revoked.pem"
crl "$R" "$S/rsa2048-crl-stale.crl" 20240101000000Z 20240102000000Z "$R/leaf-revoked.pem"
# Wrong issuer: a CRL from the unrelated untrusted CA (it does not cover this hierarchy).
crl "$U" "$S/rsa2048-crl-wrong-issuer.crl" $LAST $NEXT

# --- OCSP responses -----------------------------------------------------------------------
{
  printf 'V\t491231235959Z\t\t%s\tunknown\t/CN=good\n' "$(serial_hex "$R/leaf-qsign.pem")"
  printf 'R\t491231235959Z\t%s,keyCompromise\t%s\tunknown\t/CN=revoked\n' \
    "${REVOKED_AT#20}" "$(serial_hex "$R/leaf-revoked.pem")"
} >"$TMP/ocsp-index.txt"

# ocsp <leaf> <responder-name> <out> [openssl ocsp args...]
ocsp() {
  local leaf=$1 resp=$2 out=$3
  shift 3
  "$OPENSSL" ocsp -issuer "$R/intermediate.pem" -cert "$R/$leaf.pem" -no_nonce -reqout "$TMP/req.der"
  "$OPENSSL" ocsp -index "$TMP/ocsp-index.txt" -CA "$R/intermediate.pem" \
    -rsigner "$R/$resp.pem" -rkey "$R/$resp.key" -reqin "$TMP/req.der" -respout "$out" "$@" \
    >/dev/null 2>&1
}
ocsp leaf-qsign ocsp-responder "$S/rsa2048-ocsp-good.der" -ndays 36500
ocsp leaf-revoked ocsp-responder "$S/rsa2048-ocsp-revoked.der" -ndays 36500
ocsp leaf-qsign ocsp-responder "$S/rsa2048-ocsp-stale.der" -nmin 1
# Wrong responder: signed by leaf-auth (an end-entity certificate with no OCSPSigning EKU).
ocsp leaf-qsign leaf-auth "$S/rsa2048-ocsp-wrong-responder.der" -ndays 36500

# --- timestamp (RFC 3161) -----------------------------------------------------------------
echo 0100 >"$TMP/tsaserial"
cat >"$TMP/tsa.cnf" <<EOF
[tsa]
default_tsa = tsa_config
[tsa_config]
serial = $TMP/tsaserial
signer_cert = $R/tsa.pem
certs = $R/intermediate.pem
signer_key = $R/tsa.key
signer_digest = sha256
default_policy = 1.3.6.1.4.1.99999.2.1
digests = sha256
accuracy = secs:1
ordering = no
tsa_name = no
ess_cert_id_alg = sha256
EOF
"$OPENSSL" ts -query -data "$F/content/hello.txt" -sha256 -cert -no_nonce -out "$S/rsa2048-hello.tsq"
"$OPENSSL" ts -reply -config "$TMP/tsa.cnf" -queryfile "$S/rsa2048-hello.tsq" -out "$S/rsa2048-hello.tsr"
echo "source fixtures written to $S"

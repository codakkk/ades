#!/usr/bin/env bash
# More CRL fixtures (ticket 09), made with OpenSSL 3 only (ADR-0010). Adds files to
# fixtures/tier1/sources/ and touches no other fixture, so it can run on its own:
#
#   tool/fixtures/generate_crl.sh
#
# Deterministic (fixed thisUpdate/nextUpdate), unlike the OCSP fixtures. Names:
#   rsa2048-crl-root-*          issued by the root (about the intermediate CA)
#   rsa2048-crl-qsign-*         issued by the intermediate CA, about leaf-qsign
#   rsa2048-crl-scope-*         intermediate CA, no entries, restricted by an issuingDistributionPoint
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/common.sh"
F="${FIXTURES_DIR:-$here/../../fixtures/tier1}"
F="$(cd "$F" && pwd)"
R="$F/pki/rsa2048"
S="$F/sources"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

serial_hex() { local h; h=$("$OPENSSL" x509 -in "$1" -noout -serial | cut -d= -f2); echo "${h#0x}"; }

LAST=20261207170000Z
NEXT=20491231000000Z

# crl <ca-name> <out> <lastUpdate> <nextUpdate> <revoked-cert.pem|-> <revocation date,reason|-> [crl extension lines...]
crl() {
  local ca=$1 out=$2 last=$3 next=$4 rev=$5 when=$6
  shift 6
  : >"$TMP/index.txt"
  if [ "$rev" != "-" ]; then
    printf 'R\t491231235959Z\t%s\t%s\tunknown\t/CN=revoked\n' "$when" "$(serial_hex "$rev")" >>"$TMP/index.txt"
  fi
  echo 01 >"$TMP/crlnumber"
  {
    cat <<CNF
[ca]
default_ca = ca_default
[ca_default]
database = $TMP/index.txt
crlnumber = $TMP/crlnumber
certificate = $R/$ca.pem
private_key = $R/$ca.key
default_md = sha256
default_crl_days = 1
unique_subject = no
crl_extensions = crl_ext
[crl_ext]
authorityKeyIdentifier = keyid
CNF
    for l in "$@"; do echo "$l"; done
    printf '[idp_user]\nonlyuser = TRUE\n[idp_ca]\nonlyCA = TRUE\n[idp_indirect]\nindirectCRL = TRUE\n[idp_reasons]\nonlysomereasons = keyCompromise\n[idp_dp]\nfullname = URI:http://crl.example.test/partition-1.crl\n'
  } >"$TMP/ca.cnf"
  "$OPENSSL" ca -config "$TMP/ca.cnf" -gencrl -crl_lastupdate "$last" -crl_nextupdate "$next" -out "$TMP/out.pem" 2>/dev/null
  "$OPENSSL" crl -in "$TMP/out.pem" -outform DER -out "$out"
}

# About the intermediate CA (issued by the root): good, revoked, restricted to user certificates.
crl root "$S/rsa2048-crl-root-good.crl" 20240701000000Z $NEXT - -
crl root "$S/rsa2048-crl-root-good-latest.crl" 20261207235900Z $NEXT - -
crl root "$S/rsa2048-crl-root-revoked.crl" $LAST $NEXT "$R/intermediate.pem" 260601120000Z,keyCompromise
crl root "$S/rsa2048-crl-root-scope-user.crl" $LAST $NEXT - - "issuingDistributionPoint = critical,@idp_user"
# About leaf-qsign (issued by the intermediate CA).
crl intermediate "$S/rsa2048-crl-qsign-good-late.crl" $LAST $NEXT - -
# Issued after every OCSP fixture (competing candidate).
crl intermediate "$S/rsa2048-crl-qsign-good-latest.crl" 20261207235900Z $NEXT - -
crl intermediate "$S/rsa2048-crl-qsign-revoked.crl" $LAST $NEXT "$R/leaf-qsign.pem" 260601120000Z,keyCompromise
# Revoked after the time of the B-T fixture, and issued after the OCSP fixtures (competing candidate).
crl intermediate "$S/rsa2048-crl-qsign-revoked-later.crl" 20261207235900Z $NEXT "$R/leaf-qsign.pem" 270101000000Z,keyCompromise
# nextUpdate already passed at the usual validation time (2027-06-01).
crl intermediate "$S/rsa2048-crl-qsign-expired.crl" $LAST 20270101000000Z - -
# Restricted by an issuingDistributionPoint: CA certificates only, user certificates only,
# indirect, some reasons only; and a delta CRL.
crl intermediate "$S/rsa2048-crl-scope-ca.crl" $LAST $NEXT - - "issuingDistributionPoint = critical,@idp_ca"
crl intermediate "$S/rsa2048-crl-scope-user.crl" $LAST $NEXT - - "issuingDistributionPoint = critical,@idp_user"
crl intermediate "$S/rsa2048-crl-scope-indirect.crl" $LAST $NEXT - - "issuingDistributionPoint = critical,@idp_indirect"
crl intermediate "$S/rsa2048-crl-scope-reasons.crl" $LAST $NEXT - - "issuingDistributionPoint = critical,@idp_reasons"
crl intermediate "$S/rsa2048-crl-scope-partition.crl" $LAST $NEXT - - "issuingDistributionPoint = critical,@idp_dp"
crl intermediate "$S/rsa2048-crl-scope-delta.crl" $LAST $NEXT - - "2.5.29.27 = critical,ASN1:INTEGER:1"
echo "CRL fixtures written to $S"

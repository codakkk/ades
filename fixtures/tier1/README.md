# Tier-1 fixtures (public, synthetic)

Made by OpenSSL 3 from our own test CAs, never by our Dart code (ADR-0010). All identities are fake: subject `TESTSURNAME TESTGIVEN`, codice fiscale `TINIT-TSTSRN80A01Z000X` (invalid pattern on purpose). The private keys are committed test keys and protect nothing. The policy OID `1.3.6.1.4.1.99999.1.1` is a fake arc.

Regenerate: `tool/fixtures/generate.sh`. Check independently with OpenSSL: `tool/fixtures/verify.sh`. Details of what is and is not deterministic are in the header of `generate.sh`.

## `pki/<hierarchy>/`

Hierarchies `rsa2048` (RSA-2048, sha256WithRSA) and `p256` (ECDSA P-256, ecdsa-with-SHA256), plus `untrusted-rsa2048` (a second, unrelated RSA root). Each has `root`, `intermediate`, `leaf-qsign` and, except for the untrusted one, `leaf-auth`, as `.pem`, `.der`, `.key` (PKCS#8, unencrypted) and, for leaves, `.p12` (password `test`, includes the intermediate).

| Certificate | Profile |
|---|---|
| root | CA, pathlen 1, keyCertSign+cRLSign, valid 2020-01-01 to 2049-12-31 |
| intermediate | CA, pathlen 0, keyCertSign+cRLSign, same validity |
| leaf-auth | copies CNS authentication: keyUsage digitalSignature only, EKU clientAuth, policy |
| leaf-qsign | copies CNS qualified signing: keyUsage nonRepudiation only, policies incl. QCP-n-qscd `0.4.0.194112.1.2`, QCStatements QcCompliance, QcSSCD, QcPDS, QcType=esign |
| rsa2048 only: leaf-qsign-expired | qsign profile, valid 2020-01-01 to 2021-01-01 |
| rsa2048 only: leaf-noku | keyUsage keyEncipherment only |
| rsa2048 only: leaf-under-leaf | qsign profile, issued by leaf-auth (a non-CA) |
| rsa2048 only: sub-ca, leaf-under-sub-ca | sub-ca is a CA issued by the pathlen-0 intermediate; leaf-under-sub-ca (qsign profile) is issued by sub-ca |

Leaves are valid 2024-01-01 to 2049-12-31 (UTCTime maximum), except the expired one.

## `content/`

`hello.txt` is the signed document. `hello-tampered.txt` differs by one added byte.

## `signatures/positive/` (all CAdES-B-B: contentType, messageDigest, signingTime, signingCertificateV2, SHA-256; embedded certificates are leaf + intermediate, no root)

`{rsa2048,p256}-{qsign,auth}.p7m` (enveloping) and `.p7s` (detached, content `content/hello.txt`). They exercise the happy path for both key types and both credential profiles. Trust anchor: the hierarchy's `root.pem`.

## `signatures/negative/` (all RSA-2048, enveloping unless noted; trust anchor `pki/rsa2048/root.pem`)

| File | Exercises | Expected from a validator |
|---|---|---|
| `rsa2048-tampered-content.p7m` | one embedded content byte flipped | message digest mismatch (TOTAL-FAILED, HASH_FAILURE) |
| (`positive/rsa2048-qsign.p7s` + `content/hello-tampered.txt`) | detached content tampered | same |
| `rsa2048-wrong-message-digest.p7m` | messageDigest attribute altered, then re-signed so the signature is valid | digest mismatch with a valid signature value |
| `rsa2048-non-der-signed-attrs.p7m` | signed attributes `SET OF` in non-DER order, signed as transmitted | strict DER reject; note OpenSSL accepts it |
| `rsa2048-expired-leaf.p7m` | leaf expired in 2021, valid chain | certificate expired at validation time |
| `rsa2048-no-signing-key-usage.p7m` | leaf has keyEncipherment only | wrong key usage, no signing KU |
| `rsa2048-untrusted-root.p7m` | chain to `untrusted-rsa2048` root | untrusted anchor (trusted only with `pki/untrusted-rsa2048/root.pem`) |
| `rsa2048-missing-intermediate.p7m` | only the leaf is embedded | path cannot be built unless the intermediate is supplied |
| `rsa2048-issuer-not-ca.p7m` | leaf-under-leaf, embedded leaf-auth + intermediate | CA flag violation (issuer is not a CA) |
| `rsa2048-path-length-exceeded.p7m` | leaf-under-sub-ca, embedded sub-ca + intermediate | path length constraint of the intermediate exceeded |

The wrong-digest and non-DER files are derived from `positive/rsa2048-qsign.p7m` by `tool/fixtures/mutate_cms.py` (byte patching, re-signing through `openssl dgst`).

## `signatures/ber/` (ticket 11; RSA-2048 qsign leaf, trust anchor `pki/rsa2048/root.pem`)

Made by `tool/fixtures/generate_ber.sh` (also run at the end of `generate.sh`) with `openssl cms -sign -stream`: indefinite-length outer structures and the content as a constructed OCTET STRING of segments, like legacy Italian signing tools. The signed attributes are DER (OpenSSL always writes them so).

| File | Exercises | Expected from a validator |
|---|---|---|
| `rsa2048-qsign-indef.p7m` | content `content/hello.txt`, one segment | same verdict as the DER `positive/rsa2048-qsign.p7m`, plus warnings (indefinite length, constructed OCTET STRING) |
| `rsa2048-qsign-indef-chunked.p7m` | content `content/ber-chunked.txt` (20000 bytes), several segments | same, over the segmented content |

## `sources/` and the time-related certificates (M2, ticket 06)

Made by `tool/fixtures/generate_sources.sh` (also run at the end of `generate.sh`; run it standalone to add or refresh only these files, because a full `generate.sh` also churns the ECDSA and signingTime-dependent fixtures and so the DSS goldens). Checked by `tool/fixtures/verify.sh`. The core's `TimestampSource`, `RevocationSource` and `CertificateSource` interfaces are served in core tests by the in-memory fakes in `packages/ades/test/support/fake_sources.dart`, backed by these files (embedded via `generate_dart_constants.dart`).

New certificates in `pki/rsa2048/` (all issued by the intermediate, valid 2024-01-01 to 2049-12-31):

| Certificate | Profile |
|---|---|
| `tsa` | time-stamping authority: critical EKU `id-kp-timeStamping` (only EKU), keyUsage digitalSignature+nonRepudiation |
| `ocsp-responder` | delegated OCSP responder: EKU `id-kp-OCSPSigning`, `id-pkix-ocsp-nocheck` |
| `leaf-aia` | qsign-like leaf, serial 1030, with AIA (OCSP `http://ocsp.example.test/ocsp`, caIssuers `http://ca.example.test/intermediate.cer`) and two CDP URIs (`http://crl.example.test/a.crl`, `b.crl`); made by `tool/fixtures/generate_aia.sh`, whose `rsa2048-ocsp-leaf-qsign.req` is the OCSP request OpenSSL builds for `leaf-qsign` (SHA-1 CertID, no nonce), the reference for `buildOcspRequest` |
| `leaf-revoked` | qsign profile, serial 1020; revoked on 2024-06-01 12:00:00Z, reason keyCompromise, in the CRL and OCSP fixtures below |

Files in `sources/` (all for `pki/rsa2048`):

| File | Scenario | Deterministic |
|---|---|---|
| `rsa2048-crl-good.crl` | empty CRL by the intermediate, thisUpdate 2024-07-01, nextUpdate 2049-12-31 | yes |
| `rsa2048-crl-revoked.crl` | lists `leaf-revoked` (2024-06-01 12:00:00Z, keyCompromise); same dates | yes |
| `rsa2048-crl-stale.crl` | same revocation, thisUpdate 2024-01-01, nextUpdate 2024-01-02 (long expired) | yes |
| `rsa2048-crl-wrong-issuer.crl` | empty CRL signed by the unrelated `untrusted-rsa2048` intermediate | yes |
| `rsa2048-ocsp-good.der` | `leaf-qsign` good, signed by the delegated `ocsp-responder` (certificate embedded), no nonce, nextUpdate about 100 years after generation | no: producedAt/thisUpdate = generation time |
| `rsa2048-ocsp-revoked.der` | `leaf-revoked` revoked 2024-06-01 12:00:00Z, keyCompromise | no, as above |
| `rsa2048-ocsp-stale.der` | `leaf-qsign` good, nextUpdate one minute after generation (stale for any later validation time) | no, as above |
| `rsa2048-ocsp-wrong-responder.der` | `leaf-qsign` good, signed by `leaf-auth`, which is not an authorized responder | no, as above |
| `rsa2048-hello.tsq` / `.tsr` | RFC 3161 request (SHA-256 of `content/hello.txt`, certReq, no nonce) and response from `tsa`, policy `1.3.6.1.4.1.99999.2.1`, serial 0x0100 | no: genTime = generation time; the request is deterministic |

OpenSSL cannot set OCSP or timestamp times, so tests read `producedAt`/`genTime` from the files instead of assuming a date. Not yet produced (needed by later tickets): timestamp responses with a nonce, a TSA with the wrong key usage, AIA/CRL distribution point extensions.

## OCSP validation (M2, ticket 08)

Made by `tool/fixtures/generate_ocsp.sh` (also run at the end of `generate.sh`; standalone it adds only these files). New certificate `pki/rsa2048/ocsp-responder-checked` (serial 1024): a delegated responder like `ocsp-responder` but WITHOUT `id-pkix-ocsp-nocheck`. Issued by hand with the commands of `issue` in `generate.sh` (a full run churns existing goldens).

All OCSP files below have producedAt/thisUpdate = generation time (2026-12-07 between 17:00 and 17:10 UTC for the committed ones, so after the timestamp of `rsa2048-bt.tsr`, genTime 16:42:58Z). `rsa2048-ocsp-good.der` and `-stale.der` (ticket 06, 16:31:51Z) are before it. Regenerating them moves these times: the DSS goldens `*.dss-ocsp-*.json` with `max-freshness-1d` use validation times on 2026-12-07 and 2026-12-09, so regenerate them (and review the tests) if you regenerate after that.

| File (`sources/rsa2048-ocsp-...`) | Scenario |
|---|---|
| `good-late` | `leaf-qsign` good, delegated `ocsp-responder`, issued after the B-T timestamp |
| `revoked-later` | `leaf-qsign` revoked on 2027-01-01 (after the B-T timestamp), keyCompromise |
| `ca-signed` | `leaf-qsign` good, signed by the intermediate CA itself |
| `unknown` | the responder has no entry for `leaf-qsign` (certStatus unknown) |
| `intermediate-good` | the intermediate CA good, signed by the root itself (needed with the default policy) |
| `tsa-good-late` | the TSA certificate good, issued after the B-T timestamp |
| `checked-responder` | `leaf-qsign` good, signed by `ocsp-responder-checked` |
| `checked-responder-good` | `ocsp-responder-checked` good, signed by the intermediate CA |
| `checked-responder-revoked` / `-revoked-later` | `ocsp-responder-checked` revoked 2024-06-01 (before it signed) / 2027-01-01 (after) |

A forged response is not a fixture: the tests change a byte of `good-late`.

## DSS oracle goldens

Signed by our code (ticket 08/10) with tier-1 keys: `signatures/ours/` (`tool`: `dart run packages/ades_soft/tool/generate_signed_fixtures.dart`). DSS goldens: `*.dss.json`, `*.dss-norev.json` next to each fixture (including `signatures/ber/`); manifest `oracle-cases.json`; `known-divergences.json`. See `tool/dss_oracle/README.md`.

## CAdES-B-T and timestamps (M2, ticket 07)

`signatures/ours/rsa2048-qsign-bt.p7m` is our enveloping RSA-2048 signature (signing time 2026-06-01T12:00:00Z) with an RFC 3161 signature timestamp; `rsa2048-qsign-bt-forged.p7m` is the same with the last bit of the TSA's signature flipped. Made by `packages/ades_soft/tool/generate_bt_fixtures.dart`: our code builds the request (fixed nonce) and embeds the token, OpenSSL is the TSA (`openssl ts -reply`, ADR-0010). `sources/rsa2048-bt.tsq` / `.tsr` are that request and response (the generator has OpenSSL re-encode our request with `openssl ts -query -in` and fails if the bytes differ, so the file is OpenSSL's output); `sources/rsa2048-bt-noeku.tsr` is a token from `pki/rsa2048/tsa-noeku` (a TSA certificate without id-kp-timeStamping, made with `openssl cms` because `openssl ts -reply` refuses to sign with such a certificate, then wrapped into a response by `openssl ts -reply -token_in`). The TSA's genTime is the generation time (OpenSSL cannot fix it). DSS goldens use `validationTime` 2027-06-01 (per case in `oracle-cases.json`).

## CRL validation (M2, ticket 09)

Made by `tool/fixtures/generate_crl.sh` (OpenSSL only, deterministic, also called from `generate.sh`), in `sources/`. "Root" CRLs are issued by the root (about the intermediate CA), the others by the intermediate CA. thisUpdate is 2026-12-07T17:00:00Z, nextUpdate 2049-12-31, unless stated.

| File | Scenario |
|---|---|
| `rsa2048-crl-root-good.crl` | lists nothing, thisUpdate 2024-07-01 |
| `rsa2048-crl-root-good-latest.crl` | lists nothing, thisUpdate 2026-12-07T23:59:00Z |
| `rsa2048-crl-root-revoked.crl` | lists the intermediate CA (2026-06-01, keyCompromise) |
| `rsa2048-crl-root-scope-user.crl` | issuingDistributionPoint onlyContainsUserCerts (does not cover a CA) |
| `rsa2048-crl-qsign-good-late.crl` / `-good-latest.crl` | lists nothing, thisUpdate 17:00 / 23:59 on 2026-12-07 |
| `rsa2048-crl-qsign-revoked.crl` | lists `leaf-qsign` (2026-06-01, keyCompromise) |
| `rsa2048-crl-qsign-revoked-later.crl` | lists `leaf-qsign` revoked 2027-01-01; thisUpdate 2026-12-07T23:59:00Z (later than the OCSP fixtures) |
| `rsa2048-crl-qsign-expired.crl` | nextUpdate 2027-01-01 (passed at the usual validation time) |
| `rsa2048-crl-scope-{ca,user,indirect,reasons,partition,delta}.crl` | empty CRLs restricted by issuingDistributionPoint (only CA certs, only user certs, indirect, some reasons, names a distribution point) and a delta CRL |

## Past validation (ticket 10)

`pki/rsa2048/leaf-qsign-short` is a qsign-profile leaf valid until 2026-12-31 (serial 1025, from `generate.sh`). `signatures/ours/rsa2048-qsign-short-bt.p7m` is our signature by it (signing time 2026-06-01) with an OpenSSL TSA token (`sources/rsa2048-past.tsq` / `.tsr`, genTime 2026-12-07T17:35:57Z), made by `packages/ades_soft/tool/generate_past_fixtures.dart`: at the 2027-06-01 validation time of the DSS cases the leaf has expired but was valid when timestamped. OCSP files made by `tool/fixtures/generate_past.sh` (run `generate_past.sh early` before the token, the rest after it, see its header): `rsa2048-ocsp-short-{good,revoked-before,revoked-later}.der` for the short leaf, `short-stale.der` (issued BEFORE the token), `revoked-before.der` for leaf-qsign (revoked 2026-06-01; `revoked-later` is 2027-01-01), `tsa-revoked-{before,later}.der`, and `intermediate-good-past.der` (the root's answer about the intermediate, issued after the tokens). Revocation dates 2026-06-01 are before every timestamp, 2027-01-01 after. The `past-*` cases of `oracle-cases.json` have goldens `<fixture>.dss-<case id>.json`.

// CRL validation and revocation candidate selection (ticket 09), seam 1:
// Validator with a fake revocation source serving the OpenSSL-made CRL and
// OCSP fixtures (fixtures/tier1/sources/), and with data embedded in the
// signature.
//
// The signature is a B-B signature by leaf-qsign (issued by the intermediate
// CA, under the root). With the default policy the leaf AND the intermediate
// need revocation data; by default the root vouches for the intermediate with
// a CRL.
import 'dart:typed_data';

import 'package:ades/ades.dart';
import 'package:test/test.dart';

import 'support/crl_sources.dart';
import 'support/tier1.dart';

final _validationTime = DateTime.utc(2027, 6, 1);

Future<ValidationReport> _validate(
  RevocationSource? source, {
  Uint8List? signature,
  DateTime? at,
  ValidationPolicy policy = const ValidationPolicy(),
}) =>
    Validator(
      trustAnchors: [TrustAnchor.fromDer(tier1('pki/rsa2048/root.der'))],
      revocationSource: source,
    ).validate(
      signature ?? tier1('signatures/positive/rsa2048-qsign.p7m'),
      policy: policy,
      validationTime: at ?? _validationTime,
    );

List<ValidationMessage> _xcv(ValidationReport r) => r.detailed.signatures.single
    .result(BuildingBlock.x509CertificateValidation)!
    .messages;

void _expectPassed(ValidationReport r) =>
    expect(r.simple.signatures.single.indication, Indication.totalPassed);

void _expectNoAcceptable(ValidationReport r, String because) {
  final s = r.simple.signatures.single;
  expect(s.indication, Indication.indeterminate);
  expect(s.subIndication, SubIndication.certificateChainGeneralFailure);
  expect(
    _xcv(r).where((m) => m.code == MessageCode.revocationNotAcceptable),
    contains(
      predicate<ValidationMessage>((m) => m.text.contains(because), because),
    ),
  );
}

void main() {
  group('a CRL', () {
    test('that lists nothing makes the certificate pass', () async {
      _expectPassed(
        await _validate(revocationSource(leaf: [crl('qsign-good-late')])),
      );
    });

    test('is enough for the whole path, with no OCSP at all', () async {
      _expectPassed(await _validate(revocationSource(leaf: [crl('good')])));
    });

    test(
      'that lists the certificate before the time: REVOKED_NO_POE',
      () async {
        final s = (await _validate(
          revocationSource(leaf: [crl('qsign-revoked')]),
        )).simple.signatures.single;
        expect(s.indication, Indication.indeterminate);
        expect(s.subIndication, SubIndication.revokedNoPoe);
      },
    );

    test('that lists the certificate only after the time: passes', () async {
      _expectPassed(
        await _validate(
          revocationSource(leaf: [crl('qsign-revoked-later')]),
          at: DateTime.utc(2026, 12, 31),
        ),
      );
    });

    test('that lists the intermediate CA: REVOKED_CA_NO_POE', () async {
      final s = (await _validate(
        revocationSource(
          leaf: [crl('good')],
          intermediate: [crl('root-revoked')],
        ),
      )).simple.signatures.single;
      expect(s.indication, Indication.indeterminate);
      expect(s.subIndication, SubIndication.revokedCaNoPoe);
    });

    test('whose nextUpdate has passed still counts (DSS default)', () async {
      _expectPassed(
        await _validate(revocationSource(leaf: [crl('qsign-expired')])),
      );
    });
  });

  group('CRLs that are rejected, with a reason', () {
    test('one from another issuer', () async {
      _expectNoAcceptable(
        await _validate(revocationSource(leaf: [crl('wrong-issuer')])),
        'not issued by the certificate',
      );
    });

    test('a forged one', () async {
      _expectNoAcceptable(
        await _validate(
          revocationSource(
            leaf: [RevocationData(RevocationKind.crl, forgedCrl('good'))],
          ),
        ),
        'signature does not verify',
      );
    });

    for (final (name, because) in [
      ('scope-ca', 'CA certificates only'),
      ('scope-indirect', 'indirect CRL'),
      ('scope-reasons', 'some revocation reasons'),
      ('scope-delta', 'delta CRL'),
      ('scope-partition', 'partition'),
    ]) {
      test('$name does not cover the certificate', () async {
        _expectNoAcceptable(
          await _validate(revocationSource(leaf: [crl(name)])),
          because,
        );
      });
    }

    test('one for user certificates, offered for a CA', () async {
      _expectNoAcceptable(
        await _validate(
          revocationSource(
            leaf: [crl('good')],
            intermediate: [crl('root-scope-user')],
          ),
        ),
        'user certificates only',
      );
    });

    test('one for user certificates covers a user certificate', () async {
      _expectPassed(
        await _validate(revocationSource(leaf: [crl('scope-user')])),
      );
    });

    test('bytes that are not a CRL', () async {
      _expectNoAcceptable(
        await _validate(
          revocationSource(
            leaf: [
              RevocationData(RevocationKind.crl, Uint8List.fromList([1, 2, 3])),
            ],
          ),
        ),
        'malformed CRL',
      );
    });

    test('a damaged CRL never throws, wherever it is damaged', () async {
      final good = tier1('sources/rsa2048-crl-good.crl');
      for (var i = 0; i < good.length; i += 7) {
        final damaged = Uint8List.fromList(good)..[i] ^= 0x55;
        final r = await _validate(
          revocationSource(leaf: [RevocationData(RevocationKind.crl, damaged)]),
        );
        expect(r.simple.signatures, hasLength(1), reason: 'byte $i');
      }
    });
  });

  group('selection between competing candidates', () {
    test('an OCSP response is preferred to a CRL, however recent', () async {
      // ocsp good-late says good; the CRL, issued later, says revoked.
      _expectPassed(
        await _validate(
          revocationSource(
            leaf: [crl('qsign-revoked-later'), ocsp('good-late')],
          ),
        ),
      );
    });

    test('between CRLs the latest decides, whatever the order', () async {
      // good (2024, lists nothing) vs revoked-later (2026-12-07, revoked 2027-01-01).
      for (final leaf in [
        [crl('good'), crl('qsign-revoked-later')],
        [crl('qsign-revoked-later'), crl('good')],
      ]) {
        final r = await _validate(revocationSource(leaf: leaf));
        expect(
          r.simple.signatures.single.subIndication,
          SubIndication.revokedNoPoe,
        );
      }
    });

    test('a stale OCSP response is still preferred to a fresh CRL', () async {
      // As DSS does: the OCSP response is chosen, then found not fresh.
      final r = await _validate(
        revocationSource(
          leaf: [ocsp('good-late'), crl('qsign-good-latest')],
          intermediate: [crl('root-good-latest')],
        ),
        at: DateTime.utc(2026, 12, 8, 20),
        policy: const ValidationPolicy(maxFreshness: Duration(days: 1)),
      );
      expect(r.simple.signatures.single.subIndication, SubIndication.tryLater);
    });

    test(
      'a candidate that cannot be used never wins, however recent',
      () async {
        // The CRL of the other CA is the newest but is not about this issuer.
        _expectPassed(
          await _validate(
            revocationSource(
              leaf: [crl('wrong-issuer'), crl('qsign-good-late')],
            ),
          ),
        );
      },
    );

    test(
      'the report says for every candidate if it was used and why not',
      () async {
        final r = await _validate(
          revocationSource(
            leaf: [crl('good'), crl('wrong-issuer'), ocsp('good-late')],
          ),
        );
        final texts = [
          for (final m in _xcv(r))
            if (m.code == MessageCode.revocationDataUsed ||
                m.code == MessageCode.revocationDataRejected)
              m.text,
        ];
        expect(
          texts,
          containsAll([
            predicate<String>(
              (t) => t.contains('OCSP response') && t.contains('was used'),
              'OCSP used',
            ),
            predicate<String>(
              (t) => t.contains('(CRL,') && t.contains('preferred to a CRL'),
              'CRL not used because an OCSP response exists',
            ),
            predicate<String>(
              (t) => t.contains('was not used: it was not issued by'),
              'wrong issuer CRL rejected',
            ),
          ]),
        );
      },
    );
  });

  group('embedded revocation data', () {
    final signature = tier1('signatures/positive/rsa2048-qsign.p7m');

    test('a CRL in the crls field is used when no source is given', () async {
      final embedded = splice(
        signature,
        crlsField: [
          tier1('sources/rsa2048-crl-good.crl'),
          tier1('sources/rsa2048-crl-root-good.crl'),
        ],
      );
      _expectPassed(await _validate(null, signature: embedded));
    });

    test('an OCSP response in the crls field is used', () async {
      final embedded = splice(
        signature,
        crlsField: [
          otherOcsp(tier1('sources/rsa2048-ocsp-good-late.der')),
          otherOcsp(tier1('sources/rsa2048-ocsp-intermediate-good.der')),
        ],
      );
      _expectPassed(await _validate(null, signature: embedded));
    });

    test('a revocation-values attribute is used', () async {
      final embedded = splice(
        signature,
        unsignedAttribute: revocationValues(
          crls: [tier1('sources/rsa2048-crl-root-good.crl')],
          ocspResponses: [tier1('sources/rsa2048-ocsp-good-late.der')],
        ),
      );
      final r = await _validate(null, signature: embedded);
      _expectPassed(r);
      expect(_xcv(r).map((m) => m.text), contains(contains('embedded')));
    });

    test(
      'embedded data is not used for a certificate it does not cover',
      () async {
        // Only the intermediate's CRL is embedded: the leaf has nothing.
        final embedded = splice(
          signature,
          crlsField: [tier1('sources/rsa2048-crl-root-good.crl')],
        );
        final s = (await _validate(
          null,
          signature: embedded,
        )).simple.signatures.single;
        expect(s.subIndication, SubIndication.certificateChainGeneralFailure);
      },
    );

    test('embedded and sourced candidates are all collected', () async {
      final embedded = splice(
        signature,
        crlsField: [tier1('sources/rsa2048-crl-qsign-revoked.crl')],
      );
      final r = await _validate(
        revocationSource(leaf: [crl('qsign-good-late')]),
        signature: embedded,
      );
      // The later of the two decides (both issued 2026-12-07T17:00Z: a tie
      // keeps the first, the embedded one): revoked.
      expect(
        r.simple.signatures.single.subIndication,
        SubIndication.revokedNoPoe,
      );
      final texts = _xcv(r).map((m) => m.text).join('\n');
      expect(texts, contains('embedded'));
      expect(texts, contains('from a source'));
    });

    test('a forged embedded CRL is rejected with a reason', () async {
      final embedded = splice(
        signature,
        crlsField: [
          forgedCrl('qsign-good-late'),
          tier1('sources/rsa2048-crl-root-good.crl'),
        ],
      );
      _expectNoAcceptable(
        await _validate(null, signature: embedded),
        'signature does not verify',
      );
    });
  });

  test('with no source and nothing embedded, nothing is available', () async {
    final s = (await _validate(null)).simple.signatures.single;
    expect(s.subIndication, SubIndication.certificateChainGeneralFailure);
  });
}

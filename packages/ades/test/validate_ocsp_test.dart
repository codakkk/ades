// OCSP validation (ticket 08), seam 1: Validator with a fake revocation
// source serving the OpenSSL-made OCSP fixtures (fixtures/tier1/sources/).
//
// The signature is a B-B signature by leaf-qsign (issued by the intermediate
// CA, under the root). With the default policy every certificate of the path
// but the root needs revocation data, so each case offers an answer for the
// leaf and for the intermediate (which only the root can vouch for).
import 'dart:typed_data';

import 'package:ades/ades.dart';
import 'package:test/test.dart';

import 'support/ocsp_sources.dart';
import 'support/tier1.dart';

final _validationTime = DateTime.utc(2027, 6, 1);

Future<ValidationReport> _validate(
  RevocationSource? source, {
  ValidationPolicy policy = const ValidationPolicy(),
  DateTime? at,
}) =>
    Validator(
      trustAnchors: [TrustAnchor.fromDer(tier1('pki/rsa2048/root.der'))],
      revocationSource: source,
    ).validate(
      tier1('signatures/positive/rsa2048-qsign.p7m'),
      policy: policy,
      validationTime: at ?? _validationTime,
    );

SignatureDetailedReport _detail(ValidationReport r) =>
    r.detailed.signatures.single;

List<ValidationMessage> _xcv(ValidationReport r) =>
    _detail(r).result(BuildingBlock.x509CertificateValidation)!.messages;

void _expectGeneralFailure(ValidationReport r, {String? because}) {
  final s = r.simple.signatures.single;
  expect(s.indication, Indication.indeterminate);
  expect(s.subIndication, SubIndication.certificateChainGeneralFailure);
  if (because != null) {
    expect(
      _xcv(r).where((m) => m.code == MessageCode.revocationNotAcceptable),
      contains(
        predicate<ValidationMessage>((m) => m.text.contains(because), because),
      ),
    );
  }
}

void main() {
  group('a good OCSP response', () {
    test(
      'from a delegated responder with ocsp-nocheck makes it pass',
      () async {
        final r = await _validate(ocspSource(leaf: ['good-late']));
        expect(r.simple.signatures.single.indication, Indication.totalPassed);
      },
    );

    test('from the issuing CA itself makes it pass', () async {
      final r = await _validate(ocspSource(leaf: ['ca-signed']));
      expect(r.simple.signatures.single.indication, Indication.totalPassed);
    });

    test('is not enough while the intermediate CA has none', () async {
      final r = await _validate(
        ocspSource(leaf: ['good-late'], intermediate: []),
      );
      _expectGeneralFailure(r);
    });

    test('without a revocation source nothing is available', () async {
      _expectGeneralFailure(await _validate(null));
    });

    test(
      'an expired nextUpdate does not stop it (DSS default policy)',
      () async {
        final r = await _validate(ocspSource(leaf: ['stale']));
        expect(r.simple.signatures.single.indication, Indication.totalPassed);
      },
    );
  });

  group('responses that are rejected, with a reason', () {
    test('a responder that is not authorized', () async {
      final r = await _validate(ocspSource(leaf: ['wrong-responder']));
      _expectGeneralFailure(r, because: 'neither the issuer');
    });

    test('a forged response', () async {
      final r = await _validate(ocspSource(leaf: [forged('good-late')]));
      _expectGeneralFailure(r, because: 'signature does not verify');
    });

    test('an answer about another certificate', () async {
      final r = await _validate(ocspSource(leaf: ['revoked']));
      _expectGeneralFailure(r, because: 'does not answer for this certificate');
    });

    test('a responder that does not know the certificate', () async {
      final r = await _validate(ocspSource(leaf: ['unknown']));
      _expectGeneralFailure(r, because: 'does not know');
    });

    test('bytes that are not an OCSP response', () async {
      final r = await _validate(
        ocspSource(
          leaf: [
            Uint8List.fromList([1, 2, 3]),
          ],
        ),
      );
      _expectGeneralFailure(r, because: 'malformed OCSPResponse');
    });

    test('a damaged response never throws, wherever it is damaged', () async {
      final good = tier1('sources/rsa2048-ocsp-good-late.der');
      for (var i = 0; i < good.length; i += 13) {
        final damaged = Uint8List.fromList(good)..[i] ^= 0x55;
        final r = await _validate(ocspSource(leaf: [damaged]));
        // Either the damage is harmless (it hit a byte nobody signs) or the
        // response is rejected; the verdict is never an error.
        expect(r.simple.signatures, hasLength(1), reason: 'byte $i');
      }
    });

    test('a source that fails counts as no data', () async {
      final r = await _validate(_Failing());
      _expectGeneralFailure(r);
    });
  });

  group('the status in the response', () {
    test('revoked before the validation time: REVOKED_NO_POE', () async {
      final r = await _validate(ocspSource(leaf: ['revoked-later']));
      final s = r.simple.signatures.single;
      expect(s.indication, Indication.indeterminate);
      expect(s.subIndication, SubIndication.revokedNoPoe);
      expect(
        _xcv(r).map((m) => m.code),
        contains(MessageCode.certificateRevoked),
      );
    });

    test('revoked after the validation time: still good then', () async {
      final r = await _validate(
        ocspSource(leaf: ['revoked-later']),
        at: DateTime.utc(2026, 12, 10),
      );
      expect(r.simple.signatures.single.indication, Indication.totalPassed);
    });
  });

  group('a delegated responder without id-pkix-ocsp-nocheck', () {
    test('is refused while its own status is not shown', () async {
      final r = await _validate(ocspSource(leaf: ['checked-responder']));
      _expectGeneralFailure(r, because: 'no id-pkix-ocsp-nocheck');
    });

    test('is accepted once its issuer says it is good', () async {
      final r = await _validate(
        ocspSource(
          leaf: ['checked-responder'],
          responder: ['checked-responder-good'],
        ),
      );
      expect(r.simple.signatures.single.indication, Indication.totalPassed);
    });

    test('is refused when revoked before it signed', () async {
      final r = await _validate(
        ocspSource(
          leaf: ['checked-responder'],
          responder: ['checked-responder-revoked'],
        ),
      );
      _expectGeneralFailure(r, because: 'no id-pkix-ocsp-nocheck');
    });

    test('is accepted when revoked only after it signed', () async {
      final r = await _validate(
        ocspSource(
          leaf: ['checked-responder'],
          responder: ['checked-responder-revoked-later'],
        ),
      );
      expect(r.simple.signatures.single.indication, Indication.totalPassed);
    });
  });
}

final class _Failing implements RevocationSource {
  @override
  Future<List<RevocationData>> fetch(RevocationRequest request) async =>
      throw StateError('network down');
}

// Past validation (ticket 10), seam 1: Validator with a fake revocation source
// serving the OpenSSL-made OCSP fixtures. Validation time is 2027-06-01.
//
// - rsa2048-qsign-bt.p7m: leaf valid until 2049, timestamped 2026-12-07.
// - rsa2048-qsign-short-bt.p7m: leaf expired on 2026-12-31 (so expired now),
//   timestamped 2026-12-07 (see packages/ades_soft/tool/generate_past_fixtures.dart).
// Revocation dates: 2026-06-01 is before both timestamps, 2027-01-01 after.
// Every case here is also a DSS 6.5.1 golden (`past-*` in oracle-cases.json).
import 'package:ades/ades.dart';
import 'package:test/test.dart';

import 'support/fake_sources.dart';
import 'support/ocsp_sources.dart';
import 'support/tier1.dart';

final _validationTime = DateTime.utc(2027, 6, 1);

Future<ValidationReport> _validate(
  String signature,
  RevocationSource? source, {
  ValidationPolicy policy = const ValidationPolicy(),
}) =>
    Validator(
      trustAnchors: [TrustAnchor.fromDer(tier1('pki/rsa2048/root.der'))],
      revocationSource: source,
    ).validate(
      tier1('signatures/ours/$signature'),
      policy: policy,
      validationTime: _validationTime,
    );

// The root's answer about the intermediate CA must also be newer than the
// timestamp (the default one, intermediate-good, is older).
FakeRevocationSource _shortSource(
  List<Object> leaf, {
  List<Object> tsa = const ['tsa-good-late'],
}) =>
    ocspSource(short: leaf, intermediate: ['intermediate-good-past'], tsa: tsa);

const _bt = 'rsa2048-qsign-bt.p7m';
const _short = 'rsa2048-qsign-short-bt.p7m';

(Indication, SubIndication?) _verdict(ValidationReport r) {
  final s = r.simple.signatures.single;
  return (s.indication, s.subIndication);
}

const _passed = (Indication.totalPassed, null);

List<ValidationMessage> _xcv(ValidationReport r) => r.detailed.signatures.single
    .result(BuildingBlock.x509CertificateValidation)!
    .messages;

void main() {
  group('expired at validation time, valid at the best-signature-time', () {
    test(
      'data issued after the timestamp: passes, past validation says so',
      () async {
        final r = await _validate(_short, _shortSource(['short-good']));
        expect(_verdict(r), _passed);
        final s = r.simple.signatures.single;
        expect(s.bestSignatureTime, DateTime.utc(2026, 12, 7, 17, 35, 57));
        expect(s.level, SignatureLevel.t);
      },
    );

    test('revoked after the best-signature-time: passes', () async {
      final r = await _validate(_short, _shortSource(['short-revoked-later']));
      expect(_verdict(r), _passed);
    });

    test(
      'revoked before the best-signature-time: fails, with date and reason',
      () async {
        final r = await _validate(
          _short,
          _shortSource(['short-revoked-before']),
        );
        expect(_verdict(r), (
          Indication.indeterminate,
          SubIndication.revokedNoPoe,
        ));
        final m = _xcv(
          r,
        ).singleWhere((m) => m.code == MessageCode.certificateRevoked);
        expect(m.text, contains('2026-06-01T12:00:00.000Z'));
        expect(m.text, contains('reason 1'));
      },
    );
  });

  group('revoked leaf, still unexpired', () {
    test(
      'revoked after the best-signature-time: passes (DSS golden)',
      () async {
        final r = await _validate(_bt, ocspSource(leaf: ['revoked-later']));
        expect(_verdict(r), _passed);
      },
    );

    test('revoked before the best-signature-time: fails', () async {
      final r = await _validate(_bt, ocspSource(leaf: ['revoked-before']));
      expect(_verdict(r), (
        Indication.indeterminate,
        SubIndication.revokedNoPoe,
      ));
    });
  });

  group('TSA certificate revocation', () {
    for (final name in ['tsa-revoked-before', 'tsa-revoked-later']) {
      test(
        '$name: the timestamp is refused, so the leaf proves nothing',
        () async {
          final r = await _validate(
            _short,
            _shortSource(['short-good'], tsa: [name]),
          );
          final s = r.simple.signatures.single;
          expect(s.timestamps.single.indication, Indication.indeterminate);
          expect(s.bestSignatureTime, _validationTime);
          expect(_verdict(r), (
            Indication.indeterminate,
            SubIndication.outOfBoundsNotRevoked,
          ));
        },
      );
    }
  });

  group('revocation data that is not usable', () {
    test('stale data: INDETERMINATE / TRY_LATER', () async {
      final r = await _validate(
        _short,
        _shortSource(['short-good']),
        policy: const ValidationPolicy(maxFreshness: Duration(days: 1)),
      );
      expect(_verdict(r), (Indication.indeterminate, SubIndication.tryLater));
    });

    test(
      'none at all: INDETERMINATE / CERTIFICATE_CHAIN_GENERAL_FAILURE',
      () async {
        final r = await _validate(_short, null);
        expect(_verdict(r), (
          Indication.indeterminate,
          SubIndication.certificateChainGeneralFailure,
        ));
      },
    );
  });
}

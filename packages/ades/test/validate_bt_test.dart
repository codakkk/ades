// CAdES-B-T validation (ticket 07): the timestamp token is validated as its
// own unit, the best-signature-time comes from valid signature timestamps.
//
// Fixtures: fixtures/tier1/signatures/ours/rsa2048-qsign-bt*.p7m, our
// signature with an OpenSSL TSA token. The token's genTime is the time the
// fixture was generated: update _genTime below when regenerating them with
// packages/ades_soft/tool/generate_bt_fixtures.dart (see
// `openssl ts -reply -in fixtures/tier1/sources/rsa2048-bt.tsr -text`).
import 'dart:convert';

import 'package:ades/ades.dart';
import 'package:test/test.dart';

import 'support/tier1.dart';

final _genTime = DateTime.utc(2026, 12, 7, 16, 42, 58);
final _validationTime = DateTime.utc(2027, 6, 1);
const _noRevocation = ValidationPolicy(
  revocationDataAvailable: ConstraintLevel.ignore,
);

Validator _validator({String anchor = 'pki/rsa2048/root.der'}) =>
    Validator(trustAnchors: [TrustAnchor.fromDer(tier1(anchor))]);

void main() {
  test(
    'B-T: the report states the level and the best-signature-time',
    () async {
      final report = await _validator().validate(
        tier1('signatures/ours/rsa2048-qsign-bt.p7m'),
        policy: _noRevocation,
        validationTime: _validationTime,
      );
      final s = report.simple.signatures.single;
      expect(s.indication, Indication.totalPassed);
      expect(s.level, SignatureLevel.t);
      expect(s.bestSignatureTime, _genTime);
      // The claimed signing time is still reported, and is not the proof.
      expect(s.signingTime, DateTime.utc(2026, 6, 1, 12));
      expect(s.timestamps.single.indication, Indication.totalPassed);
      expect(s.timestamps.single.producedAt, _genTime);

      final d = report.detailed.signatures.single;
      expect(d.bestSignatureTime, _genTime);
      expect(d.bestSignatureTimeSource, s.timestamps.single.id);
      final t = d.timestamps.single;
      expect(t.id, s.timestamps.single.id);
      expect(t.indication, Indication.totalPassed);
      for (final b in [
        BuildingBlock.formatChecking,
        BuildingBlock.identificationOfSigningCertificate,
        BuildingBlock.x509CertificateValidation,
        BuildingBlock.cryptographicVerification,
        BuildingBlock.signatureAcceptanceValidation,
      ]) {
        expect(t.result(b)!.indication, BlockIndication.passed, reason: '$b');
      }
    },
  );

  test(
    'a signature without a timestamp is B-B, proven to exist only now',
    () async {
      final report = await _validator().validate(
        tier1('signatures/ours/rsa2048-qsign.p7m'),
        policy: _noRevocation,
        validationTime: _validationTime,
      );
      final s = report.simple.signatures.single;
      expect(s.level, SignatureLevel.b);
      expect(s.bestSignatureTime, _validationTime);
      expect(s.timestamps, isEmpty);
    },
  );

  test(
    'a forged timestamp gives no proof of existence and is reported',
    () async {
      final report = await _validator().validate(
        tier1('signatures/ours/rsa2048-qsign-bt-forged.p7m'),
        policy: _noRevocation,
        validationTime: _validationTime,
      );
      final s = report.simple.signatures.single;
      expect(s.level, SignatureLevel.b);
      expect(s.bestSignatureTime, _validationTime);
      final t = s.timestamps.single;
      expect(t.indication, Indication.totalFailed);
      expect(t.subIndication, SubIndication.sigCryptoFailure);
      final detailed = report.detailed.signatures.single.timestamps.single;
      expect(
        detailed
            .result(BuildingBlock.cryptographicVerification)!
            .messages
            .map((m) => m.code),
        contains(MessageCode.signatureInvalid),
      );
      // The signature itself does not depend on its timestamp.
      expect(s.indication, Indication.totalPassed);
    },
  );

  test(
    'a timestamp from an untrusted TSA is not a proof of existence',
    () async {
      final report = await _validator(anchor: 'pki/untrusted-rsa2048/root.der')
          .validate(
            tier1('signatures/ours/rsa2048-qsign-bt.p7m'),
            policy: _noRevocation,
            validationTime: _validationTime,
          );
      final s = report.simple.signatures.single;
      expect(s.bestSignatureTime, _validationTime);
      expect(s.level, SignatureLevel.b);
      expect(s.timestamps.single.indication, Indication.indeterminate);
      expect(
        s.timestamps.single.subIndication,
        SubIndication.noCertificateChainFound,
      );
    },
  );

  test(
    'with revocation required and none collected the TSA is indeterminate',
    () async {
      final report = await _validator().validate(
        tier1('signatures/ours/rsa2048-qsign-bt.p7m'),
        validationTime: _validationTime,
      );
      final s = report.simple.signatures.single;
      expect(s.timestamps.single.indication, Indication.indeterminate);
      expect(s.bestSignatureTime, _validationTime);
    },
  );

  test(
    'diagnostic data includes the timestamp and decides from JSON',
    () async {
      final data = await _validator().collect(
        tier1('signatures/ours/rsa2048-qsign-bt.p7m'),
      );
      final text = jsonEncode(data.toJson());
      final back = DiagnosticData.fromJson(
        jsonDecode(text) as Map<String, Object?>,
      );
      expect(jsonEncode(back.toJson()), text);
      final t = back.signatures.single.timestamps.single;
      expect(t.genTime, _genTime);
      expect(t.imprintMatches, isTrue);
      expect(t.signatureCheck, SignatureCheckStatus.verified);
      final a = Validator.decide(
        data,
        policy: _noRevocation,
        validationTime: _validationTime,
      );
      final b = Validator.decide(
        back,
        policy: _noRevocation,
        validationTime: _validationTime,
      );
      expect(jsonEncode(b.toJson()), jsonEncode(a.toJson()));
      expect(b.simple.signatures.single.bestSignatureTime, _genTime);
    },
  );

  test(
    'the report JSON carries level, best-signature-time and timestamps',
    () async {
      final report = await _validator().validate(
        tier1('signatures/ours/rsa2048-qsign-bt.p7m'),
        policy: _noRevocation,
        validationTime: _validationTime,
      );
      final s = (report.toJson()['simple']! as Map)['signatures'] as List;
      final j = s.single as Map<String, Object?>;
      expect(j['level'], 'B-T');
      expect(j['bestSignatureTime'], '2026-12-07T16:42:58.000Z');
      expect(
        (j['timestamps']! as List).single,
        containsPair('indication', 'TOTAL-PASSED'),
      );
    },
  );
}

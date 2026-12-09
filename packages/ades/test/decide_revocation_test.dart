// Revocation freshness (ticket 08), seam 2: decide over diagnostic data.
// The facts are collected once from the fixtures; the cases then vary the
// policy, the validation time and, through the JSON, the certificate validity,
// with no parsing or cryptography involved.
import 'dart:convert';

import 'package:ades/ades.dart';
import 'package:test/test.dart';

import 'support/ocsp_sources.dart';
import 'support/tier1.dart';

Future<DiagnosticData> _collect(
  String signature, {
  required List<Object> leaf,
}) => Validator(
  trustAnchors: [TrustAnchor.fromDer(tier1('pki/rsa2048/root.der'))],
  revocationSource: ocspSource(leaf: leaf),
).collect(tier1(signature));

/// The thisUpdate of the answer about the signing certificate.
DateTime _leafThisUpdate(DiagnosticData d) => d.revocations
    .firstWhere(
      (r) => r.certificateId == d.signatures.single.signingCertificateId,
    )
    .thisUpdate!;

(Indication, SubIndication?) _verdict(
  DiagnosticData d, {
  ValidationPolicy policy = const ValidationPolicy(),
  required DateTime at,
}) {
  final s = Validator.decide(
    d,
    policy: policy,
    validationTime: at,
  ).simple.signatures.single;
  return (s.indication, s.subIndication);
}

const _passed = (Indication.totalPassed, null);
const _tryLater = (Indication.indeterminate, SubIndication.tryLater);

void main() {
  group('maxFreshness, measured from the validation time', () {
    late DiagnosticData data;
    late DateTime issued;
    setUpAll(() async {
      data = await _collect(
        'signatures/positive/rsa2048-qsign.p7m',
        leaf: ['good-late'],
      );
      issued = _leafThisUpdate(data);
    });
    const oneDay = ValidationPolicy(maxFreshness: Duration(days: 1));

    test('not set: data of any age is accepted', () {
      expect(_verdict(data, at: DateTime.utc(2030)), _passed);
    });

    test('data exactly maxFreshness old is fresh', () {
      expect(
        _verdict(data, policy: oneDay, at: issued.add(const Duration(days: 1))),
        _passed,
      );
    });

    test('older data is stale: TRY_LATER', () {
      expect(
        _verdict(
          data,
          policy: oneDay,
          at: issued.add(const Duration(days: 1, seconds: 1)),
        ),
        _tryLater,
      );
    });

    test('clock skew widens the window', () {
      final at = issued.add(const Duration(days: 1, hours: 1));
      expect(_verdict(data, policy: oneDay, at: at), _tryLater);
      expect(
        _verdict(
          data,
          policy: ValidationPolicy(
            maxFreshness: const Duration(days: 1),
            clockSkew: const Duration(hours: 2),
          ),
          at: at,
        ),
        _passed,
      );
    });

    test('the report says which data is stale and by what limit', () {
      final r = Validator.decide(
        data,
        policy: oneDay,
        validationTime: issued.add(const Duration(days: 2)),
      );
      final m = r.detailed.signatures.single
          .result(BuildingBlock.x509CertificateValidation)!
          .messages
          .where((m) => m.code == MessageCode.revocationNotFresh);
      expect(m, isNotEmpty);
      expect(m.first.text, contains('86400 s'));
    });
  });

  group('against the best-signature-time (B-T, leaf expired since)', () {
    // The leaf is valid at the timestamp but not at the validation time, so
    // XCV is judged again at the best-signature-time, where only revocation
    // data issued after it proves anything.
    final validationTime = DateTime.utc(2027, 6, 1);

    Future<DiagnosticData> collect(List<Object> leaf) async {
      final d = await _collect(
        'signatures/ours/rsa2048-qsign-bt.p7m',
        leaf: leaf,
      );
      final json = jsonDecode(jsonEncode(d.toJson())) as Map<String, dynamic>;
      final id = d.signatures.single.signingCertificateId;
      for (final c in json['certificates'] as List) {
        if ((c as Map)['id'] == id) {
          c['notAfter'] = DateTime.utc(2027).toIso8601String();
        }
      }
      return DiagnosticData.fromJson(json);
    }

    test('data issued after it: the signature passes', () async {
      final d = await collect(['good-late']);
      expect(_verdict(d, at: validationTime), _passed);
    });

    test('without the timestamp the expired leaf cannot pass', () async {
      final d = await _collect(
        'signatures/positive/rsa2048-qsign.p7m',
        leaf: ['good-late'],
      );
      final json = jsonDecode(jsonEncode(d.toJson())) as Map<String, dynamic>;
      for (final c in json['certificates'] as List) {
        if ((c as Map)['id'] == d.signatures.single.signingCertificateId) {
          c['notAfter'] = DateTime.utc(2027).toIso8601String();
        }
      }
      expect(_verdict(DiagnosticData.fromJson(json), at: validationTime), (
        Indication.indeterminate,
        SubIndication.outOfBoundsNotRevoked,
      ));
    });

    group('data issued before it', () {
      late DiagnosticData data;
      late Duration gap;
      setUpAll(() async {
        data = await collect(['good']);
        final best = Validator.decide(
          data,
          validationTime: validationTime,
        ).simple.signatures.single.bestSignatureTime!;
        gap = best.difference(_leafThisUpdate(data));
      });

      test('is not fresh enough: TRY_LATER', () {
        expect(gap, greaterThan(Duration.zero));
        expect(_verdict(data, at: validationTime), _tryLater);
      });

      test('is fresh enough within the clock skew', () {
        expect(
          _verdict(
            data,
            policy: ValidationPolicy(clockSkew: gap),
            at: validationTime,
          ),
          _passed,
        );
        expect(
          _verdict(
            data,
            policy: ValidationPolicy(
              clockSkew: gap - const Duration(seconds: 1),
            ),
            at: validationTime,
          ),
          _tryLater,
        );
      });

      test('maxFreshness counts from the validation time, as in DSS', () {
        // The data is far older than gap at the validation time, and the
        // first judgement (at the validation time) already says TRY_LATER.
        expect(
          _verdict(
            data,
            policy: ValidationPolicy(maxFreshness: gap),
            at: validationTime,
          ),
          _tryLater,
        );
      });
    });
  });
}

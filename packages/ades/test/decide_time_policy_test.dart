// Ticket 15, seam 2: decide over collected facts, varying only the policy
// levels of the with-time constraints.
import 'dart:convert';

import 'package:ades/ades.dart';
import 'package:test/test.dart';

import 'support/crl_sources.dart' as crls;
import 'support/ocsp_sources.dart';
import 'support/tier1.dart';

final _validationTime = DateTime.utc(2027, 6, 1);

Future<DiagnosticData> _collect(String signature, RevocationSource source) =>
    Validator(
      trustAnchors: [TrustAnchor.fromDer(tier1('pki/rsa2048/root.der'))],
      revocationSource: source,
    ).collect(tier1(signature));

DiagnosticData _doctor(
  DiagnosticData d,
  void Function(Map<String, dynamic> json) change,
) {
  final json = jsonDecode(jsonEncode(d.toJson())) as Map<String, dynamic>;
  change(json);
  return DiagnosticData.fromJson(json);
}

(Indication, SubIndication?) _verdict(
  DiagnosticData d,
  ValidationPolicy policy, {
  DateTime? at,
}) {
  final s = Validator.decide(
    d,
    policy: policy,
    validationTime: at ?? _validationTime,
  ).simple.signatures.single;
  return (s.indication, s.subIndication);
}

const _passed = (Indication.totalPassed, null);

void main() {
  const short = 'signatures/ours/rsa2048-qsign-short-bt.p7m';

  group('revocation status levels', () {
    late DiagnosticData data;
    setUpAll(
      () async => data = await _collect(
        'signatures/ours/rsa2048-qsign-bt.p7m',
        ocspSource(leaf: ['revoked-before']),
      ),
    );

    test('default: revoked before the validation time fails', () {
      expect(_verdict(data, const ValidationPolicy()), (
        Indication.indeterminate,
        SubIndication.revokedNoPoe,
      ));
    });

    test('notRevoked ignore: the revocation is not judged', () {
      expect(
        _verdict(
          data,
          const ValidationPolicy(notRevoked: ConstraintLevel.ignore),
        ),
        _passed,
      );
    });

    test('notRevoked warn: reported, not fatal', () {
      final r = Validator.decide(
        data,
        policy: const ValidationPolicy(notRevoked: ConstraintLevel.warn),
        validationTime: _validationTime,
      );
      expect(r.simple.signatures.single.indication, Indication.totalPassed);
      final m = r.detailed.signatures.single
          .result(BuildingBlock.x509CertificateValidation)!
          .messages
          .singleWhere((m) => m.code == MessageCode.certificateRevoked);
      expect(m.severity, MessageSeverity.warning);
    });
  });

  group('revocation time against the best-signature-time', () {
    // The leaf is expired now and was revoked before the timestamp: only the
    // past process judges it.
    late DiagnosticData data;
    setUpAll(
      () async => data = await _collect(
        short,
        ocspSource(
          short: ['short-revoked-before'],
          intermediate: ['intermediate-good-past'],
        ),
      ),
    );

    test('default: fails', () {
      expect(_verdict(data, const ValidationPolicy()), (
        Indication.indeterminate,
        SubIndication.revokedNoPoe,
      ));
    });

    test('notRevoked does not touch the past process', () {
      expect(
        _verdict(
          data,
          const ValidationPolicy(notRevoked: ConstraintLevel.ignore),
        ).$2,
        SubIndication.revokedNoPoe,
      );
    });

    test('warn: the signature passes', () {
      expect(
        _verdict(
          data,
          const ValidationPolicy(
            revocationTimeAgainstBestSignatureTime: ConstraintLevel.warn,
          ),
        ),
        _passed,
      );
    });
  });

  group('best-signature-time before the signing certificate expiry', () {
    late DiagnosticData data;
    setUpAll(() async {
      final d = await _collect(
        short,
        ocspSource(
          short: ['short-good'],
          intermediate: ['intermediate-good-past'],
        ),
      );
      final best = Validator.decide(
        d,
        validationTime: _validationTime,
      ).simple.signatures.single.bestSignatureTime!;
      // Expired one second before the timestamp.
      data = _doctor(d, (json) {
        for (final c in json['certificates'] as List) {
          if ((c as Map)['id'] == d.signatures.single.signingCertificateId) {
            c['notAfter'] = best
                .subtract(const Duration(seconds: 1))
                .toIso8601String();
          }
        }
      });
    });

    test('default: expired before the timestamp, no proof of existence', () {
      expect(
        _verdict(
          data,
          const ValidationPolicy(
            signingTimeInCertRange: ConstraintLevel.ignore,
          ),
        ).$1,
        Indication.indeterminate,
      );
    });

    test('ignore: the timestamp time may be after the expiry', () {
      expect(
        _verdict(
          data,
          const ValidationPolicy(
            signingTimeInCertRange: ConstraintLevel.ignore,
            bestSignatureTimeBeforeExpiration: ConstraintLevel.ignore,
          ),
        ),
        _passed,
      );
    });
  });

  group('timestamp delay', () {
    late DiagnosticData data;
    late Duration delay;
    setUpAll(() async {
      data = await _collect(
        'signatures/ours/rsa2048-qsign-bt.p7m',
        ocspSource(leaf: ['good-late']),
      );
      final s = Validator.decide(
        data,
        validationTime: _validationTime,
      ).simple.signatures.single;
      delay = s.bestSignatureTime!.difference(
        data.signatures.single.signingTime!,
      );
    });

    test('default: ignored', () {
      expect(_verdict(data, const ValidationPolicy()), _passed);
    });

    test('fail: the timestamp is later than allowed', () {
      expect(delay, greaterThan(Duration.zero));
      expect(
        _verdict(
          data,
          ValidationPolicy(
            timestampDelay: ConstraintLevel.fail,
            maxTimestampDelay: delay - const Duration(seconds: 1),
          ),
        ),
        (Indication.indeterminate, SubIndication.sigConstraintsFailure),
      );
    });

    test('fail: within the allowed delay', () {
      expect(
        _verdict(
          data,
          ValidationPolicy(
            timestampDelay: ConstraintLevel.fail,
            maxTimestampDelay: delay,
          ),
        ),
        _passed,
      );
    });
  });

  group('revocation issuer not expired', () {
    late DiagnosticData data;
    setUpAll(() async {
      final d = await _collect(
        'signatures/positive/rsa2048-qsign.p7m',
        ocspSource(
          leaf: ['checked-responder'],
          responder: ['checked-responder-good'],
        ),
      );
      final id = d.revocations
          .firstWhere(
            (r) => r.certificateId == d.signatures.single.signingCertificateId,
          )
          .responderCertificateId;
      data = _doctor(d, (json) {
        for (final c in json['certificates'] as List) {
          if ((c as Map)['id'] == id) {
            c['notAfter'] = DateTime.utc(2020).toIso8601String();
          }
        }
      });
    });

    test('default: a responder expired when it signed is refused', () {
      expect(
        _verdict(data, const ValidationPolicy()).$1,
        Indication.indeterminate,
      );
    });

    test('ignore: accepted', () {
      expect(
        _verdict(
          data,
          const ValidationPolicy(
            revocationIssuerNotExpired: ConstraintLevel.ignore,
          ),
        ),
        _passed,
      );
    });
  });

  group('revocation issuer not expired: warn and inform', () {
    late DiagnosticData ocspData;
    late DiagnosticData crlData;
    DiagnosticData expire(
      DiagnosticData d,
      String? Function(DiagnosticData) id,
    ) => _doctor(d, (json) {
      final target = id(d);
      for (final c in json['certificates'] as List) {
        if ((c as Map)['id'] == target) {
          c['notAfter'] = DateTime.utc(2020).toIso8601String();
        }
      }
    });
    setUpAll(() async {
      final o = await _collect(
        'signatures/positive/rsa2048-qsign.p7m',
        ocspSource(
          leaf: ['checked-responder'],
          responder: ['checked-responder-good'],
        ),
      );
      ocspData = expire(
        o,
        (d) => d.revocations
            .firstWhere(
              (r) =>
                  r.certificateId == d.signatures.single.signingCertificateId,
            )
            .responderCertificateId,
      );
      // The root (a trust anchor) signs the CRL of the intermediate CA.
      final c = await _collect(
        'signatures/positive/rsa2048-qsign.p7m',
        crls.revocationSource(leaf: [crls.crl('qsign-good-late')]),
      );
      crlData = expire(
        c,
        (d) => d.revocations
            .firstWhere(
              (r) =>
                  r.kind == RevocationKind.crl &&
                  d.certificates
                      .firstWhere((x) => x.id == r.responderCertificateId)
                      .trustAnchor,
            )
            .responderCertificateId,
      );
    });

    List<ValidationMessage> messages(DiagnosticData d, ConstraintLevel level) =>
        Validator.decide(
              d,
              policy: ValidationPolicy(revocationIssuerNotExpired: level),
              validationTime: _validationTime,
            ).detailed.signatures.single
            .result(BuildingBlock.x509CertificateValidation)!
            .messages
            .where((m) => m.code == MessageCode.revocationIssuerExpired)
            .toList();

    for (final (name, level, severity) in [
      ('warn', ConstraintLevel.warn, MessageSeverity.warning),
      ('inform', ConstraintLevel.inform, MessageSeverity.info),
    ]) {
      test('$name: accepted, with a $severity message (OCSP responder)', () {
        final d = ocspData;
        expect(
          _verdict(d, ValidationPolicy(revocationIssuerNotExpired: level)),
          _passed,
        );
        expect(messages(d, level).map((m) => m.severity), [severity]);
      });
      test('$name: accepted, with a $severity message (CRL issuer)', () {
        expect(messages(crlData, level).map((m) => m.severity), [severity]);
      });
    }

    test('fail: a CRL whose issuer had expired is refused', () {
      expect(
        _verdict(crlData, const ValidationPolicy()).$1,
        Indication.indeterminate,
      );
    });

    test('ignore: no message', () {
      expect(messages(ocspData, ConstraintLevel.ignore), isEmpty);
      expect(messages(crlData, ConstraintLevel.ignore), isEmpty);
    });
  });

  group('algorithm expiry at the proof-of-existence time', () {
    const sha1Rsa = '1.2.840.113549.1.1.5';

    test('judged at the best-signature-time, not at validation time', () async {
      // The leaf is signed with SHA-1 (expired since 2012). With the timestamp
      // placed in 2010 the algorithm was still good at that proof of
      // existence, so the signature passes; at the real timestamp it does not.
      final d = await _collect(
        'signatures/ours/rsa2048-qsign-bt.p7m',
        ocspSource(leaf: ['good-late']),
      );
      DiagnosticData edit(DateTime? genTime) => _doctor(d, (json) {
        for (final c in json['certificates'] as List) {
          (c as Map)['notBefore'] = DateTime.utc(2000).toIso8601String();
          if (c['id'] == d.signatures.single.signingCertificateId) {
            c['signatureAlgorithmOid'] = sha1Rsa;
          }
        }
        if (genTime != null) {
          final sig = (json['signatures'] as List).single as Map;
          for (final t in sig['timestamps'] as List) {
            (t as Map)['genTime'] = genTime.toIso8601String();
          }
        }
      });
      const relaxed = ValidationPolicy(
        signingTimeInCertRange: ConstraintLevel.ignore,
        revocationDataAvailable: ConstraintLevel.ignore,
        notRevoked: ConstraintLevel.ignore,
        revocationTimeAgainstBestSignatureTime: ConstraintLevel.ignore,
      );
      expect(_verdict(edit(null), relaxed).$2, isNotNull);
      expect(_verdict(edit(DateTime.utc(2010)), relaxed), _passed);
    });
  });
}

// Ticket 07, seam 2: decide over diagnostic data JSON with signature
// timestamps. The timestamp is validated as a unit of its own; the
// best-signature-time is the earliest valid one, and it is the time against
// which the signing certificate is judged.
import 'package:ades/ades.dart';
import 'package:test/test.dart';

import 'support/golden_diagnostics.dart';

final _now = DateTime.utc(2026, 11, 9);

const _ignoreRevocation = ValidationPolicy(
  revocationDataAvailable: ConstraintLevel.ignore,
);

Map<String, dynamic> _tsa({List<String>? eku}) => {
  'id': 'C-2',
  'der': 'BQYH',
  'subject': 'CN=Golden TSA',
  'issuer': 'CN=Golden CA',
  'serialNumber': '03',
  'notBefore': '2024-01-01T00:00:00.000Z',
  'notAfter': '2049-12-31T23:59:59.000Z',
  'trustAnchor': false,
  'keyUsage': ['digitalSignature'],
  'basicConstraints': null,
  'extendedKeyUsage': eku,
  'signatureAlgorithmOid': '1.2.840.113549.1.1.11',
  'publicKeyAlgorithm': 'rsa',
  'publicKeySize': 2048,
};

Map<String, dynamic> _timestamp(
  String id,
  String genTime, {
  bool imprintMatches = true,
  String signatureCheck = 'verified',
}) => {
  'id': id,
  'der': 'BQYH',
  'formatFailure': null,
  'genTime': genTime,
  'imprintAlgorithmOid': '2.16.840.1.101.3.4.2.1',
  'imprintMatches': imprintMatches,
  'digestAlgorithmOid': '2.16.840.1.101.3.4.2.1',
  'signatureAlgorithmOid': '1.2.840.113549.1.1.1',
  'signedAttributesDer': true,
  'messageDigestMatches': true,
  'signatureCheck': signatureCheck,
  'signingCertificate': {
    'version': 2,
    'hashAlgorithm': 'sha256',
    'certHash': 'AAEC',
    'issuerSerialMatches': null,
  },
  'signingCertificateId': 'C-2',
  'signingCertificateReferenceMatches': true,
  'certificateChain': ['C-2', 'C-1'],
};

/// The golden signature with the given timestamps and a TSA certificate.
DiagnosticData _data(
  List<Map<String, dynamic>> timestamps, {
  List<String>? eku = const ['1.3.6.1.5.5.7.3.8'],
  void Function(Map<String, dynamic> signer)? editSigner,
}) {
  final m = goldenBase();
  (m['certificates'] as List<Object?>).add(_tsa(eku: eku));
  final sig = (m['signatures'] as List<Object?>).single as Map<String, dynamic>;
  sig['timestamps'] = timestamps;
  editSigner?.call(
    (m['certificates'] as List<Object?>).first as Map<String, dynamic>,
  );
  return DiagnosticData.fromJson(m);
}

ValidationReport _decide(DiagnosticData d, {DateTime? time}) =>
    Validator.decide(
      d,
      policy: _ignoreRevocation,
      validationTime: time ?? _now,
    );

void main() {
  test('a valid timestamp gives B-T and the best-signature-time', () {
    final r = _decide(_data([_timestamp('T-0', '2026-01-02T03:04:05.000Z')]));
    final s = r.simple.signatures.single;
    expect(s.indication, Indication.totalPassed);
    expect(s.level, SignatureLevel.t);
    expect(s.bestSignatureTime, DateTime.utc(2026, 1, 2, 3, 4, 5));
  });

  test('the best-signature-time is the earliest valid timestamp', () {
    final r = _decide(
      _data([
        _timestamp('T-0', '2026-03-01T00:00:00.000Z'),
        _timestamp('T-1', '2026-02-01T00:00:00.000Z'),
        // earlier still, but forged: no proof of existence
        _timestamp(
          'T-2',
          '2026-01-01T00:00:00.000Z',
          signatureCheck: 'invalid',
        ),
      ]),
    );
    final d = r.detailed.signatures.single;
    expect(d.bestSignatureTime, DateTime.utc(2026, 2));
    expect(d.bestSignatureTimeSource, 'T-1');
    expect(d.timestamps.map((t) => t.indication), [
      Indication.totalPassed,
      Indication.totalPassed,
      Indication.totalFailed,
    ]);
  });

  test('a TSA certificate without the timeStamping usage is no proof', () {
    final r = _decide(
      _data(
        [_timestamp('T-0', '2026-01-02T00:00:00.000Z')],
        eku: ['1.3.6.1.5.5.7.3.2'],
      ),
    );
    final t = r.detailed.signatures.single.timestamps.single;
    expect(t.indication, Indication.indeterminate);
    expect(t.subIndication, SubIndication.chainConstraintsFailure);
    expect(
      t
          .result(BuildingBlock.x509CertificateValidation)!
          .messages
          .map((m) => m.code),
      contains(MessageCode.tsaMissingTimeStampingUsage),
    );
    expect(r.simple.signatures.single.bestSignatureTime, isNull);
    expect(r.simple.signatures.single.level, SignatureLevel.b);
  });

  test('a TSA certificate with no extended key usage at all is no proof', () {
    final r = _decide(
      _data([_timestamp('T-0', '2026-01-02T00:00:00.000Z')], eku: null),
    );
    expect(
      r.detailed.signatures.single.timestamps.single.subIndication,
      SubIndication.chainConstraintsFailure,
    );
  });

  test('an imprint that is not the signature hash is a hash failure', () {
    final r = _decide(
      _data([
        _timestamp('T-0', '2026-01-02T00:00:00.000Z', imprintMatches: false),
      ]),
    );
    final t = r.detailed.signatures.single.timestamps.single;
    expect(t.indication, Indication.totalFailed);
    expect(t.subIndication, SubIndication.hashFailure);
    expect(r.simple.signatures.single.bestSignatureTime, isNull);
  });

  test('a token that could not be read is a format failure', () {
    final r = _decide(
      _data([
        {
          'id': 'T-0',
          'der': 'AAEC',
          'formatFailure': 'unreadable timestamp token: x',
        },
      ]),
    );
    final t = r.detailed.signatures.single.timestamps.single;
    expect(t.indication, Indication.totalFailed);
    expect(t.subIndication, SubIndication.formatFailure);
    expect(t.genTime, isNull);
  });

  group('the best-signature-time is the time certificates are judged at', () {
    // The signing certificate expired on 2026-06-01; validation is later.
    void expired(Map<String, dynamic> signer) =>
        signer['notAfter'] = '2026-06-01T00:00:00.000Z';
    final later = DateTime.utc(2026, 11, 9);

    test('without a timestamp: expired, no proof of existence', () {
      final r = _decide(_data([], editSigner: expired), time: later);
      final s = r.simple.signatures.single;
      expect(s.indication, Indication.indeterminate);
      expect(s.subIndication, SubIndication.outOfBoundsNoPoe);
    });

    test('a timestamp from before the expiry proves it was valid', () {
      final r = _decide(
        _data([
          _timestamp('T-0', '2026-05-01T00:00:00.000Z'),
        ], editSigner: expired),
        time: later,
      );
      final s = r.simple.signatures.single;
      expect(s.indication, Indication.totalPassed);
      expect(s.level, SignatureLevel.t);
    });

    test('a timestamp from after the expiry does not', () {
      final r = _decide(
        _data([
          _timestamp('T-0', '2026-07-01T00:00:00.000Z'),
        ], editSigner: expired),
        time: later,
      );
      final s = r.simple.signatures.single;
      expect(s.indication, Indication.indeterminate);
      expect(s.subIndication, SubIndication.outOfBoundsNoPoe);
    });
  });
}

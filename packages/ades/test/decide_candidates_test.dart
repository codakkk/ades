// Revocation candidate selection (ticket 09), seam 2: decide over diagnostic
// data. The facts about three competing candidates for the signing
// certificate are collected once; each case removes some of them from the
// diagnostic data (through its JSON) and checks which one decides and what
// the report says about the others. No parsing or cryptography is redone.
import 'dart:convert';

import 'package:ades/ades.dart';
import 'package:test/test.dart';

import 'support/crl_sources.dart';
import 'support/tier1.dart';

final _at = DateTime.utc(2027, 6, 1);

/// Candidates for the signing certificate, in this order:
///  OCSP good-late (good, 2026-12-07T17:07Z), CRL good (2024, lists nothing),
///  CRL revoked-later (2026-12-07T23:59Z, revoked 2027-01-01).
Future<DiagnosticData> _collect() => Validator(
  trustAnchors: [TrustAnchor.fromDer(tier1('pki/rsa2048/root.der'))],
  revocationSource: revocationSource(
    leaf: [ocsp('good-late'), crl('good'), crl('qsign-revoked-later')],
  ),
).collect(tier1('signatures/positive/rsa2048-qsign.p7m'));

/// [data] keeping, for the signing certificate, only the candidates [keep]
/// (indexes into the three above); the intermediate's data stays.
DiagnosticData _only(DiagnosticData data, List<int> keep) {
  final json = jsonDecode(jsonEncode(data.toJson())) as Map<String, dynamic>;
  final leaf = data.signatures.single.signingCertificateId;
  var i = 0;
  json['revocations'] = [
    for (final r in (json['revocations'] as List).cast<Map<String, dynamic>>())
      if (r['certificateId'] != leaf || keep.contains(i++)) r,
  ];
  return DiagnosticData.fromJson(json);
}

({Indication indication, SubIndication? sub, List<String> notes}) _decide(
  DiagnosticData d,
) {
  final report = Validator.decide(d, validationTime: _at);
  final s = report.simple.signatures.single;
  final notes = [
    for (final m
        in report.detailed.signatures.single
            .result(BuildingBlock.x509CertificateValidation)!
            .messages)
      if (m.code == MessageCode.revocationDataUsed ||
          m.code == MessageCode.revocationDataRejected)
        m.text,
  ];
  return (indication: s.indication, sub: s.subIndication, notes: notes);
}

void main() {
  late DiagnosticData all;
  setUpAll(() async => all = await _collect());

  test('the facts hold the three candidates, each with its kind', () {
    final leaf = all.signatures.single.signingCertificateId;
    expect(
      [
        for (final r in all.revocations)
          if (r.certificateId == leaf) r.kind,
      ],
      [RevocationKind.ocsp, RevocationKind.crl, RevocationKind.crl],
    );
  });

  test('all three: the OCSP response decides (good), the CRLs are listed', () {
    final d = _decide(all);
    expect(d.indication, Indication.totalPassed);
    expect(
      d.notes.where((n) => n.contains('was not used for')),
      hasLength(2),
      reason: 'both CRLs are said not to be used',
    );
    expect(
      d.notes.where((n) => n.contains('was used for')).first,
      contains('OCSP response'),
    );
  });

  test('without the OCSP response the later CRL decides (revoked)', () {
    final d = _decide(_only(all, [1, 2]));
    expect(d.indication, Indication.indeterminate);
    expect(d.sub, SubIndication.revokedNoPoe);
    expect(
      d.notes,
      contains(allOf(contains('was not used for'), contains('more recent'))),
    );
  });

  test('with the old CRL alone it decides (good)', () {
    expect(_decide(_only(all, [1])).indication, Indication.totalPassed);
  });

  test('with no candidate at all nothing was checked', () {
    final d = _decide(_only(all, []));
    expect(d.sub, SubIndication.certificateChainGeneralFailure);
  });
}

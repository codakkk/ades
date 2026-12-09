// Validation never throws (AGENTS.md): diagnostic data that contradicts
// itself, as hand-written JSON can, gives an indication, not an exception.
import 'dart:convert';

import 'package:ades/ades.dart';
import 'package:test/test.dart';

import 'support/ocsp_sources.dart';
import 'support/tier1.dart';

void main() {
  late Map<String, dynamic> json;
  setUpAll(() async {
    final d = await Validator(
      trustAnchors: [TrustAnchor.fromDer(tier1('pki/rsa2048/root.der'))],
      revocationSource: ocspSource(leaf: ['good-late']),
    ).collect(tier1('signatures/ours/rsa2048-qsign-bt.p7m'));
    json = jsonDecode(jsonEncode(d.toJson())) as Map<String, dynamic>;
  });

  Indication verdict(void Function(Map<String, dynamic>) mutate) {
    final copy = jsonDecode(jsonEncode(json)) as Map<String, dynamic>;
    mutate(copy);
    return Validator.decide(
      DiagnosticData.fromJson(copy),
      policy: const ValidationPolicy(),
      validationTime: DateTime.utc(2026, 6),
    ).simple.signatures.single.indication;
  }

  Map<String, dynamic> first(Map<String, dynamic> j, String key) =>
      (j[key] as List).first as Map<String, dynamic>;

  test('a dangling signing certificate id', () {
    expect(
      verdict((j) => first(j, 'signatures')['signingCertificateId'] = 'X-9'),
      isNot(Indication.totalPassed),
    );
  });

  test('a dangling certificate id in the chain', () {
    expect(
      verdict((j) => first(j, 'signatures')['certificateChain'] = ['X-9']),
      isNot(Indication.totalPassed),
    );
  });

  test('a revocation without thisUpdate', () {
    expect(
      verdict((j) {
        for (final r in j['revocations'] as List) {
          (r as Map).remove('thisUpdate');
        }
      }),
      isNot(Indication.totalPassed),
    );
  });

  test('a dangling responder certificate id', () {
    expect(
      verdict((j) {
        for (final r in j['revocations'] as List) {
          (r as Map)['responderCertificateId'] = 'X-9';
        }
      }),
      isNot(Indication.totalPassed),
    );
  });
}

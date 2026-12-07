// VM-only helper shared by test/dss_goldens_test.dart and the triage script
// test/support/dss_diff.dart. Reads fixtures/tier1 relative to packages/ades.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:ades/ades.dart';

final fixturesDir = Directory('../../fixtures/tier1');

Object? readFixtureJson(String path) =>
    jsonDecode(File('${fixturesDir.path}/$path').readAsStringSync());

Uint8List _bytes(String path) =>
    File('${fixturesDir.path}/$path').readAsBytesSync();

/// One case of `oracle-cases.json`.
typedef OracleCase = Map<String, Object?>;

({String validationTime, List<OracleCase> cases}) loadCases() {
  final m = readFixtureJson('oracle-cases.json')! as Map<String, Object?>;
  return (
    validationTime: m['validationTime']! as String,
    cases: (m['cases']! as List).cast<OracleCase>(),
  );
}

/// Differences between our normalized report and the DSS golden for [c]:
/// `path -> (ours, dss)`. Empty when they agree.
Future<Map<String, (Object?, Object?)>> diffCase(
  OracleCase c,
  String defaultValidationTime,
) async {
  // A case may pick its own time (a fixture whose timestamp is newer than
  // the default one).
  final validationTime =
      (c['validationTime'] as String?) ?? defaultValidationTime;
  final golden =
      readFixtureJson(c['golden']! as String)! as Map<String, Object?>;
  if (golden.containsKey('error')) {
    throw StateError('golden for ${c['id']} records ${golden['error']}');
  }
  final content = c['content'] as String?;
  final ocsp = (c['ocsp'] as List?)?.cast<String>();
  final validator = Validator(
    trustAnchors: [TrustAnchor.fromDer(_bytes(c['anchor']! as String))],
    revocationSource: ocsp == null
        ? null
        : _AllOcsp([for (final f in ocsp) _bytes(f)]),
  );
  final report = await validator.validate(
    _bytes(c['signature']! as String),
    detachedContent: content == null ? null : _bytes(content),
    validationTime: DateTime.parse(validationTime),
    policy: switch (c['policy']) {
      'no-revocation' => const ValidationPolicy(
        revocationDataAvailable: ConstraintLevel.ignore,
      ),
      'max-freshness-1d' => const ValidationPolicy(
        maxFreshness: Duration(days: 1),
      ),
      _ => const ValidationPolicy(),
    },
  );
  final dssProjected = projectForComparison(golden);
  final ours = flattenReport(
    onlyFactsStatedBy(
      projectForComparison(
        normalizeReport(report, validationTime: validationTime),
      ),
      dssProjected,
    ),
  );
  final dss = flattenReport(dssProjected);
  return {
    for (final p in {...ours.keys, ...dss.keys})
      if (ours[p] != dss[p]) p: (ours[p], dss[p]),
  };
}

/// Like DSS's offline OCSP source in the oracle: every response of the case
/// is offered for every certificate, the validator keeps what applies.
final class _AllOcsp implements RevocationSource {
  _AllOcsp(this._responses);

  final List<Uint8List> _responses;

  @override
  Future<List<RevocationData>> fetch(RevocationRequest request) async => [
    for (final r in _responses) RevocationData(RevocationKind.ocsp, r),
  ];
}

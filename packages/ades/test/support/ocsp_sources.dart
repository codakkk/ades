// Fake revocation source for the OCSP tests: serves the OpenSSL-made OCSP
// fixtures (fixtures/tier1/sources/) by certificate, no network (ADR-0011).
import 'dart:typed_data';

import 'package:ades/ades.dart';

import 'fake_sources.dart';
import 'tier1.dart';

BigInt _serial(String cert) =>
    X509Certificate.parse(tier1('pki/rsa2048/$cert.der')).serialNumber;

/// Each item is a fixture name or the DER bytes themselves.
List<RevocationData> _ocsp(List<Object> items) => [
  for (final i in items)
    RevocationData(
      RevocationKind.ocsp,
      i is Uint8List ? i : tier1('sources/rsa2048-ocsp-$i.der'),
    ),
];

/// OCSP responses by certificate, named after their file
/// (`sources/rsa2048-ocsp-<name>.der`) or given as bytes. By default the intermediate CA is
/// vouched for by the root and the TSA certificate is good, so only the
/// signing certificate's answer varies.
FakeRevocationSource ocspSource({
  List<Object> leaf = const [],
  List<Object> intermediate = const ['intermediate-good'],
  List<Object> tsa = const ['tsa-good-late'],
  List<Object> responder = const [],
  List<Object> short = const [],
}) => FakeRevocationSource({
  _serial('leaf-qsign'): _ocsp(leaf),
  _serial('leaf-qsign-short'): _ocsp(short),
  _serial('intermediate'): _ocsp(intermediate),
  _serial('tsa'): _ocsp(tsa),
  _serial('ocsp-responder-checked'): _ocsp(responder),
});

/// The OCSP response [name] with a byte of its signed part changed.
Uint8List forged(String name) {
  final der = Uint8List.fromList(tier1('sources/rsa2048-ocsp-$name.der'));
  // The first four digits of the first GeneralizedTime, producedAt.
  final at = String.fromCharCodes(der).indexOf('2026');
  der[at + 3] = 0x35; // 2025
  return der;
}

// Generates the CAdES-B-LT fixtures (ticket 11) with OUR signer. Everything
// else is an OpenSSL fixture (ADR-0010): the timestamp token replayed from
// sources/rsa2048-bt.tsr (the signature value and the nonce are the B-T
// fixture's, so the token matches) and the OCSP answers, issued after the
// token's genTime. Deterministic given those files.
//
// Writes, under fixtures/tier1/signatures/ours:
//   rsa2048-qsign-blt.p7m   enveloping
//   rsa2048-qsign-blt.p7s   detached (document: content/hello.txt)
//
// Run from the repo root:
//   dart run packages/ades_soft/tool/generate_blt_fixtures.dart
// Then regenerate the goldens: dart run tool/dss_oracle/run.dart
import 'dart:io';
import 'dart:typed_data';

import 'package:ades/ades.dart';
import 'package:ades_soft/ades_soft.dart';

final fixtures = Directory('fixtures/tier1');
final nonce = BigInt.parse('1311768467463790320');

Uint8List _read(String path) =>
    File('${fixtures.path}/$path').readAsBytesSync();

Future<void> main() async {
  final doc = _read('content/hello.txt');
  final credential = SoftSigningCredential.fromPkcs12(
    _read('pki/rsa2048/leaf-qsign.p12'),
    password: 'test',
  );
  final pool = [
    for (final c in ['intermediate', 'root'])
      X509Certificate.parse(_read('pki/rsa2048/$c.der')),
  ];
  for (final detached in [false, true]) {
    final p = await Cades.sign(
      document: doc,
      credential: credential,
      detached: detached,
      signingTime: DateTime.utc(2026, 6, 1, 12),
      timestampSource: _Replay(_read('sources/rsa2048-bt.tsr')),
      timestampNonce: nonce,
      revocationSource: _Ocsp({
        'leaf-qsign': 'good-late',
        'intermediate': 'intermediate-good-past',
        'tsa': 'tsa-good-late',
      }),
      pool: pool,
    );
    final name =
        'signatures/ours/rsa2048-qsign-blt.${detached ? 'p7s' : 'p7m'}';
    File('${fixtures.path}/$name').writeAsBytesSync(p);
    stdout.writeln('wrote ${fixtures.path}/$name');
  }
}

final class _Replay implements TimestampSource {
  _Replay(this.response);
  final Uint8List response;
  @override
  Future<Uint8List> timestamp(Uint8List timeStampReq) async => response;
}

/// OCSP answers by certificate file name (`pki/rsa2048/CERT.der`).
final class _Ocsp implements RevocationSource {
  _Ocsp(this.byCert);
  final Map<String, String> byCert;

  @override
  Future<List<RevocationData>> fetch(RevocationRequest request) async {
    for (final e in byCert.entries) {
      final c = X509Certificate.parse(_read('pki/rsa2048/${e.key}.der'));
      if (c.serialNumber == request.certificate.serialNumber) {
        return [
          RevocationData(
            RevocationKind.ocsp,
            _read('sources/rsa2048-ocsp-${e.value}.der'),
          ),
        ];
      }
    }
    return const [];
  }
}

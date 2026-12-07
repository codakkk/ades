// Generates the CAdES-B-T fixture for past validation (ticket 10): a signature by
// pki/rsa2048/leaf-qsign-short (valid until 2026-12-31) with an OpenSSL TSA token from the
// generation day, so at a validation time in 2027 the signing certificate has expired but was
// valid at the best-signature-time. Same method as generate_bt_fixtures.dart (our signer, OpenSSL
// as TSA, ADR-0010). Needs the certificate from tool/fixtures/generate.sh. Writes, under fixtures/tier1:
//   sources/rsa2048-past.tsq, .tsr
//   signatures/ours/rsa2048-qsign-short-bt.p7m
// Run from the repo root, then tool/fixtures/generate_past.sh (revocation data issued after the
// token) and tool/fixtures/generate_dart_constants.dart:
//   dart run packages/ades_soft/tool/generate_past_fixtures.dart
import 'dart:io';
import 'dart:typed_data';

import 'package:ades/ades.dart';
import 'package:ades_soft/ades_soft.dart';

import 'openssl_query.dart';

final fixtures = Directory('fixtures/tier1');

Future<void> main() async {
  final openssl =
      Platform.environment['OPENSSL'] ??
      '/opt/homebrew/opt/openssl@3/bin/openssl';
  final work = Directory.systemTemp.createTempSync('ades_past_');
  try {
    final doc = File('${fixtures.path}/content/hello.txt').readAsBytesSync();
    final credential = SoftSigningCredential.fromPkcs12(
      File(
        '${fixtures.path}/pki/rsa2048/leaf-qsign-short.p12',
      ).readAsBytesSync(),
      password: 'test',
    );
    final draft = await Cades.prepareEnveloping(
      document: doc,
      credential: credential,
      signingTime: DateTime.utc(2026, 6, 1, 12),
    );
    final value = await credential.sign(await draft.signRequest());
    final signature = await Cades.complete(
      draft: draft,
      value: value,
      document: doc,
      timestampSource: _OpenSslTsa(openssl, work),
      timestampNonce: BigInt.parse('1311768467463790321'),
    );
    final out = File(
      '${fixtures.path}/signatures/ours/rsa2048-qsign-short-bt.p7m',
    )..writeAsBytesSync(signature);
    stdout.writeln('wrote ${out.path}');
  } finally {
    work.deleteSync(recursive: true);
  }
}

/// A TSA backed by `openssl ts -reply`; keeps request and response as source fixtures.
final class _OpenSslTsa implements TimestampSource {
  _OpenSslTsa(this.openssl, this.work);

  final String openssl;
  final Directory work;

  @override
  Future<Uint8List> timestamp(Uint8List timeStampReq) async {
    final pki = '${fixtures.absolute.path}/pki/rsa2048';
    final serial = File('${work.path}/tsa.serial')..writeAsStringSync('0200\n');
    final config = File('${work.path}/tsa.cnf')
      ..writeAsStringSync('''
[tsa]
default_tsa = tsa_config
[tsa_config]
serial = ${serial.path}
signer_cert = $pki/tsa.pem
certs = $pki/intermediate.pem
signer_key = $pki/tsa.key
signer_digest = sha256
default_policy = 1.3.6.1.4.1.99999.2.1
digests = sha256
accuracy = secs:1
ordering = no
tsa_name = no
ess_cert_id_alg = sha256
''');
    final query = opensslQuery(
      openssl,
      work,
      fixtures,
      timeStampReq,
      'rsa2048-past',
    );
    final reply = File('${fixtures.path}/sources/rsa2048-past.tsr');
    final r = Process.runSync(openssl, [
      'ts',
      '-reply',
      '-config',
      config.path,
      '-queryfile',
      query.path,
      '-out',
      reply.path,
    ]);
    if (r.exitCode != 0) throw StateError('openssl ts failed: ${r.stderr}');
    return reply.readAsBytesSync();
  }
}

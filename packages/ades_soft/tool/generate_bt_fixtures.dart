// Generates the CAdES-B-T fixtures (ticket 07). The signature is made by OUR
// signer (ades + ades_soft); every timestamp token is made by OpenSSL 3
// (`openssl ts -reply` or `openssl cms`, ADR-0010), answering the request our
// code sends. RSA PKCS#1 v1.5 and the signing time are fixed, so the signature
// value, and so the request (with a fixed nonce), is the same on every run.
// The TSA's genTime is the generation time (OpenSSL has no option to fix it).
//
// Writes, under fixtures/tier1:
//   sources/rsa2048-bt.tsq, .tsr          request and OpenSSL response (good TSA)
//   sources/rsa2048-bt-noeku.tsr          response of a TSA without timeStamping
//   signatures/ours/rsa2048-qsign-bt.p7m                 B-T, good timestamp
//   signatures/ours/rsa2048-qsign-bt-forged.p7m          same, TSA signature bit flipped
//
// Run from the repo root (needs OpenSSL 3; set OPENSSL to its path):
//   dart run packages/ades_soft/tool/generate_bt_fixtures.dart
// Then regenerate the DSS goldens: dart run tool/dss_oracle/run.dart
import 'dart:io';
import 'dart:typed_data';

import 'package:ades/ades.dart';
import 'package:ades_soft/ades_soft.dart';

/// Fixed nonce of the request; tests that replay the response use it too.
final nonce = BigInt.parse('1311768467463790320');

final fixtures = Directory('fixtures/tier1');

Future<void> main() async {
  final openssl =
      Platform.environment['OPENSSL'] ??
      '/opt/homebrew/opt/openssl@3/bin/openssl';
  final version = Process.runSync(openssl, ['version']).stdout as String;
  if (!version.startsWith('OpenSSL 3.')) {
    stderr.writeln('need OpenSSL 3 (got: $version); set OPENSSL');
    exit(2);
  }
  final work = Directory.systemTemp.createTempSync('ades_bt_');
  try {
    final doc = File('${fixtures.path}/content/hello.txt').readAsBytesSync();
    final credential = SoftSigningCredential.fromPkcs12(
      File('${fixtures.path}/pki/rsa2048/leaf-qsign.p12').readAsBytesSync(),
      password: 'test',
    );
    final draft = await Cades.prepareEnveloping(
      document: doc,
      credential: credential,
      signingTime: DateTime.utc(2026, 6, 1, 12),
    );
    final value = await credential.sign(await draft.signRequest());

    final good = _OpenSslTsa(openssl, work);
    final signature = await Cades.complete(
      draft: draft,
      value: value,
      document: doc,
      timestampSource: good,
      timestampNonce: nonce,
    );
    _write('signatures/ours/rsa2048-qsign-bt.p7m', signature);

    // The token is the last element of the SignerInfo, so the last byte of
    // the file is the last byte of the TSA's signature.
    final forged = Uint8List.fromList(signature)..[signature.length - 1] ^= 1;
    _write('signatures/ours/rsa2048-qsign-bt-forged.p7m', forged);

    // The TSA without the timeStamping usage: `openssl ts` refuses such a
    // certificate, so its token is made with `openssl cms`. Our code must
    // refuse it; only the response is wanted.
    final imprint = await const DefaultCryptoProvider().digest(
      DigestAlgorithm.sha256,
      Uint8List.fromList(value.bytes),
    );
    try {
      await Cades.complete(
        draft: draft,
        value: value,
        document: doc,
        timestampSource: _OpenSslCmsTsa(openssl, work, imprint),
        timestampNonce: nonce,
      );
      throw StateError('a TSA without timeStamping was accepted');
    } on TimestampException catch (e) {
      if (e.reason != TimestampFailure.badCertificate) rethrow;
    }
  } finally {
    work.deleteSync(recursive: true);
  }
}

void _write(String path, List<int> bytes) {
  File('${fixtures.path}/$path').writeAsBytesSync(bytes);
  stdout.writeln('wrote ${fixtures.path}/$path');
}

void _run(String openssl, List<String> args) {
  final r = Process.runSync(openssl, args);
  if (r.exitCode != 0) throw StateError('openssl $args failed: ${r.stderr}');
}

/// A TSA backed by `openssl ts -reply`. Keeps the request and the response
/// next to the other source fixtures.
final class _OpenSslTsa implements TimestampSource {
  _OpenSslTsa(this.openssl, this.work);

  final String openssl;
  final Directory work;

  @override
  Future<Uint8List> timestamp(Uint8List timeStampReq) async {
    final pki = '${fixtures.absolute.path}/pki/rsa2048';
    final serial = File('${work.path}/tsa.serial')..writeAsStringSync('0100\n');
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
    final query = File('${fixtures.path}/sources/rsa2048-bt.tsq')
      ..writeAsBytesSync(timeStampReq);
    final reply = File('${fixtures.path}/sources/rsa2048-bt.tsr');
    _run(openssl, [
      'ts',
      '-reply',
      '-config',
      config.path,
      '-queryfile',
      query.path,
      '-out',
      reply.path,
    ]);
    stdout.writeln('wrote ${reply.path}');
    return reply.readAsBytesSync();
  }
}

/// A TSA whose certificate has no id-kp-timeStamping: the TSTInfo is built
/// with `openssl asn1parse -genconf` and signed with `openssl cms`, then
/// wrapped in a granted TimeStampResp.
final class _OpenSslCmsTsa implements TimestampSource {
  _OpenSslCmsTsa(this.openssl, this.work, this.imprint);

  final String openssl;
  final Directory work;
  final Uint8List imprint;

  @override
  Future<Uint8List> timestamp(Uint8List timeStampReq) async {
    final pki = '${fixtures.absolute.path}/pki/rsa2048';
    final hex = [
      for (final b in imprint) b.toRadixString(16).padLeft(2, '0'),
    ].join();
    final t = DateTime.now().toUtc();
    String two(int v) => v.toString().padLeft(2, '0');
    final genTime =
        '${t.year}${two(t.month)}${two(t.day)}${two(t.hour)}${two(t.minute)}'
        '${two(t.second)}Z';
    final conf = File('${work.path}/tstinfo.cnf')
      ..writeAsStringSync('''
asn1 = SEQUENCE:tst
[tst]
version = INTEGER:1
policy = OID:1.3.6.1.4.1.99999.2.1
imprint = SEQUENCE:imprint
serial = INTEGER:256
time = GENERALIZEDTIME:$genTime
nonce = INTEGER:$nonce
[imprint]
alg = SEQUENCE:alg
hash = FORMAT:HEX,OCTETSTRING:$hex
[alg]
oid = OID:sha256
null = NULL:
''');
    final tst = '${work.path}/tstinfo.der';
    final token = '${work.path}/token.der';
    _run(openssl, ['asn1parse', '-genconf', conf.path, '-noout', '-out', tst]);
    _run(openssl, [
      'cms',
      '-sign',
      '-binary',
      '-nodetach',
      '-cades',
      '-nosmimecap',
      '-in',
      tst,
      '-signer',
      '$pki/tsa-noeku.pem',
      '-inkey',
      '$pki/tsa-noeku.key',
      '-certfile',
      '$pki/intermediate.pem',
      '-md',
      'sha256',
      '-econtent_type',
      '1.2.840.113549.1.9.16.1.4',
      '-outform',
      'DER',
      '-out',
      token,
    ]);
    // TimeStampResp ::= SEQUENCE { status PKIStatusInfo { granted }, token }
    final body = [
      0x30,
      0x03,
      0x02,
      0x01,
      0x00,
      ...File(token).readAsBytesSync(),
    ];
    final len = body.length;
    final header = len < 0x80
        ? [0x30, len]
        : len < 0x100
        ? [0x30, 0x81, len]
        : [0x30, 0x82, len >> 8, len & 0xff];
    final reply = File('${fixtures.path}/sources/rsa2048-bt-noeku.tsr')
      ..writeAsBytesSync([...header, ...body]);
    stdout.writeln('wrote ${reply.path}');
    return reply.readAsBytesSync();
  }
}

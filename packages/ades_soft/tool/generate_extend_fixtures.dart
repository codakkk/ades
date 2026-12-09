// Generates the signature-extension fixtures (ticket 12). The starting points
// are signatures made by OpenSSL, not by us (signatures/positive/, B-B). Our
// code extends them; the timestamp tokens come from OpenSSL (`openssl ts
// -reply`, ADR-0010) answering the request our code sends (fixed nonce), and
// the revocation data are the OpenSSL CRLs issued at the end of the
// generation day (sources/rsa2048-crl-*-good-latest.crl), so they are newer
// than the token whatever time of that day this runs. The TSA's genTime is
// the generation time.
//
// Writes, under fixtures/tier1:
//   sources/rsa2048-ossl-ext-p7m.tsq, .tsr   token over the .p7m's signature
//   sources/rsa2048-ossl-ext-p7s.tsr         token over the .p7s's signature
//   sources/rsa2048-ossl-ext-indef.tsr       token over the BER .p7m's signature
//   signatures/ours/openssl-rsa2048-qsign-ext-bt.p7m   B-B -> B-T
//   signatures/ours/openssl-rsa2048-qsign-ext-blt.p7m  B-B -> B-LT, one step
//   signatures/ours/openssl-rsa2048-qsign-ext-blt.p7s  the same, detached
//
// Run from the repo root (needs OpenSSL 3; set OPENSSL to its path):
//   dart run packages/ades_soft/tool/generate_extend_fixtures.dart
// Then regenerate the DSS goldens: dart run tool/dss_oracle/run.dart
import 'dart:io';
import 'dart:typed_data';

import 'package:ades/ades.dart';

import 'openssl_query.dart';

final nonce = BigInt.parse('1311768467463790320');
final fixtures = Directory('fixtures/tier1');

Uint8List _read(String path) =>
    File('${fixtures.path}/$path').readAsBytesSync();

void _write(String path, List<int> bytes) {
  File('${fixtures.path}/$path').writeAsBytesSync(bytes);
  stdout.writeln('wrote ${fixtures.path}/$path');
}

Future<void> main() async {
  final openssl =
      Platform.environment['OPENSSL'] ??
      '/opt/homebrew/opt/openssl@3/bin/openssl';
  final version = Process.runSync(openssl, ['version']).stdout as String;
  if (!version.startsWith('OpenSSL 3.')) {
    stderr.writeln('need OpenSSL 3 (got: $version); set OPENSSL');
    exit(2);
  }
  final work = Directory.systemTemp.createTempSync('ades_ext_');
  try {
    final anchors = [TrustAnchor.fromDer(_read('pki/rsa2048/root.der'))];
    final pool = [
      for (final c in ['intermediate', 'root'])
        X509Certificate.parse(_read('pki/rsa2048/$c.der')),
    ];
    final doc = _read('content/hello.txt');
    final revocation = _Crls();
    final noRevocationPolicy = const ValidationPolicy(
      revocationDataAvailable: ConstraintLevel.ignore,
    );
    for (final detached in [false, true]) {
      final ext = detached ? 'p7s' : 'p7m';
      final original = _read('signatures/positive/rsa2048-qsign.$ext');
      final tsa = _OpenSslTsa(openssl, work, 'rsa2048-ossl-ext-$ext');
      final bt = detached
          ? null
          : await Cades.extend(
              signature: original,
              trustAnchors: anchors,
              pool: pool,
              policy: noRevocationPolicy,
              validationTime: DateTime.utc(2027, 6, 1),
              timestampSource: tsa,
              timestampNonce: nonce,
            );
      if (bt != null) {
        _write('signatures/ours/openssl-rsa2048-qsign-ext-bt.p7m', bt);
      }
      final blt = await Cades.extend(
        signature: original,
        detachedContent: detached ? doc : null,
        trustAnchors: anchors,
        pool: pool,
        policy: noRevocationPolicy,
        validationTime: DateTime.utc(2027, 6, 1),
        timestampSource: _Replay(tsa),
        timestampNonce: nonce,
        revocationSource: revocation,
      );
      _write('signatures/ours/openssl-rsa2048-qsign-ext-blt.$ext', blt);
    }
    // An indefinite-length BER signature: only its token is kept (the test
    // extends it in memory and checks the signer's bytes survive).
    await Cades.extend(
      signature: _read('signatures/ber/rsa2048-qsign-indef.p7m'),
      trustAnchors: anchors,
      pool: pool,
      policy: noRevocationPolicy,
      validationTime: DateTime.utc(2027, 6, 1),
      timestampSource: _OpenSslTsa(openssl, work, 'rsa2048-ossl-ext-indef'),
      timestampNonce: nonce,
    );
  } finally {
    work.deleteSync(recursive: true);
  }
}

/// Answers with what [inner] answered the first time.
final class _Replay implements TimestampSource {
  _Replay(this.inner);
  final _OpenSslTsa inner;

  @override
  Future<Uint8List> timestamp(Uint8List timeStampReq) async =>
      inner.last ?? await inner.timestamp(timeStampReq);
}

/// The good-latest CRLs: the intermediate's for the leaf and the TSA, the
/// root's for the intermediate.
final class _Crls implements RevocationSource {
  @override
  Future<List<RevocationData>> fetch(RevocationRequest request) async => [
    RevocationData(
      RevocationKind.crl,
      _read(
        request.issuer.subject.contains('Intermediate')
            ? 'sources/rsa2048-crl-qsign-good-latest.crl'
            : 'sources/rsa2048-crl-root-good-latest.crl',
      ),
    ),
  ];
}

void _run(String openssl, List<String> args) {
  final r = Process.runSync(openssl, args);
  if (r.exitCode != 0) throw StateError('openssl $args failed: ${r.stderr}');
}

/// A TSA backed by `openssl ts -reply`.
final class _OpenSslTsa implements TimestampSource {
  _OpenSslTsa(this.openssl, this.work, this.name);

  final String openssl;
  final Directory work;
  final String name;
  Uint8List? last;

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
    final query = opensslQuery(openssl, work, fixtures, timeStampReq, name);
    final reply = File('${fixtures.path}/sources/$name.tsr');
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
    return last = reply.readAsBytesSync();
  }
}

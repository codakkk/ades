// CAdES-B-T creation (ticket 07): a timestamp source at completion.
//
// Tokens come from OpenSSL (fixtures/tier1/sources/rsa2048-bt*.tsr, made by
// packages/ades_soft/tool/generate_bt_fixtures.dart). The signature is
// deterministic (fixed signing time, RSA PKCS#1 v1.5) and the fixtures use a
// fixed nonce, so a replayed response matches the request our code builds.
import 'dart:typed_data';

import 'package:ades/ades.dart';
import 'package:test/test.dart';

import 'support/fake_sources.dart';
import 'support/test_credential.dart';
import 'support/tier1.dart';

Uint8List _doc() => tier1('content/hello.txt');

/// The nonce the fixtures were generated with.
final _fixtureNonce = BigInt.parse('1311768467463790320');

Future<Uint8List> _complete(
  TimestampSource? source, {
  DigestAlgorithm digest = DigestAlgorithm.sha256,
  BigInt? nonce,
}) async {
  // Like the fixture generator's credential: leaf and intermediate.
  final cred = TestRsaCredential(chainPaths: ['pki/rsa2048/intermediate.der']);
  final draft = await Cades.prepareEnveloping(
    document: _doc(),
    credential: cred,
    signingTime: DateTime.utc(2026, 6, 1, 12),
  );
  final value = await cred.sign(await draft.signRequest());
  return Cades.complete(
    draft: draft,
    value: value,
    document: _doc(),
    timestampSource: source,
    timestampDigest: digest,
    timestampNonce: nonce,
  );
}

Matcher _fails(TimestampFailure reason) => throwsA(
  isA<TimestampException>().having((e) => e.reason, 'reason', reason),
);

void main() {
  test(
    'completion with a timestamp source produces the B-T signature',
    () async {
      final source = FakeTimestampSource(tier1('sources/rsa2048-bt.tsr'));
      final p7m = await _complete(source, nonce: _fixtureNonce);
      // The request our code built is the one OpenSSL answered...
      expect(source.requests.single, tier1('sources/rsa2048-bt.tsq'));
      // ...and the result is the fixture, token included.
      expect(p7m, tier1('signatures/ours/rsa2048-qsign-bt.p7m'));
    },
  );

  test('without a source the signature has no timestamp', () async {
    final p7m = await _complete(null);
    expect(
      p7m.length,
      lessThan(tier1('signatures/ours/rsa2048-qsign-bt.p7m').length),
    );
  });

  test('the timestamp digest algorithm is configurable', () async {
    final source = FakeTimestampSource(tier1('sources/rsa2048-bt.tsr'));
    await expectLater(
      _complete(source, digest: DigestAlgorithm.sha384),
      _fails(TimestampFailure.wrongImprint), // the canned token is SHA-256
    );
    // id-sha384 in the request's hashAlgorithm.
    const sha384 = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 3, 4, 2, 2];
    final req = source.requests.single;
    expect([
      for (var i = 0; i + sha384.length <= req.length; i++)
        if (List.generate(sha384.length, (k) => req[i + k]).join(',') ==
            sha384.join(','))
          i,
    ], isNotEmpty);
  });

  test('SHA-1 is refused for the imprint', () async {
    final source = FakeTimestampSource(tier1('sources/rsa2048-bt.tsr'));
    await expectLater(
      _complete(source, digest: DigestAlgorithm.sha1),
      throwsA(isA<WeakDigestException>()),
    );
    expect(source.requests, isEmpty);
  });

  group('a bad timestamp is a typed error and nothing is embedded', () {
    test('wrong imprint: the token stamps other data', () {
      // The existing fixture token stamps hello.txt, not this signature.
      final source = FakeTimestampSource(tier1('sources/rsa2048-hello.tsr'));
      expect(_complete(source), _fails(TimestampFailure.wrongImprint));
    });

    test('wrong nonce: the token does not echo ours', () {
      final source = FakeTimestampSource(tier1('sources/rsa2048-bt.tsr'));
      expect(
        _complete(source, nonce: BigInt.from(42)),
        _fails(TimestampFailure.wrongNonce),
      );
    });

    test('bad signature: the TSA signature is altered', () {
      final tsr = Uint8List.fromList(tier1('sources/rsa2048-bt.tsr'));
      tsr[tsr.length - 1] ^= 1; // the last byte is the token signature's
      expect(
        _complete(FakeTimestampSource(tsr), nonce: _fixtureNonce),
        _fails(TimestampFailure.badSignature),
      );
    });

    test('TSA certificate without the timeStamping key usage', () {
      final source = FakeTimestampSource(tier1('sources/rsa2048-bt-noeku.tsr'));
      expect(
        _complete(source, nonce: _fixtureNonce),
        _fails(TimestampFailure.badCertificate),
      );
    });

    test('the TSA refuses', () {
      final rejected = Uint8List.fromList([
        0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x02, // status 2: rejection
      ]);
      expect(
        _complete(FakeTimestampSource(rejected)),
        _fails(TimestampFailure.rejected),
      );
    });

    test('garbage answer', () {
      expect(
        _complete(FakeTimestampSource(Uint8List.fromList([1, 2, 3]))),
        _fails(TimestampFailure.malformedResponse),
      );
    });

    test('the source fails (TSA unreachable)', () {
      final source = FakeTimestampSource(
        Uint8List(0),
        failure: StateError('connection refused'),
      );
      expect(_complete(source), _fails(TimestampFailure.sourceFailed));
    });
  });
}

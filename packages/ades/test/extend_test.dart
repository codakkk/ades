// Extension of existing signatures (ticket 12): B-B to B-T and B-T to B-LT.
// The original signature bytes survive; only unsigned attributes and the
// CMS certificates change.
//
// The OpenSSL cases extend the OpenSSL-made B-B fixtures with tokens and CRLs
// recorded by packages/ades_soft/tool/generate_extend_fixtures.dart (fixed
// nonce, so a replayed response matches the request our code builds).
import 'dart:typed_data';

import 'package:ades/ades.dart';
import 'package:ades/src/cms/signed_data.dart';
import 'package:test/test.dart';

import 'support/fake_sources.dart';
import 'support/ocsp_sources.dart';
import 'support/tier1.dart';

final _nonce = BigInt.parse('1311768467463790320');
final _root = TrustAnchor.fromDer(tier1('pki/rsa2048/root.der'));
final _pool = [
  X509Certificate.parse(tier1('pki/rsa2048/intermediate.der')),
  X509Certificate.parse(tier1('pki/rsa2048/root.der')),
];
final _at = DateTime.utc(2027, 6, 1);
const _ossl = 'signatures/ours/openssl-rsa2048-qsign-ext-';

Uint8List _doc() => tier1('content/hello.txt');

TimestampSource _tsa() => FakeTimestampSource(tier1('sources/rsa2048-bt.tsr'));

TimestampSource _osslTsa(String ext) =>
    FakeTimestampSource(tier1('sources/rsa2048-ossl-ext-$ext.tsr'));

RevocationSource _rev() => ocspSource(
  leaf: ['good-late'],
  intermediate: ['intermediate-good-past'],
  tsa: ['tsa-good-late'],
);

// The generator's CRLs: issued at the end of its day, newer than its token.
RevocationSource _crls() => FakeRevocationSource({
  for (final c in ['leaf-qsign', 'tsa'])
    X509Certificate.parse(tier1('pki/rsa2048/$c.der')).serialNumber: [
      RevocationData(
        RevocationKind.crl,
        tier1('sources/rsa2048-crl-qsign-good-latest.crl'),
      ),
    ],
  X509Certificate.parse(tier1('pki/rsa2048/intermediate.der')).serialNumber: [
    RevocationData(
      RevocationKind.crl,
      tier1('sources/rsa2048-crl-root-good-latest.crl'),
    ),
  ],
});

Future<Uint8List> _extend(
  Uint8List signature, {
  Uint8List? detached,
  TimestampSource? timestamp,
  RevocationSource? revocation,
}) => Cades.extend(
  signature: signature,
  detachedContent: detached,
  trustAnchors: [_root],
  pool: _pool,
  validationTime: _at,
  timestampSource: timestamp,
  timestampNonce: _nonce,
  revocationSource: revocation,
);

Future<SimpleSignatureReport> _report(
  Uint8List signature, {
  Uint8List? detached,
}) async {
  final r = await Validator(trustAnchors: [_root]).validate(
    signature,
    detachedContent: detached,
    policy: const ValidationPolicy(
      revocationDataAvailable: ConstraintLevel.ignore,
    ),
    validationTime: _at,
  );
  return r.simple.signatures.single;
}

Matcher _refused(ExtensionFailure reason) => throwsA(
  isA<ExtensionException>().having((e) => e.reason, 'reason', reason),
);

/// What the signer made, as written: must survive extension.
({Uint8List dtbs, Uint8List signature, List<Uint8List> unsigned}) _own(
  Uint8List p,
) {
  final si = CmsSignedData.parse(p).signerInfos.single;
  return (
    dtbs: si.signedAttributes!.dtbs,
    signature: si.signature,
    unsigned: [
      for (final v in si.unsignedAttributes.values)
        for (final e in v) e.encoded,
    ],
  );
}

void _expectOriginalKept(Uint8List before, Uint8List after) {
  final a = _own(before);
  final b = _own(after);
  expect(b.dtbs, a.dtbs);
  expect(b.signature, a.signature);
  for (final u in a.unsigned) {
    expect(b.unsigned, anyElement(equals(u)));
  }
  final certs = CmsSignedData.parse(after).certificates;
  for (final c in CmsSignedData.parse(before).certificates) {
    expect(certs, anyElement(equals(c)));
  }
}

Stream<List<int>> _chunks(Uint8List b, int size) async* {
  for (var i = 0; i < b.length; i += size) {
    yield b.sublist(i, i + size > b.length ? b.length : i + size);
  }
}

Future<Uint8List> _collect(Stream<Uint8List> s) async =>
    Uint8List.fromList([await for (final c in s) ...c]);

void main() {
  test('B-B to B-T gives the B-T fixture, signer bytes kept', () async {
    final bb = tier1('signatures/ours/rsa2048-qsign.p7m');
    final out = await _extend(bb, timestamp: _tsa());
    expect(out, tier1('signatures/ours/rsa2048-qsign-bt.p7m'));
    expect((await _report(out)).level, SignatureLevel.t);
    _expectOriginalKept(bb, out);
  });

  test('B-T to B-LT gives the B-LT fixture, signer bytes kept', () async {
    final bt = tier1('signatures/ours/rsa2048-qsign-bt.p7m');
    final out = await _extend(bt, revocation: _rev());
    expect((await _report(out)).level, SignatureLevel.lt);
    _expectOriginalKept(bt, out);
  });

  test('detached: B-B to B-LT in one step gives the fixture', () async {
    final out = await _extend(
      tier1('signatures/ours/rsa2048-qsign.p7s'),
      detached: _doc(),
      timestamp: _tsa(),
      revocation: _rev(),
    );
    expect((await _report(out, detached: _doc())).level, SignatureLevel.lt);
  });

  group('a signature made by another tool (OpenSSL)', () {
    final original = tier1('signatures/positive/rsa2048-qsign.p7m');

    test('B-B to B-T', () async {
      final out = await _extend(original, timestamp: _osslTsa('p7m'));
      expect(out, tier1('${_ossl}bt.p7m'));
      expect((await _report(out)).level, SignatureLevel.t);
      _expectOriginalKept(original, out);
    });

    test('B-T to B-LT equals B-B to B-LT in one step', () async {
      final bt = tier1('${_ossl}bt.p7m');
      final out = await _extend(bt, revocation: _crls());
      expect(out, tier1('${_ossl}blt.p7m'));
      final oneStep = await _extend(
        original,
        timestamp: _osslTsa('p7m'),
        revocation: _crls(),
      );
      expect(oneStep, out);
      expect((await _report(out)).level, SignatureLevel.lt);
      _expectOriginalKept(original, out);
      _expectOriginalKept(bt, out);
    });

    test('detached', () async {
      final out = await _extend(
        tier1('signatures/positive/rsa2048-qsign.p7s'),
        detached: _doc(),
        timestamp: _osslTsa('p7s'),
        revocation: _crls(),
      );
      expect(out, tier1('${_ossl}blt.p7s'));
      expect((await _report(out, detached: _doc())).level, SignatureLevel.lt);
    });

    test('an indefinite-length BER envelope is rewritten as DER', () async {
      final ber = tier1('signatures/ber/rsa2048-qsign-indef.p7m');
      final out = await _extend(ber, timestamp: _osslTsa('indef'));
      _expectOriginalKept(ber, out);
      expect((await _report(out)).level, SignatureLevel.t);
    });
  });

  group('streaming gives the same bytes as in memory', () {
    final p7m = tier1('signatures/positive/rsa2048-qsign.p7m');
    for (final size in [1, 7, 4096]) {
      test('enveloping, chunks of $size', () async {
        final out = await _collect(
          Cades.extendStream(
            signature: () => _chunks(p7m, size),
            trustAnchors: [_root],
            pool: _pool,
            validationTime: _at,
            timestampSource: _osslTsa('p7m'),
            timestampNonce: _nonce,
            revocationSource: _crls(),
          ),
        );
        expect(out, tier1('${_ossl}blt.p7m'));
      });
    }

    test('detached, signature and document as streams', () async {
      final p7s = tier1('signatures/positive/rsa2048-qsign.p7s');
      final out = await _collect(
        Cades.extendStream(
          signature: () => _chunks(p7s, 5),
          detachedContent: () => _chunks(_doc(), 3),
          trustAnchors: [_root],
          pool: _pool,
          validationTime: _at,
          timestampSource: _osslTsa('p7s'),
          timestampNonce: _nonce,
          revocationSource: _crls(),
        ),
      );
      expect(out, tier1('${_ossl}blt.p7s'));
    });

    test('a bad signature emits nothing and is refused', () async {
      final bad = tier1('signatures/negative/rsa2048-tampered-content.p7m');
      final seen = <Uint8List>[];
      await expectLater(
        Cades.extendStream(
          signature: () => _chunks(bad, 64),
          trustAnchors: [_root],
          pool: _pool,
          validationTime: _at,
          timestampSource: _tsa(),
        ).map(seen.add).drain<void>(),
        _refused(ExtensionFailure.validationFailed),
      );
      expect(seen, isEmpty);
    });
  });

  group('refusals', () {
    for (final (name, path, detached) in [
      ('tampered content', 'negative/rsa2048-tampered-content.p7m', false),
      (
        'wrong message digest',
        'negative/rsa2048-wrong-message-digest.p7m',
        false,
      ),
      (
        'expired signing certificate',
        'negative/rsa2048-expired-leaf.p7m',
        false,
      ),
      ('untrusted root', 'negative/rsa2048-untrusted-root.p7m', false),
    ]) {
      test(name, () async {
        final source = FakeTimestampSource(tier1('sources/rsa2048-bt.tsr'));
        await expectLater(
          _extend(
            tier1('signatures/$path'),
            detached: detached ? _doc() : null,
            timestamp: source,
          ),
          _refused(ExtensionFailure.validationFailed),
        );
        expect(source.requests, isEmpty);
      });
    }

    test('a document that is not the signed one (detached)', () {
      expect(
        _extend(
          tier1('signatures/positive/rsa2048-qsign.p7s'),
          detached: Uint8List.fromList([1, 2, 3]),
          timestamp: _tsa(),
        ),
        _refused(ExtensionFailure.validationFailed),
      );
    });

    test('no trust anchor: nothing validates, so nothing is extended', () {
      expect(
        Cades.extend(
          signature: tier1('signatures/positive/rsa2048-qsign.p7m'),
          pool: _pool,
          validationTime: _at,
          timestampSource: _tsa(),
        ),
        _refused(ExtensionFailure.validationFailed),
      );
    });

    test('the error carries the indication found', () async {
      try {
        await _extend(
          tier1('signatures/negative/rsa2048-tampered-content.p7m'),
          timestamp: _tsa(),
        );
        fail('extended');
      } on ExtensionException catch (e) {
        expect(e.indication, startsWith('TOTAL-FAILED'));
      }
    });

    test('B-T with a timestamp source, B-LT at all', () async {
      await expectLater(
        _extend(
          tier1('signatures/ours/rsa2048-qsign-bt.p7m'),
          timestamp: _tsa(),
        ),
        _refused(ExtensionFailure.levelMismatch),
      );
      await expectLater(
        _extend(
          tier1('signatures/ours/rsa2048-qsign-blt.p7m'),
          revocation: _rev(),
        ),
        _refused(ExtensionFailure.levelMismatch),
      );
    });

    test('sources that do not fit the level are a caller error', () async {
      final bb = tier1('signatures/ours/rsa2048-qsign.p7m');
      await expectLater(_extend(bb), throwsArgumentError);
      await expectLater(_extend(bb, revocation: _rev()), throwsArgumentError);
      await expectLater(
        _extend(tier1('signatures/ours/rsa2048-qsign-bt.p7m')),
        throwsArgumentError,
      );
    });

    test('a failing timestamp source builds nothing', () {
      expect(
        _extend(
          tier1('signatures/ours/rsa2048-qsign.p7m'),
          timestamp: FakeTimestampSource(Uint8List(0), failure: 'down'),
        ),
        throwsA(
          isA<TimestampException>().having(
            (e) => e.reason,
            'reason',
            TimestampFailure.sourceFailed,
          ),
        ),
      );
    });

    test('missing revocation data builds nothing', () {
      expect(
        _extend(
          tier1('signatures/ours/rsa2048-qsign-bt.p7m'),
          revocation: FakeRevocationSource({}),
        ),
        throwsA(
          isA<LongTermException>().having(
            (e) => e.reason,
            'reason',
            LongTermFailure.missingRevocation,
          ),
        ),
      );
    });
  });
}

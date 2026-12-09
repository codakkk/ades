// Ticket 16: replays every saved fuzzer finding (fixtures/fuzz/regressions)
// and a short deterministic fuzz burst. Seam 1 (public validation API).
@TestOn('vm')
library;

import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:ades/ades.dart';
import 'package:test/test.dart';

import 'support/fuzz_engine.dart';
import 'support/tier1.dart';
import 'support/tier1_data.g.dart' show tier1Base64;

Validator _validator() => Validator(
  trustAnchors: [
    TrustAnchor.fromDer(tier1('pki/rsa2048/root.der')),
    TrustAnchor.fromDer(tier1('pki/p256/root.der')),
  ],
  certificatePool: [
    tier1('pki/rsa2048/intermediate.der'),
    tier1('pki/p256/intermediate.der'),
  ],
);

final _btSig = tier1('signatures/ours/rsa2048-qsign-bt.p7m');
final _btToken = timestampTokenOf(tier1('sources/rsa2048-bt.tsr'));

TimeRevocationSeeds _timeSeeds() {
  final names = tier1Base64.keys.where((k) => k.startsWith('sources/'));
  return TimeRevocationSeeds(
    signature: _btSig,
    token: _btToken,
    ocsp: [
      for (final k in names)
        if (k.contains('-ocsp-') && k.endsWith('.der')) tier1(k),
    ],
    crls: [
      for (final k in names)
        if (k.endsWith('.crl')) tier1(k),
    ],
  );
}

Validator _timeValidator(RevocationSource? source) => Validator(
  trustAnchors: [TrustAnchor.fromDer(tier1('pki/rsa2048/root.der'))],
  certificatePool: [tier1('pki/rsa2048/intermediate.der')],
  revocationSource: source,
);

void main() {
  final dir = Directory('../../fixtures/fuzz/regressions');
  final files = dir.existsSync()
      ? (dir
            .listSync()
            .whereType<File>()
            .where((f) => f.path.endsWith('.bin'))
            .toList()
          ..sort((a, b) => a.path.compareTo(b.path)))
      : <File>[];

  group('saved fuzzer findings', () {
    for (final f in files) {
      test(f.uri.pathSegments.last, () async {
        final parts = f.uri.pathSegments.last.split('-');
        final target = parts.length == 3 ? parts[1] : 'signature';
        final f0 = target == 'signature'
            ? await checkInput(
                _validator(),
                f.readAsBytesSync(),
                detachedContent: tier1('content/hello.txt'),
              )
            : await replayTarget(
                target,
                f.readAsBytesSync(),
                _timeSeeds(),
                _timeValidator,
              );
        expect(f0, isNull, reason: '$f0');
      });
    }
  });

  test('fixed-seed fuzz burst over the tier-1 corpus finds nothing', () async {
    final seeds = <Uint8List>[
      for (final k in tier1Base64.keys)
        if (k.startsWith('signatures/') &&
            (k.endsWith('.p7m') || k.endsWith('.p7s')))
          tier1(k),
    ];
    final r = Random(16);
    final v = _validator();
    for (var i = 0; i < 300; i++) {
      final input = mutate(r, seeds[r.nextInt(seeds.length)], seeds);
      final f = await checkInput(
        v,
        input,
        detachedContent: tier1('content/hello.txt'),
        chunkSize: 1 + r.nextInt(64),
      );
      expect(f, isNull, reason: 'iteration $i: $f');
    }
  });

  group('time and revocation targets', () {
    final sig = _btSig, token = _btToken;

    test('a spliced timestamp token keeps the signature well-formed', () {
      final at = indexOfBytes(sig, token);
      expect(at, greaterThan(0), reason: 'token embedded in the B-T fixture');
      expect(replaceDer(sig, at, token.length, token), sig);
      final longer = Uint8List.fromList([...token, 0, 0, 0]);
      final spliced = replaceDer(sig, at, token.length, longer);
      expect(spliced.length, greaterThanOrEqualTo(sig.length + 3));
      expect(indexOfBytes(spliced, longer), at);
    });

    test('fixed-seed burst over tokens, OCSP responses and CRLs', () async {
      final seeds = _timeSeeds();
      final r = Random(17);
      for (var i = 0; i < 300; i++) {
        final f = await checkTimeAndRevocation(r, seeds, _timeValidator);
        expect(f, isNull, reason: 'iteration $i: $f');
      }
    });
  });
}

// Mutation fuzzer core for seam 1 (public validation entry points). No dart:io,
// so the replay test and the nightly tool share it. See tool/validation_fuzz.dart.
import 'dart:async';
import 'dart:math';
import 'dart:typed_data';

import 'package:ades/ades.dart';

/// Outcome of running one input through every public validation entry point.
class FuzzFinding {
  FuzzFinding(this.kind, this.message, {this.target = 'signature', this.input});

  /// What the bytes in [input] are: `signature` (the default), `token`
  /// (a signature with a mutated embedded timestamp token), `ocsp` or `crl`
  /// (a mutated response served through a revocation source).
  final String target;
  final Uint8List? input;

  /// `crash` (an exception escaped), `slow` (over the time budget), or
  /// `memory` (over the memory budget; set by the tool).
  final String kind;
  final String message;
  @override
  String toString() => '$kind: $message';
}

/// Runs [input] through `validate`, `validate(detachedContent:)` and
/// `validateStream` (chunked by [chunkSize]). Returns a finding or null.
///
/// Invariant: validation never throws, whatever the bytes, and stays inside
/// [timeBudget].
Future<FuzzFinding?> checkInput(
  Validator validator,
  Uint8List input, {
  Uint8List? detachedContent,
  int chunkSize = 7,
  Duration timeBudget = const Duration(seconds: 5),
  DateTime? validationTime,
}) async {
  final time = validationTime ?? DateTime.utc(2026, 11, 10);
  final sw = Stopwatch()..start();
  String? mode;
  try {
    mode = 'validate';
    await validator.validate(input, validationTime: time);
    if (detachedContent != null) {
      mode = 'validate(detachedContent)';
      await validator.validate(
        input,
        detachedContent: detachedContent,
        validationTime: time,
      );
    }
    mode = 'validateStream(chunk=$chunkSize)';
    await validator.validateStream(
      _chunks(input, chunkSize),
      validationTime: time,
    );
  } catch (e, st) {
    return FuzzFinding('crash', '$mode threw ${e.runtimeType}: $e\n$st');
  }
  sw.stop();
  if (sw.elapsed > timeBudget) {
    return FuzzFinding(
      'slow',
      '${sw.elapsedMilliseconds} ms > ${timeBudget.inMilliseconds} ms',
    );
  }
  return null;
}

Stream<List<int>> _chunks(Uint8List b, int size) async* {
  for (var i = 0; i < b.length; i += size) {
    yield Uint8List.sublistView(b, i, min(i + size, b.length));
  }
}

/// Mutates [seed] (copying it), optionally splicing from [others].
Uint8List mutate(Random r, Uint8List seed, List<Uint8List> others) {
  var b = Uint8List.fromList(seed);
  final rounds = 1 + r.nextInt(4);
  for (var i = 0; i < rounds; i++) {
    b = _mutateOnce(r, b, others);
  }
  return b;
}

const _interesting = [
  0x00, 0x01, 0x7f, 0x80, 0x81, 0x82, 0x84, 0xff, //
  0x30, 0x31, 0xa0, 0x04, 0x02, 0x06, 0x05,
];

/// Offsets of tag/length bytes of well-formed-looking TLVs (best effort).
List<int> _headerOffsets(Uint8List b) {
  final out = <int>[];
  void walk(int start, int end, int depth) {
    var p = start;
    while (p + 2 <= end && depth < 20) {
      out.add(p);
      out.add(p + 1);
      final l = b[p + 1];
      var hl = 2;
      int len;
      if (l < 0x80) {
        len = l;
      } else {
        final n = l & 0x7f;
        if (n == 0 || n > 3 || p + 2 + n > end) return;
        len = 0;
        for (var i = 0; i < n; i++) {
          len = (len << 8) | b[p + 2 + i];
        }
        hl = 2 + n;
      }
      final cEnd = p + hl + len;
      if (cEnd > end) return;
      if (b[p] & 0x20 != 0) walk(p + hl, cEnd, depth + 1);
      p = cEnd;
    }
  }

  walk(0, b.length, 0);
  return out;
}

Uint8List _mutateOnce(Random r, Uint8List b, List<Uint8List> others) {
  if (b.isEmpty) return Uint8List.fromList([r.nextInt(256)]);
  int pos() => r.nextInt(b.length);
  switch (r.nextInt(12)) {
    case 0: // bit flip
      b[pos()] ^= 1 << r.nextInt(8);
      return b;
    case 1: // random byte
      b[pos()] = r.nextInt(256);
      return b;
    case 2: // interesting byte at a header position
      final h = _headerOffsets(b);
      b[h.isEmpty ? pos() : h[r.nextInt(h.length)]] =
          _interesting[r.nextInt(_interesting.length)];
      return b;
    case 3: // truncate
      return Uint8List.sublistView(b, 0, r.nextInt(b.length));
    case 4: // delete a range
      final s = pos();
      final e = min(b.length, s + 1 + r.nextInt(16));
      return Uint8List.fromList([...b.sublist(0, s), ...b.sublist(e)]);
    case 5: // insert random bytes
      final s = pos();
      return Uint8List.fromList([
        ...b.sublist(0, s),
        ...List.generate(1 + r.nextInt(8), (_) => r.nextInt(256)),
        ...b.sublist(s),
      ]);
    case 6: // duplicate a range
      final s = pos();
      final e = min(b.length, s + 1 + r.nextInt(64));
      return Uint8List.fromList([
        ...b.sublist(0, e),
        ...b.sublist(s, e),
        ...b.sublist(e),
      ]);
    case 7: // splice from another seed
      final o = others[r.nextInt(others.length)];
      if (o.isEmpty) return b;
      final s = pos();
      final os = r.nextInt(o.length);
      final oe = min(o.length, os + 1 + r.nextInt(128));
      return Uint8List.fromList([
        ...b.sublist(0, s),
        ...o.sublist(os, oe),
        ...b.sublist(min(b.length, s + (oe - os))),
      ]);
    case 8: // extreme or indefinite length at a header
      final h = _headerOffsets(b);
      if (h.isEmpty) return b;
      final p = h[r.nextInt(h.length)];
      final lenForm = const [
        [0x84, 0xff, 0xff, 0xff, 0xff],
        [0x88, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        [0x82, 0xff, 0xff],
        [0x80], // indefinite
      ][r.nextInt(4)];
      return Uint8List.fromList([
        ...b.sublist(0, min(b.length, p + 1)),
        ...lenForm,
        ...b.sublist(min(b.length, p + 2)),
      ]);
    case 9: // wrap the rest in extra indefinite constructed headers
      final s = pos();
      final deep = r.nextInt(3) == 0 ? 80 : 1 + r.nextInt(3);
      final pre = <int>[];
      for (var i = 0; i < deep; i++) {
        pre.addAll(r.nextBool() ? [0x30, 0x80] : [0xa0, 0x80]);
      }
      return Uint8List.fromList([...b.sublist(0, s), ...pre, ...b.sublist(s)]);
    case 10: // trailing garbage / EOC
      return Uint8List.fromList([
        ...b,
        ...List.generate(
          1 + r.nextInt(6),
          (_) => r.nextBool() ? 0 : r.nextInt(256),
        ),
      ]);
    default: // swap two header bytes (tag/length confusion)
      final h = _headerOffsets(b);
      if (h.length < 2) return b;
      final a = h[r.nextInt(h.length)], c = h[r.nextInt(h.length)];
      final t = b[a];
      b[a] = b[c];
      b[c] = t;
      return b;
  }
}

// ---- Time and revocation targets (ticket 17) ----

/// Serves [data] for every certificate asked about.
class FuzzRevocationSource implements RevocationSource {
  FuzzRevocationSource(this.data);
  final List<RevocationData> data;
  @override
  Future<List<RevocationData>> fetch(RevocationRequest request) async => data;
}

/// Replaces `doc[at, at+oldLen)` with [repl] and fixes the length of every
/// enclosing definite-length element, so a mutated sub-structure (a
/// timestamp token) still sits inside a well-formed signature.
Uint8List replaceDer(Uint8List doc, int at, int oldLen, Uint8List repl) {
  // Enclosing elements, outermost first: (header start, header length, value length).
  final chain = <(int, int, int)>[];
  var p = 0, end = doc.length;
  while (p + 2 <= end) {
    final l = doc[p + 1];
    var hl = 2, len = l;
    if (l >= 0x80) {
      final n = l & 0x7f;
      if (n == 0 || n > 4 || p + 2 + n > end) break;
      len = 0;
      for (var i = 0; i < n; i++) {
        len = (len << 8) | doc[p + 2 + i];
      }
      hl = 2 + n;
    }
    if (p + hl + len > end) break;
    if (at < p + hl || at + oldLen > p + hl + len || p == at) break;
    chain.add((p, hl, len));
    p += hl;
    end = p + len;
  }
  var out = Uint8List.fromList([
    ...doc.sublist(0, at),
    ...repl,
    ...doc.sublist(at + oldLen),
  ]);
  var delta = repl.length - oldLen;
  for (final (start, hl, len) in chain.reversed) {
    final nl = len + delta;
    final nb = (nl.bitLength + 7) ~/ 8;
    final lenBytes = nl < 0x80
        ? [nl]
        : [0x80 | nb, for (var s = nb - 1; s >= 0; s--) (nl >> (8 * s)) & 0xff];
    out = Uint8List.fromList([
      ...out.sublist(0, start + 1),
      ...lenBytes,
      ...out.sublist(start + hl),
    ]);
    delta += lenBytes.length + 1 - hl;
  }
  return out;
}

/// Index of [needle] in [hay], or -1.
int indexOfBytes(Uint8List hay, Uint8List needle) {
  outer:
  for (var i = 0; i + needle.length <= hay.length; i++) {
    for (var j = 0; j < needle.length; j++) {
      if (hay[i + j] != needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

int _be(Uint8List b, int at, int n) {
  var v = 0;
  for (var i = 0; i < n; i++) {
    v = (v << 8) | b[at + i];
  }
  return v;
}

/// The token (second element) of a DER `TimeStampResp`.
Uint8List timestampTokenOf(Uint8List tsr) {
  final p = tsr[1] < 0x80 ? 2 : 2 + (tsr[1] & 0x7f); // after the outer header
  final l = tsr[p + 1];
  final status = l < 0x80 ? 2 + l : 2 + (l & 0x7f) + _be(tsr, p + 2, l & 0x7f);
  return Uint8List.sublistView(tsr, p + status);
}

/// Seeds for [checkTimeAndRevocation]. [signature] embeds [token].
class TimeRevocationSeeds {
  TimeRevocationSeeds({
    required this.signature,
    required this.token,
    required this.ocsp,
    required this.crls,
  });
  final Uint8List signature, token;
  final List<Uint8List> ocsp, crls;
}

/// One random round against the timestamp, OCSP and CRL parsers: mutates the
/// embedded timestamp token (spliced back into [seeds].signature), or feeds
/// a mutated OCSP response or CRL through a revocation source, and runs the
/// result through every public validation entry point.
Future<FuzzFinding?> checkTimeAndRevocation(
  Random r,
  TimeRevocationSeeds seeds,
  Validator Function(RevocationSource? source) validatorFor, {
  Duration timeBudget = const Duration(seconds: 5),
}) async {
  if (r.nextInt(3) == 0) {
    final at = indexOfBytes(seeds.signature, seeds.token);
    final token = mutate(r, seeds.token, [seeds.token]);
    final input = at < 0
        ? seeds.signature
        : replaceDer(seeds.signature, at, seeds.token.length, token);
    return _tag(
      await checkInput(
        validatorFor(null),
        input,
        chunkSize: 1 + r.nextInt(64),
        timeBudget: timeBudget,
      ),
      'token',
      input,
    );
  }
  final ocsp = r.nextBool();
  final pool = ocsp ? seeds.ocsp : seeds.crls;
  final der = mutate(r, pool[r.nextInt(pool.length)], pool);
  final kind = ocsp ? RevocationKind.ocsp : RevocationKind.crl;
  return _tag(
    await checkInput(
      validatorFor(FuzzRevocationSource([RevocationData(kind, der)])),
      seeds.signature,
      chunkSize: 1 + r.nextInt(64),
      timeBudget: timeBudget,
    ),
    ocsp ? 'ocsp' : 'crl',
    der,
  );
}

FuzzFinding? _tag(FuzzFinding? f, String target, Uint8List input) => f == null
    ? null
    : FuzzFinding(f.kind, f.message, target: target, input: input);

/// Replays a saved finding of the given [target] (see [FuzzFinding.target]).
Future<FuzzFinding?> replayTarget(
  String target,
  Uint8List bytes,
  TimeRevocationSeeds seeds,
  Validator Function(RevocationSource? source) validatorFor,
) {
  switch (target) {
    case 'ocsp' || 'crl':
      final kind = target == 'ocsp' ? RevocationKind.ocsp : RevocationKind.crl;
      return checkInput(
        validatorFor(FuzzRevocationSource([RevocationData(kind, bytes)])),
        seeds.signature,
      );
    default:
      return checkInput(validatorFor(null), bytes);
  }
}

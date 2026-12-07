import 'dart:io';
import 'dart:typed_data';

/// Our request, written by OpenSSL: `openssl ts -query -in` reads the request
/// our code built and writes it back with OpenSSL's own encoder, so the
/// fixture under `sources/` is OpenSSL's output (ADR-0010). The two must agree
/// byte for byte, which also checks our encoder. Returns the fixture.
File opensslQuery(
  String openssl,
  Directory work,
  Directory fixtures,
  Uint8List ours,
  String name,
) {
  final input = File('${work.path}/$name-ours.tsq')..writeAsBytesSync(ours);
  final out = File('${fixtures.path}/sources/$name.tsq');
  final r = Process.runSync(openssl, [
    'ts',
    '-query',
    '-in',
    input.path,
    '-out',
    out.path,
  ]);
  if (r.exitCode != 0) {
    throw StateError('openssl ts -query failed: ${r.stderr}');
  }
  final theirs = out.readAsBytesSync();
  var same = theirs.length == ours.length;
  for (var i = 0; same && i < ours.length; i++) {
    same = theirs[i] == ours[i];
  }
  if (!same) {
    throw StateError('OpenSSL encodes the request differently from ades');
  }
  return out;
}

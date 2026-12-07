// RFC 3161 codec against OpenSSL-made fixtures (fixtures/tier1/sources).
import 'dart:typed_data';

import 'package:ades/ades.dart';
import 'package:ades/src/timestamp/rfc3161.dart';
import 'package:test/test.dart';

import 'support/tier1.dart';

Uint8List _unhex(String h) => Uint8List.fromList([
  for (var i = 0; i < h.length; i += 2)
    int.parse(h.substring(i, i + 2), radix: 16),
]);

void main() {
  // sha256 of fixtures/tier1/content/hello.txt, from `shasum -a 256`.
  final helloSha256 = _unhex(
    '0b3f68c28c2edfcd076efad252b91cd59bf38b82bfcd54adbe708f7d4e5de9b4',
  );

  test('a request equals the one OpenSSL builds', () {
    final req = buildTimeStampReq(
      algorithm: DigestAlgorithm.sha256,
      imprint: helloSha256,
    );
    expect(req, tier1('sources/rsa2048-hello.tsq'));
  });

  test('a response is read: status and token', () {
    final resp = parseTimeStampResp(tier1('sources/rsa2048-hello.tsr'));
    expect(resp.granted, isTrue);
    expect(resp.token, isNotNull);
  });

  test('a malformed response is a FormatException', () {
    expect(
      () => parseTimeStampResp(Uint8List.fromList([1, 2, 3])),
      throwsFormatException,
    );
  });
}

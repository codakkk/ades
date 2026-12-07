@TestOn('vm')
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:ades/ades.dart';
import 'package:ades_online/ades_online.dart';
import 'package:ades_soft/ades_soft.dart';
import 'package:http/http.dart' as http;
import 'package:test/test.dart';

const _tier1 = '../../fixtures/tier1';
Uint8List _file(String p) => File('$_tier1/$p').readAsBytesSync();

void main() {
  final tsq = _file('sources/rsa2048-hello.tsq');
  final tsr = _file('sources/rsa2048-hello.tsr');
  late HttpServer server;
  late Uri url;
  tearDown(() => server.close(force: true));

  /// A local HTTP responder; [handler] decides the answer.
  Future<void> serve(
    FutureOr<void> Function(HttpRequest, List<int> body) handler,
  ) async {
    server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    url = Uri.parse('http://127.0.0.1:${server.port}/tsa');
    server.listen((r) async {
      final body = await r.fold<List<int>>([], (a, b) => a..addAll(b));
      await handler(r, body);
      await r.response.close();
    });
  }

  test('posts the request and returns the response bytes', () async {
    late HttpRequest seen;
    late List<int> seenBody;
    await serve((r, b) {
      seen = r;
      seenBody = b;
      r.response.add(tsr);
    });
    final out = await HttpTimestampSource(url).timestamp(tsq);
    expect(out, tsr);
    expect(seenBody, tsq);
    expect(seen.method, 'POST');
    expect(seen.headers.contentType?.mimeType, 'application/timestamp-query');
  });

  test('sends basic auth and custom headers', () async {
    late HttpRequest seen;
    await serve((r, b) {
      seen = r;
      r.response.add(tsr);
    });
    await HttpTimestampSource(
      url,
      username: 'u',
      password: 'p',
      headers: {'x-key': 'k'},
    ).timestamp(tsq);
    expect(
      seen.headers.value('authorization'),
      'Basic ${base64.encode(utf8.encode('u:p'))}',
    );
    expect(seen.headers.value('x-key'), 'k');
  });

  test('an HTTP error fails', () async {
    await serve((r, b) => r.response.statusCode = 503);
    await expectLater(
      HttpTimestampSource(url).timestamp(tsq),
      throwsA(isA<HttpTimestampException>()),
    );
  });

  test('a slow TSA times out', () async {
    await serve((r, b) => Future<void>.delayed(const Duration(seconds: 2)));
    await expectLater(
      HttpTimestampSource(
        url,
        timeout: const Duration(milliseconds: 200),
      ).timestamp(tsq),
      throwsA(isA<TimeoutException>()),
    );
  });

  test('a response over the size limit fails', () async {
    await serve((r, b) => r.response.add(tsr));
    await expectLater(
      HttpTimestampSource(url, maxResponseBytes: 100).timestamp(tsq),
      throwsA(isA<HttpTimestampException>()),
    );
  });

  test('uses the caller-supplied client', () async {
    await serve((r, b) => r.response.add(tsr));
    final spy = _Spy();
    await HttpTimestampSource(url, client: spy).timestamp(tsq);
    expect(spy.sent, 1);
    expect(spy.closed, isFalse);
  });

  group('through Cades.complete', () {
    final cred = SoftSigningCredential.fromPem(
      privateKeyPem: File(
        '$_tier1/pki/rsa2048/leaf-qsign.key',
      ).readAsStringSync(),
      certificatesPem: File(
        '$_tier1/pki/rsa2048/leaf-qsign.pem',
      ).readAsStringSync(),
    );
    final doc = _file('content/hello.txt');
    final bt = _file('sources/rsa2048-bt.tsr');
    final nonce = BigInt.parse('1311768467463790320');

    Future<Uint8List> complete(BigInt n) async {
      final c = _ChainCred(cred, [_file('pki/rsa2048/intermediate.der')]);
      final draft = await Cades.prepareEnveloping(
        document: doc,
        credential: c,
        signingTime: DateTime.utc(2026, 6, 1, 12),
      );
      return Cades.complete(
        draft: draft,
        value: await c.sign(await draft.signRequest()),
        document: doc,
        timestampSource: HttpTimestampSource(url),
        timestampNonce: n,
      );
    }

    Matcher fails(TimestampFailure f) =>
        throwsA(isA<TimestampException>().having((e) => e.reason, 'reason', f));

    test('matching nonce succeeds', () async {
      await serve((r, b) => r.response.add(bt));
      expect(
        await complete(nonce),
        _file('signatures/ours/rsa2048-qsign-bt.p7m'),
      );
    });

    test('wrong nonce is refused', () async {
      await serve((r, b) => r.response.add(bt));
      await expectLater(
        complete(BigInt.from(42)),
        fails(TimestampFailure.wrongNonce),
      );
    });

    test('malformed response is refused', () async {
      await serve((r, b) => r.response.add([1, 2, 3]));
      await expectLater(
        complete(nonce),
        fails(TimestampFailure.malformedResponse),
      );
    });

    test('HTTP error is a source failure', () async {
      await serve((r, b) => r.response.statusCode = 500);
      await expectLater(complete(nonce), fails(TimestampFailure.sourceFailed));
    });
  });
}

class _Spy extends http.BaseClient {
  final _inner = http.Client();
  int sent = 0;
  bool closed = false;
  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) {
    sent++;
    return _inner.send(request);
  }

  @override
  void close() => closed = true;
}

/// Adds the intermediate to the credential's chain, like the core tests.
class _ChainCred extends SigningCredential {
  _ChainCred(this._inner, this._chain);
  final SoftSigningCredential _inner;
  final List<Uint8List> _chain;
  @override
  List<SignatureAlgorithm> get supportedAlgorithms =>
      _inner.supportedAlgorithms;
  @override
  Future<Uint8List> get certificate => _inner.certificate;
  @override
  Future<List<Uint8List>> get chain async => _chain;
  @override
  Future<SignatureValue> sign(SignRequest r) => _inner.sign(r);
}

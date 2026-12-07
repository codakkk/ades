import 'dart:io';

import 'package:stream_channel/stream_channel.dart';

/// Hybrid server for web_smoke_test.dart: answers the fixture request with
/// the fixture response, with CORS headers.
Future<void> hybridMain(StreamChannel<Object?> channel) async {
  const dir = '../../fixtures/tier1/sources';
  final tsq = File('$dir/rsa2048-hello.tsq').readAsBytesSync();
  final tsr = File('$dir/rsa2048-hello.tsr').readAsBytesSync();
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  server.listen((r) async {
    r.response.headers
      ..set('access-control-allow-origin', '*')
      ..set('access-control-allow-headers', '*');
    if (r.method == 'POST') {
      await r.drain<void>();
      r.response.add(tsr);
    }
    await r.response.close();
  });
  channel.sink
    ..add('http://127.0.0.1:${server.port}/tsa')
    ..add(tsq)
    ..add(tsr);
  await channel.stream.drain<void>();
  await server.close(force: true);
}

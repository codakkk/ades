// Runs on the VM and in a browser. A hybrid server (VM side) plays the TSA
// with CORS enabled and sends the expected response back over the channel.
import 'dart:typed_data';

import 'package:ades_online/ades_online.dart';
import 'package:test/test.dart';

void main() {
  test('gets a response from a TSA over HTTP (VM and browser)', () async {
    final channel = spawnHybridUri('web_smoke_server.dart');
    final m = await channel.stream.take(3).toList();
    final url = Uri.parse(m[0] as String);
    final tsr = Uint8List.fromList((m[2] as List).cast<int>());
    final tsq = Uint8List.fromList((m[1] as List).cast<int>());
    final out = await HttpTimestampSource(url).timestamp(tsq);
    expect(out, tsr);
  });
}

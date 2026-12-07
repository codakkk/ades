import 'dart:async';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

/// A server answered, but not with a usable response (HTTP error, too large,
/// not what was asked for).
final class HttpSourceException implements Exception {
  const HttpSourceException(this.message);
  final String message;
  @override
  String toString() => 'HttpSourceException: $message';
}

/// Sends [request] with [client] and returns the body. The [timeout] covers
/// the whole exchange, body included; a body longer than [maxBytes] fails
/// whether or not the server declares its length. Throws
/// [HttpSourceException] or [TimeoutException].
Future<Uint8List> fetchLimited(
  http.Client client,
  http.Request request, {
  required Duration timeout,
  required int maxBytes,
}) => _fetch(client, request, maxBytes).timeout(timeout);

Future<Uint8List> _fetch(
  http.Client client,
  http.Request request,
  int maxBytes,
) async {
  final response = await client.send(request);
  final length = response.contentLength;
  final String? refusal;
  if (response.statusCode < 200 || response.statusCode > 299) {
    refusal = '${request.url} answered ${response.statusCode}';
  } else if (length != null && length > maxBytes) {
    refusal = 'the response from ${request.url} is too large';
  } else {
    refusal = null;
  }
  if (refusal != null) {
    unawaited(response.stream.listen(null).cancel());
    throw HttpSourceException(refusal);
  }
  final out = BytesBuilder(copy: false);
  await for (final chunk in response.stream) {
    out.add(chunk);
    if (out.length > maxBytes) {
      throw HttpSourceException(
        'the response from ${request.url} is too large',
      );
    }
  }
  return out.takeBytes();
}

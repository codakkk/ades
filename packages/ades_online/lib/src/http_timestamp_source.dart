import 'dart:convert';
import 'dart:typed_data';

import 'package:ades/ades.dart';
import 'package:http/http.dart' as http;

import 'http_fetch.dart';

/// A [TimestampSource] that POSTs the `TimeStampReq` to an RFC 3161 TSA over
/// HTTP. It only carries bytes; the core builds the request (with a nonce)
/// and checks the response, nonce included.
final class HttpTimestampSource implements TimestampSource {
  /// [client] is used if given, and is not closed by this source. Without
  /// one, a client is made for each call.
  HttpTimestampSource(
    this.url, {
    this.username,
    this.password,
    this.headers = const {},
    this.timeout = const Duration(seconds: 30),
    this.maxResponseBytes = 1 << 20,
    this.client,
  });

  final Uri url;

  /// Basic auth credentials, sent when [username] is not null.
  final String? username;
  final String? password;

  /// Extra request headers (they override the defaults).
  final Map<String, String> headers;

  /// Covers the whole exchange, body included.
  final Duration timeout;

  /// A longer response fails, whether or not the TSA declares its length.
  final int maxResponseBytes;

  final http.Client? client;

  @override
  Future<Uint8List> timestamp(Uint8List timeStampReq) async {
    final c = client ?? http.Client();
    try {
      return await _post(c, timeStampReq);
    } finally {
      if (client == null) c.close();
    }
  }

  Future<Uint8List> _post(http.Client c, Uint8List body) {
    final credentials = base64.encode(
      utf8.encode('$username:${password ?? ''}'),
    );
    final request = http.Request('POST', url)
      ..headers.addAll({
        'content-type': 'application/timestamp-query',
        'accept': 'application/timestamp-reply',
        if (username != null) 'authorization': 'Basic $credentials',
        ...headers,
      })
      ..bodyBytes = body;
    return fetchLimited(
      c,
      request,
      timeout: timeout,
      maxBytes: maxResponseBytes,
    );
  }
}

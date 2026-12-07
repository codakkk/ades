# ades_online

HTTP implementations of the `ades` source interfaces (ADR-0011), on
`package:http`. Works on the VM and in the browser.

```dart
final source = HttpTimestampSource(
  Uri.parse('https://tsa.example/ts'),
  username: 'user', // optional basic auth
  password: 'secret',
  headers: {'x-api-key': '...'}, // optional
  timeout: const Duration(seconds: 20),
  maxResponseBytes: 64 * 1024,
  // client: myHttpClient, // optional; not closed by the source
);
final p7m = await Cades.complete(
  draft: draft, value: value, document: doc, timestampSource: source);
```

The core builds the request with a random nonce and checks the response
(imprint, nonce, token signature, TSA certificate). The source only carries
the bytes, so any failure here surfaces as `TimestampFailure.sourceFailed`.

## CORS in the browser

A browser app can only call a TSA that answers CORS preflight and allows your
origin and the headers you send (`content-type: application/timestamp-query`,
plus `authorization` or custom headers). Most public and Italian TSAs do not.
If yours does not, call it through a proxy you control, or from a server.
Basic auth credentials in a browser app are visible to its users.

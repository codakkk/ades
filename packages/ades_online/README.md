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

## Revocation data and issuer certificates

```dart
final validator = Validator(
  trustAnchors: anchors,
  revocationSource: HttpRevocationSource(), // opt-in: nothing is fetched otherwise
);
final issuers = HttpCertificateSource(
  onWarning: (url, message) => log('$url: $message'),
);
```

`HttpRevocationSource` reads the OCSP responder (AIA) and CRL distribution
point URIs of the certificate (`X509Certificate.ocspUrls` / `crlUrls`). It asks
OCSP first (POST, or GET with `ocspMethod: OcspMethod.get`, optional
`useNonce`) and fetches a CRL only if OCSP gave nothing (`crl: false` turns
that off). CRLs are capped by `maxCrlBytes` (10 MiB), OCSP responses by
`maxOcspBytes`; `timeout` covers each request. It returns nothing for a
certificate with no `http(s)` location and throws when locations exist and all
failed. `fallbackOcspUrls` / `fallbackCrlUrls` serve certificates that name
none.

`HttpCertificateSource` fetches the `caIssuers` URL of the AIA extension. It
accepts DER and PEM bodies; PEM is converted to DER and reported to
`onWarning`. CRL, OCSP and AIA servers often do not send CORS headers, so in a
browser use a proxy you control.

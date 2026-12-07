import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:ades/ades.dart';
import 'package:http/http.dart' as http;

import 'http_fetch.dart';

/// How an OCSP request is sent (RFC 6960 A.1).
enum OcspMethod {
  /// POST the DER request: works with every responder.
  post,

  /// GET `{url}/{base64url request}`, which caches better; used when the
  /// request is small enough (255 bytes, RFC 5019), POST otherwise.
  get,
}

/// A [RevocationSource] that asks the OCSP responders (AIA extension) and
/// fetches the CRLs (CRL distribution points) a certificate names. It only
/// carries bytes: the validator decides whether the data is acceptable.
///
/// OCSP and CRL are both asked, and everything obtained is returned: the
/// validator and B-LT creation pick (a stale OCSP answer must not hide a
/// fresh CRL). Per kind, locations are tried in order until one answers.
/// Returns nothing when the certificate names no location; throws when
/// locations exist and every one of them failed.
final class HttpRevocationSource implements RevocationSource {
  /// [client] is used if given, and is not closed by this source. Without
  /// one, a client is made for each call.
  HttpRevocationSource({
    this.client,
    this.timeout = const Duration(seconds: 30),
    this.maxOcspBytes = 1 << 20,
    this.maxCrlBytes = 10 << 20,
    this.ocspMethod = OcspMethod.post,
    this.useNonce = false,
    this.crl = true,
    this.headers = const {},
    this.fallbackOcspUrls = const [],
    this.fallbackCrlUrls = const [],
  });

  final http.Client? client;

  /// For each request, body included.
  final Duration timeout;

  /// A longer OCSP response fails.
  final int maxOcspBytes;

  /// A longer CRL fails. The CRL is read whole, so this bounds memory.
  final int maxCrlBytes;

  final OcspMethod ocspMethod;

  /// Sends a random nonce and refuses a response that does not echo it.
  /// Many responders (and every caching one) do not support nonces.
  final bool useNonce;

  /// Also fetch CRLs, which can be large ([maxCrlBytes]).
  final bool crl;

  /// Extra request headers.
  final Map<String, String> headers;

  /// Used for a certificate that names no OCSP responder / CRL location.
  final List<Uri> fallbackOcspUrls;
  final List<Uri> fallbackCrlUrls;

  @override
  Future<List<RevocationData>> fetch(RevocationRequest request) async {
    final c = client ?? http.Client();
    try {
      final cert = request.certificate;
      final ocsp = _web(
        cert.ocspUrls.isEmpty ? fallbackOcspUrls : cert.ocspUrls,
      );
      final crls = crl
          ? _web(cert.crlUrls.isEmpty ? fallbackCrlUrls : cert.crlUrls)
          : const <Uri>[];
      final failures = <Object>[];
      final out = <RevocationData>[];
      if (ocsp.isNotEmpty) {
        final nonce = useNonce ? _nonce() : null;
        final body = await buildOcspRequest(cert, request.issuer, nonce: nonce);
        for (final url in ocsp) {
          try {
            final der = await _askOcsp(c, url, body, nonce);
            out.add(RevocationData(RevocationKind.ocsp, der));
            break;
          } on Exception catch (e) {
            failures.add(e);
          }
        }
      }
      for (final url in crls) {
        try {
          final der = await fetchLimited(
            c,
            http.Request('GET', url)
              ..headers.addAll(_headers('application/pkix-crl')),
            timeout: timeout,
            maxBytes: maxCrlBytes,
          );
          out.add(RevocationData(RevocationKind.crl, _der(der, url)));
          break;
        } on Exception catch (e) {
          failures.add(e);
        }
      }
      if (out.isNotEmpty) return out;
      if (failures.isNotEmpty) throw failures.last;
      return const [];
    } finally {
      if (client == null) c.close();
    }
  }

  Future<Uint8List> _askOcsp(
    http.Client c,
    Uri url,
    Uint8List body,
    Uint8List? nonce,
  ) async {
    final encoded = base64Url.encode(body);
    final get = ocspMethod == OcspMethod.get && encoded.length <= 255;
    final http.Request r;
    if (get) {
      final base = url.path.endsWith('/') ? url.path : '${url.path}/';
      r = http.Request('GET', url.replace(path: base + encoded));
    } else {
      r = http.Request('POST', url)
        ..headers['content-type'] = 'application/ocsp-request'
        ..bodyBytes = body;
    }
    r.headers.addAll(_headers('application/ocsp-response'));
    final der = _der(
      await fetchLimited(c, r, timeout: timeout, maxBytes: maxOcspBytes),
      url,
    );
    if (nonce != null && !_equal(ocspResponseNonce(der), nonce)) {
      throw HttpSourceException('$url did not echo the nonce');
    }
    return der;
  }

  Map<String, String> _headers(String accept) => {'accept': accept, ...headers};

  // The nonce must be in the signed responseExtensions: bytes elsewhere (the
  // unsigned certs, say) are what a replayed response with a forged echo has.
  static bool _equal(Uint8List? a, Uint8List b) {
    if (a == null || a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }

  static Uint8List _nonce() {
    final r = Random.secure();
    return Uint8List.fromList(List.generate(16, (_) => r.nextInt(256)));
  }
}

/// A [CertificateSource] that fetches the issuer certificate from the
/// caIssuers URIs of the AIA extension. It accepts a DER body and a PEM body
/// (some CAs serve PEM under a `.cer` URL); a PEM body is converted to DER
/// and reported through [onWarning].
///
/// Gives nothing when the certificate names no caIssuers location; throws
/// when locations exist and none gave a certificate.
final class HttpCertificateSource implements CertificateSource {
  HttpCertificateSource({
    this.client,
    this.timeout = const Duration(seconds: 30),
    this.maxBytes = 1 << 20,
    this.headers = const {},
    this.onWarning,
  });

  final http.Client? client;
  final Duration timeout;
  final int maxBytes;
  final Map<String, String> headers;

  /// Called with the URL and what is wrong with an answer that was used
  /// anyway.
  final void Function(Uri url, String message)? onWarning;

  @override
  Future<List<Uint8List>> issuersOf(X509Certificate certificate) async {
    final urls = _web(certificate.caIssuersUrls);
    if (urls.isEmpty) return const [];
    final c = client ?? http.Client();
    try {
      Object? failure;
      for (final url in urls) {
        try {
          final body = await fetchLimited(
            c,
            http.Request('GET', url)..headers.addAll(headers),
            timeout: timeout,
            maxBytes: maxBytes,
          );
          return [_certificate(body, url)];
        } on Exception catch (e) {
          failure = e;
        }
      }
      throw failure!;
    } finally {
      if (client == null) c.close();
    }
  }

  Uint8List _certificate(Uint8List body, Uri url) {
    var der = body;
    final text = latin1.decode(body, allowInvalid: true);
    final m = RegExp(
      r'-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----',
    ).firstMatch(text);
    if (m != null) {
      try {
        der = base64.decode(m[1]!.replaceAll(RegExp(r'\s'), ''));
      } on FormatException {
        throw HttpSourceException('$url: the PEM body is not base64');
      }
      onWarning?.call(url, 'the certificate was served as PEM, not DER');
    }
    try {
      X509Certificate.parse(der);
    } on FormatException {
      throw HttpSourceException('$url did not serve a certificate');
    }
    return der;
  }
}

List<Uri> _web(List<Uri> urls) => [
  for (final u in urls)
    if ((u.scheme == 'http' || u.scheme == 'https') && u.host.isNotEmpty) u,
];

/// A DER structure starts with a SEQUENCE; anything else (an HTML error page
/// served with 200, say) is refused here instead of reaching the validator.
Uint8List _der(Uint8List body, Uri url) {
  if (body.isEmpty || body[0] != 0x30) {
    throw HttpSourceException('$url did not serve DER');
  }
  return body;
}

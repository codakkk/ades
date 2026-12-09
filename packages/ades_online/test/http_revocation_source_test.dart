@TestOn('vm')
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:ades/ades.dart';
// ignore: implementation_imports
import 'package:ades/src/asn1/asn1.dart';
import 'package:ades_online/ades_online.dart';
import 'package:ades_soft/ades_soft.dart';
import 'package:http/http.dart' as http;
import 'package:test/test.dart';

const _tier1 = '../../fixtures/tier1';
Uint8List _file(String p) => File('$_tier1/$p').readAsBytesSync();
X509Certificate _cert(String n) =>
    X509Certificate.parse(_file('pki/rsa2048/$n.der'));

/// [ocsp] (a DER OCSPResponse) with [nonce] as the id-pkix-ocsp-nonce
/// extension: inside the signed ResponseData when [signed], else only in the
/// unsigned certs. The signature is not valid afterwards; the source does not
/// check it.
Uint8List withNonce(Uint8List ocsp, List<int> nonce, {required bool signed}) {
  final response = decodeDer(ocsp);
  final wrapper = response.children![1].children!.single;
  final basic = decodeDer(wrapper.children![1].asOctetString);
  final parts = [...basic.children!];
  final value = Asn1Element.octetString(
    Asn1Element.octetString(Uint8List.fromList(nonce)).encode(),
  );
  const explicit = Asn1Class.contextSpecific;
  if (signed) {
    parts[0] = Asn1Element.sequence([
      ...parts[0].children!,
      Asn1Element.constructed(const Asn1Tag(explicit, true, 1), [
        Asn1Element.sequence([
          Asn1Element.sequence([
            Asn1Element.oid('1.3.6.1.5.5.7.48.1.2'),
            value,
          ]),
        ]),
      ]),
    ]);
  } else {
    parts
      ..length = 3
      ..add(
        Asn1Element.constructed(const Asn1Tag(explicit, true, 0), [
          Asn1Element.sequence([value]),
        ]),
      );
  }
  return Asn1Element.sequence([
    response.children![0],
    Asn1Element.constructed(const Asn1Tag(explicit, true, 0), [
      Asn1Element.sequence([
        wrapper.children![0],
        Asn1Element.octetString(Asn1Element.sequence(parts).encode()),
      ]),
    ]),
  ]).encode();
}

/// Sends every request to [target] (host and port), whatever its URL says,
/// so the real URLs of a certificate can be served by a local responder.
class _Redirect extends http.BaseClient {
  _Redirect(this.target);
  final Uri target;
  final seen = <Uri>[];
  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) {
    seen.add(request.url);
    final to = http.Request(
      request.method,
      request.url.replace(scheme: 'http', host: target.host, port: target.port),
    )..headers.addAll(request.headers);
    to.bodyBytes = (request as http.Request).bodyBytes;
    return http.Client().send(to);
  }
}

void main() {
  late HttpServer server;
  late _Redirect client;
  final leaf = _cert('leaf-aia');
  final issuer = _cert('intermediate');
  final ocspResponse = _file('sources/rsa2048-ocsp-good-late.der');
  final crl = _file('sources/rsa2048-crl-qsign-good-late.crl');
  tearDown(() => server.close(force: true));

  Future<List<HttpRequest>> serve(
    FutureOr<void> Function(HttpRequest, List<int> body) handler,
  ) async {
    final requests = <HttpRequest>[];
    server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    client = _Redirect(Uri.parse('http://127.0.0.1:${server.port}'));
    server.listen((r) async {
      final body = await r.fold<List<int>>([], (a, b) => a..addAll(b));
      requests.add(r);
      await handler(r, body);
      await r.response.close();
    });
    return requests;
  }

  RevocationRequest request() =>
      RevocationRequest(certificate: leaf, issuer: issuer);

  Future<void> byPath(HttpRequest r, List<int> body) async {
    switch (r.uri.path.startsWith('/ocsp') ? '/ocsp' : r.uri.path) {
      case '/ocsp':
        r.response.add(ocspResponse);
      case '/a.crl':
        r.response.add(crl);
      default:
        r.response.statusCode = 404;
    }
  }

  group('OCSP', () {
    test('POSTs the request to the AIA responder', () async {
      final seen = await serve(byPath);
      final out = await HttpRevocationSource(
        client: client,
        crl: false,
      ).fetch(request());
      expect(out.single.kind, RevocationKind.ocsp);
      expect(out.single.der, ocspResponse);
      expect(seen.single.method, 'POST');
      expect(
        seen.single.headers.contentType?.mimeType,
        'application/ocsp-request',
      );
      expect(client.seen.single, leaf.ocspUrls.single);
    });

    test('the POST body is the OCSP request', () async {
      late List<int> got;
      await serve((r, b) {
        got = b;
        r.response.add(ocspResponse);
      });
      await HttpRevocationSource(client: client, crl: false).fetch(request());
      expect(got, await buildOcspRequest(leaf, issuer));
    });

    test('GET carries the base64url request in the path', () async {
      final seen = await serve(byPath);
      await HttpRevocationSource(
        client: client,
        ocspMethod: OcspMethod.get,
        crl: false,
      ).fetch(request());
      final r = seen.single;
      expect(r.method, 'GET');
      final encoded = Uri.decodeComponent(
        r.uri.path.substring('/ocsp/'.length),
      );
      expect(
        base64.decode(encoded.replaceAll('-', '+').replaceAll('_', '/')),
        await buildOcspRequest(leaf, issuer),
      );
    });

    test('a nonce the response does not echo is refused', () async {
      await serve(byPath);
      await expectLater(
        HttpRevocationSource(
          client: client,
          useNonce: true,
          crl: false,
        ).fetch(request()),
        throwsA(isA<HttpSourceException>()),
      );
    });

    test('a nonce in the signed response extensions is accepted', () async {
      await serve((r, body) {
        r.response.add(
          withNonce(ocspResponse, body.sublist(body.length - 16), signed: true),
        );
      });
      final out = await HttpRevocationSource(
        client: client,
        useNonce: true,
        crl: false,
      ).fetch(request());
      expect(out.single.kind, RevocationKind.ocsp);
    });

    test('a nonce only outside the signed data is refused', () async {
      // An old response replayed with the nonce put in the unsigned certs
      // (or after the response): a byte search would accept both.
      for (final tamper in [
        (Uint8List old, List<int> n) => withNonce(old, n, signed: false),
        (Uint8List old, List<int> n) => Uint8List.fromList([...old, ...n]),
      ]) {
        await serve((r, body) {
          r.response.add(tamper(ocspResponse, body.sublist(body.length - 16)));
        });
        await expectLater(
          HttpRevocationSource(
            client: client,
            useNonce: true,
            crl: false,
          ).fetch(request()),
          throwsA(isA<HttpSourceException>()),
        );
        await server.close(force: true);
      }
    });

    test('a response that is not DER fails', () async {
      await serve((r, b) => r.response.add(utf8.encode('<html>nope</html>')));
      await expectLater(
        HttpRevocationSource(client: client, crl: false).fetch(request()),
        throwsA(isA<HttpSourceException>()),
      );
    });
  });

  group('CRL', () {
    test(
      'is fetched too when OCSP answered: every candidate is returned',
      () async {
        await serve(byPath);
        final out = await HttpRevocationSource(client: client).fetch(request());
        expect(out.map((d) => d.kind), [
          RevocationKind.ocsp,
          RevocationKind.crl,
        ]);
      },
    );

    test(
      'is fetched from the distribution point when OCSP gives nothing',
      () async {
        await serve((r, b) async {
          if (r.uri.path == '/ocsp') {
            r.response.statusCode = 503;
          } else {
            await byPath(r, b);
          }
        });
        final out = await HttpRevocationSource(client: client).fetch(request());
        expect(out.single.kind, RevocationKind.crl);
        expect(out.single.der, crl);
        expect(client.seen.last, leaf.crlUrls.first);
      },
    );

    test('the next distribution point is tried after a failure', () async {
      await serve((r, b) {
        switch (r.uri.path) {
          case '/b.crl':
            r.response.add(crl);
          default:
            r.response.statusCode = 404;
        }
      });
      final out = await HttpRevocationSource(client: client).fetch(request());
      expect(out.single.kind, RevocationKind.crl);
    });

    test('a CRL over the size cap is rejected', () async {
      await serve((r, b) {
        if (r.uri.path == '/ocsp') r.response.statusCode = 503;
        r.response.add(crl);
      });
      await expectLater(
        HttpRevocationSource(
          client: client,
          maxCrlBytes: crl.length - 1,
        ).fetch(request()),
        throwsA(isA<HttpSourceException>()),
      );
    });

    test('a CRL of exactly the cap is accepted', () async {
      await serve((r, b) {
        if (r.uri.path == '/ocsp') r.response.statusCode = 503;
        r.response.add(crl);
      });
      final out = await HttpRevocationSource(
        client: client,
        maxCrlBytes: crl.length,
      ).fetch(request());
      expect(out.single.der, crl);
    });
  });

  group('failures', () {
    test('every location failing throws', () async {
      await serve((r, b) => r.response.statusCode = 500);
      await expectLater(
        HttpRevocationSource(client: client).fetch(request()),
        throwsA(isA<HttpSourceException>()),
      );
    });

    test('a slow responder times out', () async {
      await serve((r, b) => Future<void>.delayed(const Duration(seconds: 2)));
      await expectLater(
        HttpRevocationSource(
          client: client,
          timeout: const Duration(milliseconds: 200),
        ).fetch(request()),
        throwsA(isA<TimeoutException>()),
      );
    });

    test(
      'a certificate with no location gives nothing, not an error',
      () async {
        await serve(byPath);
        final out = await HttpRevocationSource(client: client).fetch(
          RevocationRequest(certificate: _cert('leaf-qsign'), issuer: issuer),
        );
        expect(out, isEmpty);
        expect(client.seen, isEmpty);
      },
    );

    test('locations other than http(s) are not contacted', () async {
      await serve(byPath);
      final out =
          await HttpRevocationSource(
            client: client,
            fallbackOcspUrls: [Uri.parse('ldap://ldap.example.test/x')],
            fallbackCrlUrls: [Uri.parse('ftp://ftp.example.test/x.crl')],
          ).fetch(
            RevocationRequest(certificate: _cert('leaf-qsign'), issuer: issuer),
          );
      expect(out, isEmpty);
      expect(client.seen, isEmpty);
    });

    test('fallback locations are used for a certificate with none', () async {
      await serve(byPath);
      final out =
          await HttpRevocationSource(
            client: client,
            fallbackOcspUrls: [Uri.parse('http://ocsp.example.test/ocsp')],
          ).fetch(
            RevocationRequest(certificate: _cert('leaf-qsign'), issuer: issuer),
          );
      expect(out.single.kind, RevocationKind.ocsp);
    });

    test('the caller-supplied client is not closed', () async {
      await serve(byPath);
      final spy = _Spy(client);
      await HttpRevocationSource(client: spy).fetch(request());
      expect(spy.closed, isFalse);
    });
  });

  group('AIA certificates', () {
    final der = _file('pki/rsa2048/intermediate.der');
    final pem = _file('pki/rsa2048/intermediate.pem');

    test('a DER body gives the certificate, no warning', () async {
      await serve((r, b) => r.response.add(der));
      final warnings = <String>[];
      final out = await HttpCertificateSource(
        client: client,
        onWarning: (u, m) => warnings.add(m),
      ).issuersOf(leaf);
      expect(out, [der]);
      expect(warnings, isEmpty);
      expect(client.seen.single, leaf.caIssuersUrls.single);
    });

    test('a PEM body is accepted, as DER, with a warning', () async {
      await serve((r, b) => r.response.add(pem));
      final warnings = <String>[];
      final out = await HttpCertificateSource(
        client: client,
        onWarning: (u, m) => warnings.add(m),
      ).issuersOf(leaf);
      expect(out, [der]);
      expect(warnings.single, contains('PEM'));
    });

    test('a body that is no certificate fails', () async {
      await serve((r, b) => r.response.add(utf8.encode('hello')));
      await expectLater(
        HttpCertificateSource(client: client).issuersOf(leaf),
        throwsA(isA<HttpSourceException>()),
      );
    });

    test('an HTTP error fails, a missing extension gives nothing', () async {
      await serve((r, b) => r.response.statusCode = 404);
      await expectLater(
        HttpCertificateSource(client: client).issuersOf(leaf),
        throwsA(isA<HttpSourceException>()),
      );
      expect(
        await HttpCertificateSource(
          client: client,
        ).issuersOf(_cert('leaf-qsign')),
        isEmpty,
      );
    });

    test('an oversized body fails', () async {
      await serve((r, b) => r.response.add(der));
      await expectLater(
        HttpCertificateSource(client: client, maxBytes: 100).issuersOf(leaf),
        throwsA(isA<HttpSourceException>()),
      );
    });

    test('a slow server times out', () async {
      await serve((r, b) => Future<void>.delayed(const Duration(seconds: 2)));
      await expectLater(
        HttpCertificateSource(
          client: client,
          timeout: const Duration(milliseconds: 200),
        ).issuersOf(leaf),
        throwsA(isA<TimeoutException>()),
      );
    });
  });

  group('live validation with online sources', () {
    final root = _file('pki/rsa2048/root.der');
    final signature = _file('signatures/positive/rsa2048-qsign.p7m');
    final at = DateTime.utc(2027, 6, 1);

    /// The responder answers by the request it gets: one fixture per
    /// (certificate, issuer) pair, like the in-memory source below.
    Future<void> responder(
      Map<String, String> answers, {
      Uint8List? crlBody,
    }) async {
      final byRequest = <String, Uint8List>{};
      for (final (cert, iss, fixture) in [
        ('leaf-qsign', 'intermediate', answers['leaf']!),
        ('intermediate', 'root', answers['intermediate']!),
        ('tsa', 'intermediate', answers['tsa']!),
      ]) {
        byRequest[base64.encode(
          await buildOcspRequest(_cert(cert), _cert(iss)),
        )] = _file(
          'sources/rsa2048-ocsp-$fixture.der',
        );
      }
      await serve((r, body) {
        final a = byRequest[base64.encode(body)];
        if (r.method == 'GET' && crlBody != null) {
          r.response.add(crlBody);
        } else if (a == null) {
          r.response.statusCode = 404;
        } else {
          r.response.add(a);
        }
      });
    }

    Future<ValidationReport> validate(RevocationSource source) => Validator(
      trustAnchors: [TrustAnchor.fromDer(root)],
      revocationSource: source,
    ).validate(signature, validationTime: at);

    Future<ValidationReport> online(Map<String, String> answers) async {
      await responder(answers);
      return validate(
        HttpRevocationSource(
          client: client,
          crl: false,
          fallbackOcspUrls: [Uri.parse('http://ocsp.example.test/')],
        ),
      );
    }

    test('give the same verdict as the same data in memory', () async {
      final answers = {
        'leaf': 'good-late',
        'intermediate': 'intermediate-good',
        'tsa': 'tsa-good-late',
      };
      final viaHttp = await online(answers);
      expect(
        viaHttp.simple.signatures.single.indication,
        Indication.totalPassed,
      );
      final inMemory = await validate(_Memory(answers));
      expect(
        viaHttp.simple.signatures.single.indication,
        inMemory.simple.signatures.single.indication,
      );
    });

    test(
      'a revoked-later answer gives the verdict of the same data in memory',
      () async {
        final answers = {
          'leaf': 'revoked-later',
          'intermediate': 'intermediate-good',
          'tsa': 'tsa-good-late',
        };
        final viaHttp = await online(answers);
        final inMemory = await validate(_Memory(answers));
        final a = viaHttp.simple.signatures.single;
        final b = inMemory.simple.signatures.single;
        expect(a.indication, b.indication);
        expect(a.subIndication, b.subIndication);
      },
    );

    Future<void> bltOverHttp() async {
      final p7m = await Cades.sign(
        document: _file('content/hello.txt'),
        credential: SoftSigningCredential.fromPkcs12(
          _file('pki/rsa2048/leaf-qsign.p12'),
          password: 'test',
        ),
        signingTime: DateTime.utc(2026, 6, 1, 12),
        // The token of the B-T fixtures: signature and nonce are fixed.
        timestampSource: _Replay(_file('sources/rsa2048-bt.tsr')),
        timestampNonce: BigInt.parse('1311768467463790320'),
        revocationSource: HttpRevocationSource(
          client: client,
          fallbackOcspUrls: [Uri.parse('http://ocsp.example.test/')],
          fallbackCrlUrls: [Uri.parse('http://crl.example.test/a.crl')],
        ),
        pool: [_cert('intermediate'), _cert('root')],
      );
      // No source: everything validation needs is in the signature.
      final r = await Validator(
        trustAnchors: [TrustAnchor.fromDer(root)],
      ).validate(p7m, validationTime: at);
      final s = r.simple.signatures.single;
      expect(s.indication, Indication.totalPassed);
      expect(s.level, SignatureLevel.lt);
    }

    for (final (name, ocsp, crlBody) in [
      ('from OCSP', 'good-late', null),
      (
        'from a CRL when the OCSP answer is stale',
        'good',
        _file('sources/rsa2048-crl-qsign-good-late.crl'),
      ),
    ]) {
      test('B-LT creation over HTTP $name validates offline', () async {
        await responder({
          'leaf': ocsp,
          'intermediate': 'intermediate-good-past',
          'tsa': 'tsa-good-late',
        }, crlBody: crlBody);
        await bltOverHttp();
      });
    }
  });
}

/// The same OCSP data, in memory.
class _Memory implements RevocationSource {
  _Memory(this.answers);
  final Map<String, String> answers;
  @override
  Future<List<RevocationData>> fetch(RevocationRequest r) async {
    final name = switch (r.certificate.subject) {
      final s when s.contains('TSA') => 'tsa',
      final s when s.contains('Intermediate') => 'intermediate',
      _ => 'leaf',
    };
    return [
      RevocationData(
        RevocationKind.ocsp,
        _file('sources/rsa2048-ocsp-${answers[name]}.der'),
      ),
    ];
  }
}

class _Spy extends http.BaseClient {
  _Spy(this._inner);
  final http.Client _inner;
  bool closed = false;
  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) =>
      _inner.send(request);
  @override
  void close() => closed = true;
}

class _Replay implements TimestampSource {
  _Replay(this.response);
  final Uint8List response;
  @override
  Future<Uint8List> timestamp(Uint8List timeStampReq) async => response;
}

// Where to ask (certificate extensions) and what to ask (OCSP request), ticket 14.
import 'dart:typed_data';

import 'package:ades/ades.dart';
import 'package:test/test.dart';

import 'support/tier1.dart';

X509Certificate _cert(String n) =>
    X509Certificate.parse(tier1('pki/rsa2048/$n.der'));

void main() {
  group('certificate locations', () {
    test('AIA and CDP URIs are read', () {
      final c = _cert('leaf-aia');
      expect(c.ocspUrls, [Uri.parse('http://ocsp.example.test/ocsp')]);
      expect(c.caIssuersUrls, [
        Uri.parse('http://ca.example.test/intermediate.cer'),
      ]);
      expect(c.crlUrls, [
        Uri.parse('http://crl.example.test/a.crl'),
        Uri.parse('http://crl.example.test/b.crl'),
      ]);
    });

    test('a certificate without the extensions has none', () {
      final c = _cert('leaf-qsign');
      expect(c.ocspUrls, isEmpty);
      expect(c.caIssuersUrls, isEmpty);
      expect(c.crlUrls, isEmpty);
    });
  });

  group('buildOcspRequest', () {
    test('equals the request OpenSSL builds (SHA-1, no nonce)', () async {
      final req = await buildOcspRequest(
        _cert('leaf-qsign'),
        _cert('intermediate'),
      );
      expect(req, tier1('sources/rsa2048-ocsp-leaf-qsign.req'));
    });

    test('a nonce is carried as the nonce extension', () async {
      final nonce = Uint8List.fromList(List.generate(16, (i) => i + 1));
      final req = await buildOcspRequest(
        _cert('leaf-qsign'),
        _cert('intermediate'),
        nonce: nonce,
      );
      final text = String.fromCharCodes(req);
      expect(text, contains(String.fromCharCodes(nonce)));
      // OID 1.3.6.1.5.5.7.48.1.2 (id-pkix-ocsp-nonce)
      expect(
        text,
        contains(
          String.fromCharCodes([
            0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02, //
          ]),
        ),
      );
    });
  });
}

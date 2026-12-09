// Helpers for the CRL tests: the OpenSSL-made CRL and OCSP fixtures
// (fixtures/tier1/sources/) as revocation data, a fake source serving them,
// and splicing revocation data into a signature the way a B-LT signer would
// (the `crls` field and the revocation-values attribute are not signed, so
// the signature stays valid).
import 'dart:typed_data';

import 'package:ades/ades.dart';
import 'package:ades/src/asn1/asn1.dart';

import 'fake_sources.dart';
import 'tier1.dart';

RevocationData crl(String name) =>
    RevocationData(RevocationKind.crl, tier1('sources/rsa2048-crl-$name.crl'));

RevocationData ocsp(String name) => RevocationData(
  RevocationKind.ocsp,
  tier1('sources/rsa2048-ocsp-$name.der'),
);

BigInt _serial(String cert) =>
    X509Certificate.parse(tier1('pki/rsa2048/$cert.der')).serialNumber;

/// Revocation data per certificate. By default the root vouches for the
/// intermediate CA with a CRL, so only the signing certificate varies.
FakeRevocationSource revocationSource({
  List<RevocationData> leaf = const [],
  List<RevocationData>? intermediate,
}) => FakeRevocationSource({
  _serial('leaf-qsign'): leaf,
  _serial('intermediate'): intermediate ?? [crl('root-good')],
});

/// The CRL [name] with one character of its thisUpdate (the first UTCTime)
/// changed.
Uint8List forgedCrl(String name) {
  final der = Uint8List.fromList(tier1('sources/rsa2048-crl-$name.crl'));
  var at = 0;
  while (der[at] != 0x17 || der[at + 1] != 0x0d) {
    at++;
  }
  der[at + 3] ^= 1;
  return der;
}

Uint8List _tlv(int tag, Iterable<List<int>> parts) {
  final content = [for (final p in parts) ...p];
  final n = content.length;
  final len = n < 128
      ? [n]
      : n < 256
      ? [0x81, n]
      : [0x82, n >> 8 & 0xff, n & 0xff]; // fixtures stay below 64 KiB
  return Uint8List.fromList([tag, ...len, ...content]);
}

/// [signature] (a CMS ContentInfo) with [crlsField] added after its
/// certificates, and/or [unsignedAttribute] (a DER `Attribute`) added to its
/// signer.
Uint8List splice(
  Uint8List signature, {
  List<Uint8List> crlsField = const [],
  Uint8List? unsignedAttribute,
}) {
  final ci = decodeDer(signature).children!;
  final sd = ci[1].children!.single.children!;
  final out = <List<int>>[];
  for (final e in sd) {
    if (e.isContext(1)) continue;
    if (e.tag == Asn1Tag.set && e == sd.last) {
      // signerInfos
      final infos = e.children!;
      out.add(
        _tlv(0x31, [
          for (final si in infos)
            unsignedAttribute == null
                ? si.encoded
                : _tlv(0x30, [
                    for (final c in si.children!) c.encoded,
                    _tlv(0xa1, [unsignedAttribute]),
                  ]),
        ]),
      );
      continue;
    }
    out.add(e.encoded);
    if (e.isContext(0) && crlsField.isNotEmpty) {
      out.add(_tlv(0xa1, crlsField));
    }
  }
  return _tlv(0x30, [
    ci[0].encoded,
    _tlv(0xa0, [_tlv(0x30, out)]),
  ]);
}

extension on Asn1Element {
  bool isContext(int n) => tag.matches(Asn1Class.contextSpecific, n);
}

/// `OtherRevocationInfoFormat` carrying an OCSP response, for `crlsField`.
Uint8List otherOcsp(Uint8List ocspResponse) => _tlv(0xa1, [
  [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x10, 0x02],
  ocspResponse,
]);

/// A revocation-values attribute (id-aa-ets-revocationValues) holding
/// [crls] and the `BasicOCSPResponse`s inside [ocspResponses].
Uint8List revocationValues({
  List<Uint8List> crls = const [],
  List<Uint8List> ocspResponses = const [],
}) {
  final basics = [
    for (final r in ocspResponses)
      // OCSPResponse -> [0] responseBytes -> SEQ -> OCTET STRING -> Basic
      decodeDer(r).children![1].children!.single.children![1].asOctetString,
  ];
  final value = _tlv(0x30, [
    if (crls.isNotEmpty) _tlv(0xa0, crls),
    if (basics.isNotEmpty) _tlv(0xa1, basics),
  ]);
  return _tlv(0x30, [
    // 1.2.840.113549.1.9.16.2.24
    [
      0x06,
      0x0b,
      0x2a,
      0x86,
      0x48,
      0x86,
      0xf7,
      0x0d,
      0x01,
      0x09,
      0x10,
      0x02,
      0x18,
    ],
    _tlv(0x31, [value]),
  ]);
}

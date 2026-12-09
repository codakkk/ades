import 'dart:typed_data';

import '../asn1/asn1.dart';
import '../asn1/structure.dart';
import '../cms/signed_data.dart';
import '../ocsp/ocsp.dart';
import '../sources/sources.dart';

/// id-ri-ocsp-response (RFC 6960 4.2.1 / RFC 5940): an `OCSPResponse` in the
/// `crls` field of a SignedData.
const _riOcspResponse = '1.3.6.1.5.5.7.16.2';

/// The revocation data carried inside [cms]: its `crls` field and the
/// revocation-values attribute (RFC 5126 6.3.4) of its signers. Not yet
/// validated; unreadable pieces are skipped, as the attribute is unsigned.
List<RevocationData> embeddedRevocation(CmsSignedData cms) {
  final out = <RevocationData>[];
  for (final e in cms.revocationInfo) {
    try {
      if (e.tag == Asn1Tag.sequence) {
        out.add(RevocationData(RevocationKind.crl, e.encoded));
      } else if (e.isContext(1)) {
        final p = e.childrenOf('OtherRevocationInfoFormat');
        if (p.length == 2 && p[0].asOid == _riOcspResponse) {
          out.add(RevocationData(RevocationKind.ocsp, p[1].encoded));
        }
      }
    } on Object {
      // skipped
    }
  }
  for (final si in cms.signerInfos) {
    final attrs =
        si.unsignedAttributes[CmsOids.revocationValues] ??
        const <Asn1Element>[];
    for (final v in attrs) {
      try {
        for (final part in v.sequenceOf('RevocationValues')) {
          if (part.isContext(0)) {
            for (final crl in _items(part.childrenOf('crlVals'))) {
              out.add(RevocationData(RevocationKind.crl, crl.encoded));
            }
          } else if (part.isContext(1)) {
            for (final basic in _items(part.childrenOf('ocspVals'))) {
              out.add(
                RevocationData(
                  RevocationKind.ocsp,
                  wrapBasicOcspResponse(Uint8List.fromList(basic.encoded)),
                ),
              );
            }
          }
        }
      } on Object {
        // skipped
      }
    }
  }
  return out;
}

/// The items of a crlVals / ocspVals field. RFC 5126 declares these EXPLICIT
/// tags, so the real encoding is `[n] { SEQUENCE OF item }` (what DSS and
/// BouncyCastle write); the implicit form `[n] { item, ... }` is accepted too.
/// An item (CertificateList, BasicOCSPResponse) has a BIT STRING (the
/// signature) as its third child; the SEQUENCE OF wrapper does not.
List<Asn1Element> _items(List<Asn1Element> children) {
  if (children.length == 1) {
    final inner = children.single.children;
    if (inner != null &&
        !(inner.length >= 3 && inner[2].tag == Asn1Tag.bitString)) {
      return inner;
    }
  }
  return children;
}

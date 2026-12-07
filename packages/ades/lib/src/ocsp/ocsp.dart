import 'dart:typed_data';

import '../asn1/asn1.dart';
import '../asn1/structure.dart';
import '../validation/diagnostic_data.dart' show OcspCertStatus;
import '../x509/certificate.dart';
import '../x509/time.dart';

/// OIDs of RFC 6960 (OCSP) and of the certificate extensions it uses.
abstract final class OcspOids {
  /// id-pkix-ocsp-basic: the only response type in use.
  static const basic = '1.3.6.1.5.5.7.48.1.1';

  /// id-pkix-ocsp-nonce (RFC 6960 4.4.1).
  static const nonce = '1.3.6.1.5.5.7.48.1.2';

  /// id-pkix-ocsp-nocheck (RFC 6960 4.2.2.2.1): a delegated responder
  /// certificate with this extension needs no revocation check of its own.
  static const noCheck = '1.3.6.1.5.5.7.48.1.5';

  /// id-kp-OCSPSigning (RFC 5280 4.2.1.12): the key purpose of a delegated
  /// responder certificate.
  static const keyPurposeOcspSigning = '1.3.6.1.5.5.7.3.9';
}

/// Wraps a DER `BasicOCSPResponse` (as the CAdES revocation-values attribute
/// holds it) into the `OCSPResponse` that [OcspResponse.parse] reads.
Uint8List wrapBasicOcspResponse(Uint8List basic) => Asn1Element.sequence([
  Asn1Element.primitive(Asn1Tag.enumerated, Uint8List.fromList([0])),
  Asn1Element.constructed(const Asn1Tag(Asn1Class.contextSpecific, true, 0), [
    Asn1Element.sequence([
      Asn1Element.oid(OcspOids.basic),
      Asn1Element.octetString(basic),
    ]),
  ]),
]).encode();

/// The DER `BasicOCSPResponse` inside a successful DER `OCSPResponse` (the
/// inverse of [wrapBasicOcspResponse]). Throws [FormatException] when
/// [ocspResponse] is malformed or has no response bytes.
Uint8List unwrapBasicOcspResponse(Uint8List ocspResponse) {
  try {
    final f = decodeDer(ocspResponse).sequenceOf('OCSPResponse');
    if (f.length != 2 || !f[1].isContext(0)) {
      throw const StructureException('no responseBytes');
    }
    final rb = f[1]
        .childrenOf('responseBytes')
        .single
        .sequenceOf('ResponseBytes');
    if (rb.length != 2) {
      throw const StructureException('ResponseBytes must have 2 elements');
    }
    return rb[1].asOctetString;
  } on StructureException catch (e) {
    throw FormatException('malformed OCSPResponse: ${e.message}');
  } on Asn1Exception catch (e) {
    throw FormatException('malformed OCSPResponse: $e');
  }
}

/// The nonce a DER `OCSPResponse` carries in its signed response extensions
/// (see [BasicOcspResponse.nonce]); null when it has none or is unreadable.
Uint8List? ocspResponseNonce(Uint8List der) {
  try {
    return OcspResponse.parse(der).basic?.nonce;
  } on FormatException {
    return null;
  }
}

/// Who signed a response (`ResponderID`): a name or a hash of a key.
final class OcspResponderId {
  const OcspResponderId({this.nameDer, this.keyHash});

  /// DER of the responder's subject name (`byName`).
  final Uint8List? nameDer;

  /// SHA-1 of the responder's public key bits (`byKey`).
  final Uint8List? keyHash;
}

/// The `CertID` of a `SingleResponse`: which certificate it speaks of.
final class OcspCertId {
  const OcspCertId({
    required this.hashAlgorithmOid,
    required this.issuerNameHash,
    required this.issuerKeyHash,
    required this.serialNumber,
  });

  final String hashAlgorithmOid;

  /// Hash of the DER of the issuer name of the certificate.
  final Uint8List issuerNameHash;

  /// Hash of the issuer's public key bits.
  final Uint8List issuerKeyHash;
  final BigInt serialNumber;
}

/// One certificate's status in a response (`SingleResponse`).
final class OcspSingleResponse {
  const OcspSingleResponse({
    required this.certId,
    required this.status,
    required this.thisUpdate,
    this.nextUpdate,
    this.revocationTime,
    this.revocationReason,
  });

  final OcspCertId certId;
  final OcspCertStatus status;
  final DateTime thisUpdate;
  final DateTime? nextUpdate;

  /// Set for a revoked certificate.
  final DateTime? revocationTime;

  /// The CRLReason value (RFC 5280 5.3.1), when the responder gave one.
  final int? revocationReason;
}

/// A `BasicOCSPResponse` (RFC 6960 4.2.1), read but not checked.
final class BasicOcspResponse {
  const BasicOcspResponse({
    required this.tbsBytes,
    required this.responderId,
    required this.producedAt,
    required this.responses,
    required this.signatureAlgorithmOid,
    required this.signature,
    required this.certificates,
    this.nonce,
  });

  /// The exact `tbsResponseData` bytes the responder signed.
  final Uint8List tbsBytes;
  final OcspResponderId responderId;
  final DateTime producedAt;
  final List<OcspSingleResponse> responses;
  final String signatureAlgorithmOid;
  final Uint8List signature;

  /// The certificates the responder included (typically its own).
  final List<X509Certificate> certificates;

  /// The nonce of the id-pkix-ocsp-nonce response extension, which is inside
  /// the signed [tbsBytes] (unlike [certificates]); null when absent. Some
  /// responders wrap the value in an extra OCTET STRING, some do not: this
  /// is the unwrapped value if it is wrapped.
  final Uint8List? nonce;
}

/// An `OCSPResponse` (RFC 6960 4.2.1).
final class OcspResponse {
  const OcspResponse({required this.status, this.basic});

  /// Parses a DER `OCSPResponse`. Throws [FormatException] when malformed
  /// or when it carries a response type other than basic.
  factory OcspResponse.parse(Uint8List der) {
    try {
      final f = decodeDer(der).sequenceOf('OCSPResponse');
      if (f.isEmpty || f.length > 2) {
        throw const StructureException('OCSPResponse must have 1 or 2 parts');
      }
      final status = f[0].expect(Asn1Tag.enumerated, 'responseStatus');
      final code = status.asInteger.toInt();
      if (f.length == 1) return OcspResponse(status: code);
      if (!f[1].isContext(0)) {
        throw const StructureException('responseBytes must be [0]');
      }
      final bytes = f[1].childrenOf('responseBytes');
      if (bytes.length != 1) {
        throw const StructureException('responseBytes must wrap one element');
      }
      final rb = bytes.single.sequenceOf('ResponseBytes');
      if (rb.length != 2) {
        throw const StructureException('ResponseBytes must have 2 elements');
      }
      if (rb[0].asOid != OcspOids.basic) {
        throw StructureException('unsupported response type ${rb[0].asOid}');
      }
      return OcspResponse(
        status: code,
        basic: _parseBasic(decodeDer(rb[1].asOctetString)),
      );
    } on StructureException catch (e) {
      throw FormatException('malformed OCSPResponse: ${e.message}');
    } on Asn1Exception catch (e) {
      throw FormatException('malformed OCSPResponse: $e');
    }
  }

  /// responseStatus: 0 successful, 1 malformedRequest, 2 internalError,
  /// 3 tryLater, 5 sigRequired, 6 unauthorized.
  final int status;

  /// Null unless the status is successful.
  final BasicOcspResponse? basic;

  bool get successful => status == 0;
}

BasicOcspResponse _parseBasic(Asn1Element e) {
  final f = e.sequenceOf('BasicOCSPResponse');
  if (f.length < 3 || f.length > 4) {
    throw const StructureException('BasicOCSPResponse has the wrong size');
  }
  final tbs = f[0];
  final d = tbs.sequenceOf('ResponseData');
  var i = 0;
  if (i < d.length && d[i].isContext(0)) i++; // version, default v1
  if (d.length < i + 3) {
    throw const StructureException('ResponseData is too short');
  }
  final id = d[i++];
  final OcspResponderId responder;
  if (id.isContext(1)) {
    final name = id.childrenOf('byName');
    if (name.length != 1) {
      throw const StructureException('byName must wrap one Name');
    }
    responder = OcspResponderId(nameDer: name.single.encoded);
  } else if (id.isContext(2)) {
    final key = id.childrenOf('byKey');
    if (key.length != 1) {
      throw const StructureException('byKey must wrap one KeyHash');
    }
    responder = OcspResponderId(keyHash: key.single.asOctetString);
  } else {
    throw const StructureException('ResponderID must be byName or byKey');
  }
  final producedAt = parseAsn1Time(d[i++], 'producedAt');
  final responses = [
    for (final s in d[i++].sequenceOf('responses')) _parseSingle(s),
  ];
  Uint8List? nonce;
  if (i < d.length && d[i].isContext(1)) {
    for (final ext
        in d[i]
            .childrenOf('responseExtensions')
            .single
            .sequenceOf('Extensions')) {
      final x = ext.sequenceOf('Extension');
      if (x.length < 2 || x[0].asOid != OcspOids.nonce) continue;
      final value = x.last.asOctetString;
      try {
        nonce = decodeDer(value).asOctetString;
      } on Object {
        nonce = value;
      }
    }
  }
  final certificates = <X509Certificate>[];
  if (f.length == 4) {
    if (!f[3].isContext(0)) {
      throw const StructureException('certs must be [0]');
    }
    for (final c in f[3].childrenOf('certs').single.sequenceOf('certs')) {
      try {
        certificates.add(X509Certificate.parse(c.encoded));
      } on FormatException {
        // An unreadable certificate cannot be the responder's; ignore it.
      }
    }
  }
  final alg = f[1].sequenceOf('signatureAlgorithm');
  if (alg.isEmpty) throw const StructureException('empty signatureAlgorithm');
  return BasicOcspResponse(
    tbsBytes: tbs.encoded,
    responderId: responder,
    producedAt: producedAt,
    responses: List.unmodifiable(responses),
    signatureAlgorithmOid: alg[0].asOid,
    signature: f[2].asBitString.bytes,
    certificates: List.unmodifiable(certificates),
    nonce: nonce,
  );
}

OcspSingleResponse _parseSingle(Asn1Element e) {
  final f = e.sequenceOf('SingleResponse');
  if (f.length < 3) throw const StructureException('SingleResponse too short');
  final id = f[0].sequenceOf('CertID');
  if (id.length != 4) throw const StructureException('CertID malformed');
  final alg = id[0].sequenceOf('hashAlgorithm');
  if (alg.isEmpty) throw const StructureException('empty hashAlgorithm');
  final certId = OcspCertId(
    hashAlgorithmOid: alg[0].asOid,
    issuerNameHash: id[1].asOctetString,
    issuerKeyHash: id[2].asOctetString,
    serialNumber: id[3].expect(Asn1Tag.integer, 'serialNumber').asInteger,
  );
  final st = f[1];
  OcspCertStatus status;
  DateTime? revoked;
  int? reason;
  if (st.isContext(0)) {
    status = OcspCertStatus.good;
  } else if (st.isContext(2)) {
    status = OcspCertStatus.unknown;
  } else if (st.isContext(1)) {
    status = OcspCertStatus.revoked;
    final r = st.childrenOf('RevokedInfo');
    if (r.isEmpty) throw const StructureException('RevokedInfo is empty');
    revoked = parseAsn1Time(r[0], 'revocationTime');
    if (r.length > 1 && r[1].isContext(0)) {
      reason = r[1].childrenOf('revocationReason').single.asInteger.toInt();
    }
  } else {
    throw const StructureException('certStatus must be [0], [1] or [2]');
  }
  DateTime? next;
  for (var i = 3; i < f.length; i++) {
    if (f[i].isContext(0)) {
      next = parseAsn1Time(f[i].childrenOf('nextUpdate').single, 'nextUpdate');
    }
  }
  return OcspSingleResponse(
    certId: certId,
    status: status,
    thisUpdate: parseAsn1Time(f[2], 'thisUpdate'),
    nextUpdate: next,
    revocationTime: revoked,
    revocationReason: reason,
  );
}

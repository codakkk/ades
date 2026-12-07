import 'dart:typed_data';

import '../asn1/asn1.dart';
import '../asn1/structure.dart';
import '../crypto/algorithms.dart';

/// OIDs of RFC 3161 and its CMS use.
abstract final class TimestampOids {
  /// id-ct-TSTInfo: the content type of a timestamp token.
  static const tstInfo = '1.2.840.113549.1.9.16.1.4';

  /// id-aa-signatureTimeStampToken: the unsigned attribute that carries a
  /// signature timestamp in CAdES (EN 319 122-1 5.4.1).
  static const signatureTimeStampToken = '1.2.840.113549.1.9.16.2.14';

  /// id-kp-timeStamping (RFC 5280 4.2.1.12).
  static const keyPurposeTimeStamping = '1.3.6.1.5.5.7.3.8';
}

/// Builds a DER `TimeStampReq` (RFC 3161 2.4.1) for the hash [imprint]
/// computed with [algorithm]. [nonce] (a positive integer, up to 64 bits by
/// convention) lets the caller bind the response to this request.
/// [certReq] asks the TSA to include its certificate.
Uint8List buildTimeStampReq({
  required DigestAlgorithm algorithm,
  required Uint8List imprint,
  BigInt? nonce,
  bool certReq = true,
}) => Asn1Element.sequence([
  Asn1Element.integer(BigInt.one),
  Asn1Element.sequence([
    Asn1Element.sequence([
      Asn1Element.oid(algorithm.oid),
      Asn1Element.nullValue(),
    ]),
    Asn1Element.octetString(imprint),
  ]),
  if (nonce != null) Asn1Element.integer(nonce),
  if (certReq) Asn1Element.boolean(true),
]).encode();

/// A parsed `TimeStampResp`: the PKIStatus and, when granted, the token
/// (a DER CMS ContentInfo, not yet checked).
final class TimeStampResponse {
  const TimeStampResponse({required this.status, required this.token});

  /// PKIStatus: 0 granted, 1 grantedWithMods, 2 rejection, 3 waiting,
  /// 4 revocationWarning, 5 revocationNotification.
  final int status;

  /// The `timeStampToken`, or null when the TSA did not return one.
  final Uint8List? token;

  bool get granted => status == 0 || status == 1;
}

/// Parses a DER `TimeStampResp`. Throws [FormatException] when malformed.
TimeStampResponse parseTimeStampResp(Uint8List der) {
  try {
    final f = decodeDer(der).sequenceOf('TimeStampResp');
    if (f.isEmpty || f.length > 2) {
      throw const StructureException('TimeStampResp must have 1 or 2 parts');
    }
    final info = f[0].sequenceOf('PKIStatusInfo');
    if (info.isEmpty) throw const StructureException('empty PKIStatusInfo');
    final status = info[0].expect(Asn1Tag.integer, 'status').asInteger.toInt();
    return TimeStampResponse(
      status: status,
      token: f.length == 2 ? f[1].encoded : null,
    );
  } on StructureException catch (e) {
    throw FormatException('malformed TimeStampResp: ${e.message}');
  } on Asn1Exception catch (e) {
    throw FormatException('malformed TimeStampResp: $e');
  }
}

/// The `TSTInfo` of a timestamp token (RFC 3161 2.4.2): what the TSA
/// attests. The accuracy, ordering and tsa fields are not interpreted.
final class TstInfo {
  const TstInfo({
    required this.policy,
    required this.hashAlgorithmOid,
    required this.imprint,
    required this.serialNumber,
    required this.genTime,
    required this.nonce,
  });

  /// Parses a DER TSTInfo. Throws [FormatException] when malformed.
  factory TstInfo.parse(Uint8List der) {
    try {
      final f = decodeDer(der).sequenceOf('TSTInfo');
      if (f.length < 5) throw const StructureException('TSTInfo too short');
      f[0].expect(Asn1Tag.integer, 'version');
      final imprint = f[2].sequenceOf('MessageImprint');
      if (imprint.length != 2) {
        throw const StructureException('MessageImprint malformed');
      }
      final alg = imprint[0].sequenceOf('hashAlgorithm');
      if (alg.isEmpty) throw const StructureException('empty hashAlgorithm');
      BigInt? nonce;
      for (var i = 5; i < f.length; i++) {
        if (f[i].tag == Asn1Tag.integer) nonce = f[i].asInteger;
      }
      return TstInfo(
        policy: f[1].asOid,
        hashAlgorithmOid: alg[0].asOid,
        imprint: imprint[1].asOctetString,
        serialNumber: f[3].expect(Asn1Tag.integer, 'serialNumber').asInteger,
        genTime: _genTime(f[4]),
        nonce: nonce,
      );
    } on StructureException catch (e) {
      throw FormatException('malformed TSTInfo: ${e.message}');
    } on Asn1Exception catch (e) {
      throw FormatException('malformed TSTInfo: $e');
    }
  }

  final String policy;

  /// OID of the hash algorithm of the imprint.
  final String hashAlgorithmOid;

  /// The hash the TSA attests existed at [genTime].
  final Uint8List imprint;
  final BigInt serialNumber;

  /// The attested time, UTC, whole seconds (a fraction, if any, is dropped).
  final DateTime genTime;

  /// Null when the request carried no nonce.
  final BigInt? nonce;
}

/// GeneralizedTime `YYYYMMDDHHMMSS[.f+]Z`.
DateTime _genTime(Asn1Element e) {
  if (e.tag != const Asn1Tag.universal(24)) {
    throw const StructureException('genTime must be GeneralizedTime');
  }
  final s = String.fromCharCodes(e.contentBytes);
  final m = RegExp(r'^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\.\d+)?Z$');
  final g = m.firstMatch(s);
  if (g == null) throw const StructureException('genTime is not ...Z form');
  int p(int i) => int.parse(g[i]!);
  return DateTime.utc(p(1), p(2), p(3), p(4), p(5), p(6));
}

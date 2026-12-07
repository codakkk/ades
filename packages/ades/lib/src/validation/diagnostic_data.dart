import 'dart:typed_data';

import 'package:json_annotation/json_annotation.dart';

import '../crypto/algorithms.dart';
import '../sources/sources.dart' show RevocationKind;
import '../x509/certificate.dart' show BasicConstraints, KeyUsageFlag;
import 'indication.dart';
import 'json_converters.dart';
import 'warning.dart';

part 'diagnostic_data.g.dart';

/// What a signature covers (GLOSSARY: signature scope).
enum SignatureScopeKind {
  /// The content encapsulated inside the CMS SignedData (enveloping `.p7m`).
  envelopedContent,

  /// A document supplied by the caller for a detached signature (`.p7s`).
  detachedDocument,
}

@JsonSerializable()
final class SignatureScope {
  const SignatureScope({
    required this.kind,
    required this.name,
    required this.description,
    this.length,
    this.digestAlgorithm,
    this.digest,
  });

  factory SignatureScope.fromJson(Map<String, dynamic> json) =>
      _$SignatureScopeFromJson(json);

  Map<String, dynamic> toJson() => _$SignatureScopeToJson(this);

  final SignatureScopeKind kind;
  final String name;
  final String description;

  /// Size in bytes of the covered content, when known.
  final int? length;

  /// Digest of the covered content, as computed by collect.
  final DigestAlgorithm? digestAlgorithm;
  @NullableBytesConverter()
  final Uint8List? digest;
}

/// Key algorithm of a certificate's public key, for cryptographic policy.
enum PublicKeyAlgorithm { rsa, ecdsa, unsupported }

/// Facts about one certificate found in the signature.
@JsonSerializable()
final class CertificateDiagnostic {
  const CertificateDiagnostic({
    required this.id,
    required this.der,
    required this.subject,
    required this.issuer,
    required this.serialNumber,
    required this.notBefore,
    required this.notAfter,
    required this.trustAnchor,
    required this.keyUsage,
    required this.basicConstraints,
    this.extendedKeyUsage,
    this.ocspNoCheck = false,
    required this.signatureAlgorithmOid,
    required this.publicKeyAlgorithm,
    required this.publicKeySize,
  });

  factory CertificateDiagnostic.fromJson(Map<String, dynamic> json) =>
      _$CertificateDiagnosticFromJson(json);

  Map<String, dynamic> toJson() => _$CertificateDiagnosticToJson(this);

  /// Stable id within this diagnostic data, e.g. `C-0`.
  final String id;
  @BytesConverter()
  final Uint8List der;
  final String subject;
  final String issuer;

  /// Serial number in hexadecimal.
  final String serialNumber;
  final DateTime notBefore;
  final DateTime notAfter;

  /// True when it is byte-identical to a caller-supplied trust anchor.
  final bool trustAnchor;

  /// keyUsage bits; null when the extension is absent.
  @KeyUsageConverter()
  final Set<KeyUsageFlag>? keyUsage;

  /// Null when the extension is absent.
  @BasicConstraintsConverter()
  final BasicConstraints? basicConstraints;

  /// OIDs of the extendedKeyUsage extension; null when it is absent.
  final List<String>? extendedKeyUsage;

  /// The certificate carries `id-pkix-ocsp-nocheck` (RFC 6960 4.2.2.2.1).
  final bool ocspNoCheck;

  /// OID of the algorithm its issuer signed it with.
  final String signatureAlgorithmOid;

  /// Algorithm of its public key.
  final PublicKeyAlgorithm publicKeyAlgorithm;

  /// Size of its public key in bits (RSA modulus, EC curve field); null for
  /// an unsupported key type.
  final int? publicKeySize;
}

/// The signing certificate reference signed attribute
/// (ESS signing-certificate or signing-certificate-v2).
@JsonSerializable()
final class SigningCertificateReference {
  const SigningCertificateReference({
    required this.version,
    required this.hashAlgorithm,
    required this.certHash,
    required this.issuerSerialMatches,
  });

  factory SigningCertificateReference.fromJson(Map<String, dynamic> json) =>
      _$SigningCertificateReferenceFromJson(json);

  Map<String, dynamic> toJson() => _$SigningCertificateReferenceToJson(this);

  /// 1 for ESS signing-certificate (SHA-1), 2 for signing-certificate-v2.
  final int version;
  final DigestAlgorithm? hashAlgorithm;
  @BytesConverter()
  final Uint8List certHash;

  /// Null when the reference carries no issuerSerial.
  final bool? issuerSerialMatches;
}

/// Result of the cryptographic signature check, as computed in collect.
enum SignatureCheckStatus {
  /// The signature value verifies over the DTBS.
  verified,

  /// The signature value does not verify.
  invalid,

  /// The algorithm or key type is not supported by the crypto provider.
  unsupported,
}

/// Facts about one signature timestamp (RFC 3161 token) found in the
/// unsigned attributes of a signature, gathered without any judgement. The
/// token is validated as a unit of its own by decide.
@JsonSerializable()
final class TimestampDiagnostic {
  const TimestampDiagnostic({
    required this.id,
    required this.der,
    required this.formatFailure,
    this.genTime,
    this.imprintAlgorithmOid,
    this.imprintMatches,
    this.digestAlgorithmOid,
    this.signatureAlgorithmOid,
    this.signedAttributesDer = false,
    this.messageDigestMatches,
    this.signatureCheck,
    this.signingCertificate,
    this.signingCertificateId,
    this.signingCertificateReferenceMatches,
    this.certificateChain,
  });

  factory TimestampDiagnostic.fromJson(Map<String, dynamic> json) =>
      _$TimestampDiagnosticFromJson(json);

  Map<String, dynamic> toJson() => _$TimestampDiagnosticToJson(this);

  /// Stable id within this diagnostic data, e.g. `T-0`.
  final String id;

  /// The token, a DER ContentInfo.
  @BytesConverter()
  final Uint8List der;

  /// Set when the token could not be read; the other facts are then absent.
  final String? formatFailure;

  /// The time the TSA attests (UTC, whole seconds).
  final DateTime? genTime;

  /// OID of the hash algorithm of the message imprint.
  final String? imprintAlgorithmOid;

  /// The imprint equals the hash of the signature value (the data this
  /// timestamp covers); null when it could not be computed.
  final bool? imprintMatches;

  /// The token signer's digest and signature algorithms.
  final String? digestAlgorithmOid;
  final String? signatureAlgorithmOid;
  final bool signedAttributesDer;

  /// The messageDigest attribute equals the digest of the TSTInfo.
  final bool? messageDigestMatches;

  /// Null when the check could not run (no TSA certificate).
  final SignatureCheckStatus? signatureCheck;

  /// Whether the token carries a signing-certificate reference, and what it
  /// says about the TSA certificate.
  final SigningCertificateReference? signingCertificate;

  /// Id (into [DiagnosticData.certificates]) of the TSA certificate, if found.
  final String? signingCertificateId;
  final bool? signingCertificateReferenceMatches;

  /// Certification path from the TSA certificate to a trust anchor, as ids;
  /// null when none exists.
  final List<String>? certificateChain;
}

/// The status an OCSP response gives a certificate (RFC 6960 4.2.1).
enum OcspCertStatus { good, revoked, unknown }

/// Why a CRL does not cover the certificate it was fetched for (RFC 5280
/// 5.2.5 and 6.3.3).
enum CrlScopeProblem {
  /// Its issuer is not the certificate's issuer.
  wrongIssuer,

  /// A delta CRL (not supported).
  delta,

  /// An indirect CRL (not supported).
  indirect,

  /// Restricted to user certificates, and the certificate is a CA.
  onlyUserCerts,

  /// Restricted to CA certificates, and the certificate is not a CA.
  onlyCaCerts,

  /// Restricted to attribute certificates.
  onlyAttributeCerts,

  /// Restricted to some revocation reasons.
  onlySomeReasons,

  /// A partition of the issuer's revocations (it names a distribution
  /// point); matching it with the certificate's CRL distribution points is
  /// not supported.
  partitioned,

  /// A critical extension this library does not understand.
  unknownCriticalExtension,
}

/// Facts about one piece of revocation data fetched for one certificate (an
/// OCSP response or a CRL), gathered without any judgement: whether it
/// is acceptable, authorized or fresh is decide's.
@JsonSerializable()
final class RevocationDiagnostic {
  const RevocationDiagnostic({
    required this.id,
    required this.kind,
    required this.der,
    required this.certificateId,
    this.formatFailure,
    this.producedAt,
    this.thisUpdate,
    this.nextUpdate,
    this.status,
    this.revocationTime,
    this.revocationReason,
    this.signatureCheck,
    this.responderCertificateId,
    this.responderIsIssuer = false,
    this.responderIssuedByIssuer = false,
    this.embedded = false,
    this.crlScopeProblems = const [],
  });

  factory RevocationDiagnostic.fromJson(Map<String, dynamic> json) =>
      _$RevocationDiagnosticFromJson(json);

  Map<String, dynamic> toJson() => _$RevocationDiagnosticToJson(this);

  /// Stable id within this diagnostic data, e.g. `R-0`.
  final String id;
  final RevocationKind kind;

  /// The data as the source returned it.
  @BytesConverter()
  final Uint8List der;

  /// Id (into [DiagnosticData.certificates]) of the certificate it was
  /// fetched for.
  final String certificateId;

  /// Set when it could not be read, or is no usable answer (an OCSP
  /// response whose status is not successful); the other facts are then
  /// absent.
  final String? formatFailure;

  /// OCSP `producedAt`, and `thisUpdate` / `nextUpdate` of the answer about
  /// [certificateId] (UTC).
  final DateTime? producedAt;
  final DateTime? thisUpdate;
  final DateTime? nextUpdate;

  /// The status the response gives [certificateId]; null when the response
  /// says nothing about that certificate (no `CertID` matches it and its
  /// issuer).
  final OcspCertStatus? status;
  final DateTime? revocationTime;

  /// CRLReason value (RFC 5280 5.3.1) of a revoked certificate.
  final int? revocationReason;

  /// The response signature checked against the responder certificate; null
  /// when no responder certificate was found.
  final SignatureCheckStatus? signatureCheck;

  /// Id of the certificate that signed the response, if found (embedded in
  /// the response, or the issuer itself).
  final String? responderCertificateId;

  /// The responder certificate is the issuer of [certificateId].
  final bool responderIsIssuer;

  /// The issuer's key verifies the signature on the responder certificate
  /// (a delegated responder, RFC 6960 4.2.2.2).
  final bool responderIssuedByIssuer;

  /// It was found inside the signature (or a timestamp token), not given by
  /// a revocation source.
  final bool embedded;

  /// For a CRL: why it does not cover [certificateId]; empty when it does.
  /// A CRL has no responder: [responderCertificateId] is the issuer that
  /// signed it, [status] is good unless the CRL lists the certificate.
  final List<CrlScopeProblem> crlScopeProblems;
}

/// Facts about one signature (one CMS SignerInfo).
@JsonSerializable()
final class SignatureDiagnostic {
  const SignatureDiagnostic({
    required this.index,
    required this.formatIssues,
    required this.digestAlgorithmOid,
    required this.signatureAlgorithmOid,
    required this.signedAttributesPresent,
    required this.signedAttributesDer,
    required this.signingTime,
    required this.signingCertificateReference,
    required this.signingCertificateId,
    required this.signingCertificateReferenceMatches,
    required this.contentAvailable,
    required this.messageDigestMatches,
    required this.signatureCheck,
    required this.scope,
    required this.certificateChain,
    this.timestamps = const [],
  });

  factory SignatureDiagnostic.fromJson(Map<String, dynamic> json) =>
      _$SignatureDiagnosticFromJson(json);

  Map<String, dynamic> toJson() => _$SignatureDiagnosticToJson(this);

  /// Position among the signatures of the document.
  final int index;

  /// Structural problems with the signed attributes, checked by FC.
  final List<MessageCode> formatIssues;
  final String digestAlgorithmOid;
  final String signatureAlgorithmOid;
  final bool signedAttributesPresent;

  /// Whether the signed attributes SET OF is in DER order (ADR-0004).
  final bool signedAttributesDer;
  final DateTime? signingTime;

  /// Null when no signing-certificate attribute is present.
  final SigningCertificateReference? signingCertificateReference;

  /// Id of the certificate the signer identifier points to, if found.
  final String? signingCertificateId;

  /// Whether the signing certificate matches its signed reference; null when
  /// there is nothing to compare.
  final bool? signingCertificateReferenceMatches;

  /// False for a detached signature without its document.
  final bool contentAvailable;

  /// messageDigest attribute equals the digest of the content; null when it
  /// could not be compared.
  final bool? messageDigestMatches;

  /// Null when the check could not run (no content, no signing certificate).
  final SignatureCheckStatus? signatureCheck;
  final SignatureScope? scope;

  /// Ids (into [DiagnosticData.certificates]) of the certification path
  /// from the signing certificate (first) to a trust anchor (last), built
  /// from the embedded certificates and the caller's pool. Null when no
  /// path to a trust anchor exists.
  final List<String>? certificateChain;

  /// The signature timestamps of this signature, in transmission order.
  final List<TimestampDiagnostic> timestamps;
}

/// Everything collect learned about a signed document, before any judgement.
///
/// Serializes to JSON (bytes as base64, times as ISO 8601 UTC) so any
/// validation can be reproduced from one file (ADR-0007).
///
/// Revocation data is gathered from the revocation source, if any
/// ([revocations]); CRLs and data embedded in the signature follow.
@JsonSerializable()
final class DiagnosticData {
  const DiagnosticData({
    required this.formatFailure,
    required this.certificates,
    required this.signatures,
    this.warnings = const [],
    this.revocations = const [],
  });

  factory DiagnosticData.fromJson(Map<String, dynamic> json) =>
      _$DiagnosticDataFromJson(json);

  Map<String, dynamic> toJson() => _$DiagnosticDataToJson(this);

  /// Set when the input could not be read as a CAdES signature at all.
  final String? formatFailure;
  final List<CertificateDiagnostic> certificates;
  final List<SignatureDiagnostic> signatures;

  /// Non-DER forms found outside the signed attributes; they never change an
  /// indication (ADR-0004).
  final List<ValidationWarning> warnings;

  /// Revocation data fetched for the certificates of the signatures' and
  /// timestamps' paths, each tied to the certificate it concerns.
  final List<RevocationDiagnostic> revocations;
}

import 'dart:convert';

import 'package:json_annotation/json_annotation.dart';

part 'policy.g.dart';

/// What decide does when a constraint is not satisfied (DSS `Level`).
enum ConstraintLevel {
  /// The building block fails (or is indeterminate, as the constraint says).
  fail,

  /// A warning message is reported; the outcome is unchanged.
  warn,

  /// An informational message is reported; the outcome is unchanged.
  inform,

  /// The constraint is not evaluated.
  ignore,
}

/// A policy JSON document that cannot be read.
final class PolicyFormatException implements FormatException {
  const PolicyFormatException(this.message, {this.key});

  @override
  final String message;

  /// The offending JSON key, when the problem is tied to one.
  final String? key;

  @override
  dynamic get source => null;

  @override
  int? get offset => null;

  @override
  String toString() => key == null
      ? 'PolicyFormatException: $message'
      : 'PolicyFormatException: "$key": $message';
}

Duration _seconds(Object? json) {
  if (json is! int || json < 0) {
    throw const FormatException('must be a whole number of seconds, 0 or more');
  }
  return Duration(seconds: json);
}

/// A [Duration] as whole seconds in JSON.
final class SecondsConverter implements JsonConverter<Duration, Object?> {
  const SecondsConverter();

  @override
  Duration fromJson(Object? json) => _seconds(json);

  @override
  Object? toJson(Duration object) => object.inSeconds;
}

/// A nullable [Duration] as whole seconds, or null.
final class NullableSecondsConverter
    implements JsonConverter<Duration?, Object?> {
  const NullableSecondsConverter();

  @override
  Duration? fromJson(Object? json) => json == null ? null : _seconds(json);

  @override
  Object? toJson(Duration? object) => object?.inSeconds;
}

/// The validation policy: one [ConstraintLevel] per constraint (ADR-0007).
///
/// The default-constructed policy equals DSS's default policy
/// (`constraint.xml`, release [dssVersion]); each constraint documents its
/// DSS element. JSON keys are the field names; missing keys keep the DSS
/// default.
@JsonSerializable(checked: true, disallowUnrecognizedKeys: true)
final class ValidationPolicy {
  const ValidationPolicy({
    this.referenceDataExistence = ConstraintLevel.fail,
    this.referenceDataIntact = ConstraintLevel.fail,
    this.signatureIntact = ConstraintLevel.fail,
    this.prospectiveCertificateChain = ConstraintLevel.fail,
    this.signingCertificateNotExpired = ConstraintLevel.fail,
    this.revocationDataAvailable = ConstraintLevel.fail,
    this.signingCertificatePresent = ConstraintLevel.warn,
    this.certDigestPresent = ConstraintLevel.fail,
    this.certDigestMatch = ConstraintLevel.fail,
    this.issuerSerialMatch = ConstraintLevel.warn,
    this.signingTime = ConstraintLevel.fail,
    this.signingTimeInCertRange = ConstraintLevel.fail,
    this.caCertificateNotExpired = ConstraintLevel.fail,
    this.caCertificateCa = ConstraintLevel.fail,
    this.caCertificateMaxPathLength = ConstraintLevel.fail,
    this.caCertificateKeyUsage = ConstraintLevel.fail,
    this.cryptographic = ConstraintLevel.fail,
    this.algorithmExpiration = ConstraintLevel.fail,
    this.notRevoked = ConstraintLevel.fail,
    this.revocationIssuerNotExpired = ConstraintLevel.fail,
    this.revocationTimeAgainstBestSignatureTime = ConstraintLevel.fail,
    this.bestSignatureTimeBeforeExpiration = ConstraintLevel.fail,
    this.timestampDelay = ConstraintLevel.ignore,
    this.maxTimestampDelay = Duration.zero,
    this.maxFreshness,
    this.clockSkew = Duration.zero,
  });

  /// Reads a policy from decoded JSON. Throws [PolicyFormatException].
  factory ValidationPolicy.fromJson(Map<String, dynamic> json) {
    try {
      return _$ValidationPolicyFromJson(json);
    } on CheckedFromJsonException catch (e) {
      throw PolicyFormatException(e.message ?? 'invalid value', key: e.key);
    }
  }

  /// Reads a policy from JSON text. Throws [PolicyFormatException].
  factory ValidationPolicy.fromJsonString(String text) {
    final Object? decoded;
    try {
      decoded = jsonDecode(text);
    } on FormatException catch (e) {
      throw PolicyFormatException('not valid JSON: ${e.message}');
    }
    if (decoded is! Map<String, dynamic>) {
      throw const PolicyFormatException('a policy must be a JSON object');
    }
    return ValidationPolicy.fromJson(decoded);
  }

  Map<String, dynamic> toJson() => _$ValidationPolicyToJson(this);

  String toJsonString() => jsonEncode(toJson());

  /// The DSS release whose `constraint.xml` supplies the defaults.
  static const String dssVersion = '6.5.1';

  /// SignatureConstraints/BasicSignatureConstraints/ReferenceDataExistence:
  /// the signed content is available (CV).
  @JsonKey(defaultValue: ConstraintLevel.fail)
  final ConstraintLevel referenceDataExistence;

  /// .../BasicSignatureConstraints/ReferenceDataIntact: the content digest
  /// equals the messageDigest attribute (CV).
  @JsonKey(defaultValue: ConstraintLevel.fail)
  final ConstraintLevel referenceDataIntact;

  /// .../BasicSignatureConstraints/SignatureIntact: the signature value
  /// verifies (CV).
  @JsonKey(defaultValue: ConstraintLevel.fail)
  final ConstraintLevel signatureIntact;

  /// .../BasicSignatureConstraints/ProspectiveCertificateChain: a chain to a
  /// trust anchor exists (XCV).
  @JsonKey(defaultValue: ConstraintLevel.fail)
  final ConstraintLevel prospectiveCertificateChain;

  /// .../BasicSignatureConstraints/SigningCertificate/NotExpired: the signing
  /// certificate is valid at the validation time (XCV).
  @JsonKey(defaultValue: ConstraintLevel.fail)
  final ConstraintLevel signingCertificateNotExpired;

  /// .../SigningCertificate/RevocationDataAvailable: revocation data for the
  /// signing certificate was found (XCV). DSS applies the same level to each
  /// CACertificate/RevocationDataAvailable; so does decide. Never satisfied in
  /// this slice (no revocation data is collected yet).
  @JsonKey(defaultValue: ConstraintLevel.fail)
  final ConstraintLevel revocationDataAvailable;

  /// SignatureConstraints/SignedAttributes/SigningCertificatePresent (ISC).
  @JsonKey(defaultValue: ConstraintLevel.warn)
  final ConstraintLevel signingCertificatePresent;

  /// .../SignedAttributes/CertDigestPresent (ISC).
  @JsonKey(defaultValue: ConstraintLevel.fail)
  final ConstraintLevel certDigestPresent;

  /// .../SignedAttributes/CertDigestMatch (ISC).
  @JsonKey(defaultValue: ConstraintLevel.fail)
  final ConstraintLevel certDigestMatch;

  /// .../SignedAttributes/IssuerSerialMatch (ISC).
  @JsonKey(defaultValue: ConstraintLevel.warn)
  final ConstraintLevel issuerSerialMatch;

  /// .../SignedAttributes/SigningTime: a signing-time attribute is present
  /// (SAV).
  @JsonKey(defaultValue: ConstraintLevel.fail)
  final ConstraintLevel signingTime;

  /// .../SignedAttributes/SigningTimeInCertRange: the claimed signing time is
  /// inside the signing certificate's validity (SAV).
  @JsonKey(defaultValue: ConstraintLevel.fail)
  final ConstraintLevel signingTimeInCertRange;

  /// .../BasicSignatureConstraints/CACertificate/NotExpired: every CA
  /// certificate of the chain (trust anchors excepted) is valid at the
  /// validation time (XCV).
  @JsonKey(defaultValue: ConstraintLevel.fail)
  final ConstraintLevel caCertificateNotExpired;

  /// .../CACertificate/CA: each issuer is a CA (basicConstraints) (XCV).
  @JsonKey(defaultValue: ConstraintLevel.fail)
  final ConstraintLevel caCertificateCa;

  /// .../CACertificate/MaxPathLength: the path length constraint holds (XCV).
  @JsonKey(defaultValue: ConstraintLevel.fail)
  final ConstraintLevel caCertificateMaxPathLength;

  /// .../CACertificate/KeyUsage: each CA's key usage allows keyCertSign (XCV).
  @JsonKey(defaultValue: ConstraintLevel.fail)
  final ConstraintLevel caCertificateKeyUsage;

  /// Cryptographic (inherited by every `<Cryptographic />` below
  /// SignatureConstraints): the algorithms and key sizes of the signature and
  /// of each certificate in the path must be acceptable (XCV, SAV). The
  /// acceptable algorithms and minimum key sizes are DSS's own (RSA from 786
  /// bits, ECDSA from 160 bits, SHA-1 and up).
  @JsonKey(defaultValue: ConstraintLevel.fail)
  final ConstraintLevel cryptographic;

  /// Cryptographic/AlgoExpirationDate: no algorithm or key size has passed
  /// its expiry date (DSS's table, ETSI TS 119 312) at the validation time.
  /// As in DSS, an expiry that falls after the policy update date
  /// (2026-02-01) is only a warning, whatever this level says.
  @JsonKey(defaultValue: ConstraintLevel.fail)
  final ConstraintLevel algorithmExpiration;

  /// .../SigningCertificate/NotRevoked (and each CACertificate/NotRevoked):
  /// the chosen revocation data does not say the certificate was revoked at
  /// the time being judged (XCV).
  @JsonKey(defaultValue: ConstraintLevel.fail)
  final ConstraintLevel notRevoked;

  /// .../SigningCertificate/RevocationIssuerNotExpired: the certificate of an
  /// OCSP responder was valid when it signed the response (XCV). DSS applies
  /// it to the CRL or OCSP issuer; here only OCSP responders are checked.
  @JsonKey(defaultValue: ConstraintLevel.fail)
  final ConstraintLevel revocationIssuerNotExpired;

  /// Timestamp/RevocationTimeAgainstBestSignatureTime: in the past process
  /// (certificates judged at the best-signature-time), the signing
  /// certificate was not revoked before that time. It replaces [notRevoked]
  /// for that judgement.
  @JsonKey(defaultValue: ConstraintLevel.fail)
  final ConstraintLevel revocationTimeAgainstBestSignatureTime;

  /// Timestamp/BestSignatureTimeBeforeExpirationDateOfSigningCertificate: in
  /// the past process the best-signature-time is before the signing
  /// certificate expires. It replaces [signingCertificateNotExpired]'s
  /// expiry check for that judgement.
  @JsonKey(defaultValue: ConstraintLevel.fail)
  final ConstraintLevel bestSignatureTimeBeforeExpiration;

  /// Timestamp/TimestampDelay: the best-signature-time is at most
  /// [maxTimestampDelay] after the claimed signing time (SAV,
  /// SIG_CONSTRAINTS_FAILURE). DSS default: IGNORE.
  @JsonKey(defaultValue: ConstraintLevel.ignore)
  final ConstraintLevel timestampDelay;

  /// The value of Timestamp/TimestampDelay (DSS `Unit`/`Value`, here whole
  /// seconds). Only used when [timestampDelay] is not ignore.
  @SecondsConverter()
  final Duration maxTimestampDelay;

  /// The oldest revocation data accepted, measured from the validation time
  /// to the data's `thisUpdate`; null (the default) sets no such limit. DSS:
  /// `RevocationFreshness` with `Level="IGNORE"` by default; a `FAIL` level
  /// with a `Unit`/`Value` is a value here. Data that is too old makes the
  /// certificate INDETERMINATE / TRY_LATER, as in DSS. When null, data is
  /// only judged against the best-signature-time (issued after it).
  @NullableSecondsConverter()
  final Duration? maxFreshness;

  /// Tolerance applied to every freshness comparison, for clocks that differ
  /// a little (responder, timestamp authority, validator). DSS has no such
  /// setting: the default is zero, no tolerance.
  @SecondsConverter()
  final Duration clockSkew;
}

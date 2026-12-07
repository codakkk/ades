import 'dart:typed_data';

import 'package:ades/ades.dart';

/// The one place the CLI calls the core's validation and signing.
final class CoreOutcome {
  CoreOutcome(this.report, {required this.diagnosticJson});
  final ValidationReport report;

  /// The diagnostic data as JSON-encodable objects.
  final Map<String, Object?> diagnosticJson;
}

Future<CoreOutcome> runCoreValidation({
  required Uint8List signature,
  required Uint8List? document,
  required List<TrustAnchor> trustAnchors,
  required List<Uint8List> pool,
  required DateTime? validationTime,
  ValidationPolicy policy = const ValidationPolicy(),
  RevocationSource? revocationSource,
}) async {
  final validator = Validator(
    trustAnchors: trustAnchors,
    certificatePool: pool,
    revocationSource: revocationSource,
  );
  final data = await validator.collect(signature, detachedContent: document);
  final report = Validator.decide(
    data,
    policy: policy,
    validationTime: validationTime,
  );
  return CoreOutcome(report, diagnosticJson: data.toJson());
}

Future<Uint8List> signWithCore({
  required Uint8List document,
  required SigningCredential credential,
  required bool detached,
  required DateTime? signingTime,
  TimestampSource? timestampSource,
  BigInt? timestampNonce,
  ({
    RevocationSource revocationSource,
    CertificateSource? certificateSource,
    List<X509Certificate> pool,
  })?
  longTerm,
}) async {
  // The credential decides the key type; take its SHA-256 algorithm.
  final supported = credential.supportedAlgorithms;
  final algorithm = supported.firstWhere(
    (a) => a.digest == DigestAlgorithm.sha256,
    orElse: () => supported.first,
  );
  return Cades.sign(
    document: document,
    credential: credential,
    algorithm: algorithm,
    detached: detached,
    signingTime: signingTime,
    timestampSource: timestampSource,
    timestampNonce: timestampNonce,
    revocationSource: longTerm?.revocationSource,
    certificateSource: longTerm?.certificateSource,
    pool: longTerm?.pool ?? const [],
  );
}

/// [policy] null: the core's extension policy (revocation not required).
Future<Uint8List> extendWithCore({
  required Uint8List signature,
  required Uint8List? document,
  required List<TrustAnchor> trustAnchors,
  required List<X509Certificate> pool,
  required DateTime? validationTime,
  required ValidationPolicy? policy,
  TimestampSource? timestampSource,
  BigInt? timestampNonce,
  RevocationSource? revocationSource,
  CertificateSource? certificateSource,
}) => policy == null
    ? Cades.extend(
        signature: signature,
        detachedContent: document,
        trustAnchors: trustAnchors,
        pool: pool,
        validationTime: validationTime,
        timestampSource: timestampSource,
        timestampNonce: timestampNonce,
        revocationSource: revocationSource,
        certificateSource: certificateSource,
      )
    : Cades.extend(
        signature: signature,
        detachedContent: document,
        trustAnchors: trustAnchors,
        pool: pool,
        policy: policy,
        validationTime: validationTime,
        timestampSource: timestampSource,
        timestampNonce: timestampNonce,
        revocationSource: revocationSource,
        certificateSource: certificateSource,
      );

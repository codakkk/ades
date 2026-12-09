/// Errors thrown while creating a signature.
///
/// Validation never throws for bad input (it reports); creation does,
/// because a creation failure is the caller's to handle. The hierarchy is
/// sealed so that a `switch` over it is exhaustive. Each public creation
/// method documents the subtypes it throws.
sealed class AdesException implements Exception {
  const AdesException(this.message);

  final String message;

  @override
  String toString() => '$runtimeType: $message';
}

/// The signing certificate is not a parsable X.509 certificate.
final class InvalidCertificateException extends AdesException {
  const InvalidCertificateException(super.message);
}

/// The signing key is weaker than policy allows (RSA below 2048 bits).
final class WeakKeyException extends AdesException {
  const WeakKeyException(super.message);
}

/// The digest algorithm is weaker than policy allows (SHA-1).
final class WeakDigestException extends AdesException {
  const WeakDigestException(super.message);
}

/// The signing credential cannot produce the requested signature algorithm
/// (or its key does not fit it). Raised before the credential is asked to
/// sign, so no PIN prompt is triggered for a doomed operation.
final class UnsupportedCredentialAlgorithmException extends AdesException {
  const UnsupportedCredentialAlgorithmException(super.message);
}

/// A signature draft could not be read back (wrong format or version, bad
/// base64, or fields that do not match its data to be signed).
final class InvalidDraftException extends AdesException {
  const InvalidDraftException(super.message);
}

/// The signature value or the document handed to completion does not match
/// the signature draft.
final class DraftMismatchException extends AdesException {
  const DraftMismatchException(super.message);
}

/// Why a timestamp was refused at creation.
enum TimestampFailure {
  /// The timestamp source threw (network down, TSA unreachable).
  sourceFailed,

  /// The TSA answered with a status other than granted.
  rejected,

  /// The response or the token inside it cannot be read.
  malformedResponse,

  /// The token attests another hash than the one that was requested.
  wrongImprint,

  /// The token does not carry the nonce of the request.
  wrongNonce,

  /// The token's signature, or its messageDigest, does not verify.
  badSignature,

  /// The TSA certificate is missing, does not match its signed reference,
  /// or lacks the timeStamping extended key usage.
  badCertificate,
}

/// A timestamp could not be obtained or did not pass the checks made before
/// it is embedded. Nothing was embedded: no signature is returned.
final class TimestampException extends AdesException {
  const TimestampException(this.reason, super.message, {this.cause});

  final TimestampFailure reason;

  /// What the timestamp source threw, for [TimestampFailure.sourceFailed].
  final Object? cause;
}

/// Why the long-term material of a B-LT signature could not be completed.
enum LongTermFailure {
  /// A chain (the signer's or the TSA's) does not reach a self-signed
  /// certificate from the credential, the pool and the certificate source.
  incompleteChain,

  /// No usable revocation data issued after the signature timestamp was
  /// found for a certificate of the signer's or the TSA's chain (or the
  /// revocation source failed).
  missingRevocation,
}

/// The long-term material for a B-LT signature is incomplete. Nothing was
/// embedded: no (partial) signature is returned.
final class LongTermException extends AdesException {
  const LongTermException(this.reason, super.message, {this.cause});

  final LongTermFailure reason;

  /// What the source threw, when a source failure is the cause.
  final Object? cause;
}

/// A signing credential failed while signing. [cause] is what it threw.
/// (Raised by the one-call sign of ticket 10 and by signing vehicles.)
final class SigningFailedException extends AdesException {
  const SigningFailedException(super.message, {this.cause});

  final Object? cause;
}

/// Why an existing signature was not extended.
enum ExtensionFailure {
  /// The signature does not validate at its current level under the policy
  /// given (nothing is built on a bad signature).
  validationFailed,

  /// The signature is not at the level the request needs: B-B for a
  /// timestamp, B-T for revocation data only (B-LT is not extended further).
  levelMismatch,

  /// The structure cannot be extended: more than one signer, or content that
  /// cannot be streamed as it is.
  unsupportedStructure,
}

/// An existing signature could not be extended. Nothing was built.
final class ExtensionException extends AdesException {
  const ExtensionException(this.reason, super.message, {this.indication});

  final ExtensionFailure reason;

  /// For [ExtensionFailure.validationFailed], the indication found, with its
  /// sub-indication, as written in the standard (for example
  /// `INDETERMINATE/NO_CERTIFICATE_CHAIN_FOUND`).
  final String? indication;
}

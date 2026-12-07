import 'dart:typed_data';

import '../x509/certificate.dart';

// Source interfaces (ADR-0011): the core defines them and never implements
// network access. `ades_online` provides HTTP implementations; tests use
// in-memory fakes. A source that has nothing to offer returns an empty
// result; a source that fails throws, and the caller treats that as "this
// source is unavailable".

/// Gets a timestamp token (RFC 3161) from a time-stamping authority.
abstract interface class TimestampSource {
  /// Sends a DER `TimeStampReq` and returns the DER `TimeStampResp`. The
  /// core checks the response; the source only carries it.
  Future<Uint8List> timestamp(Uint8List timeStampReq);
}

/// The kind of a piece of revocation data.
enum RevocationKind { ocsp, crl }

/// One piece of revocation data: a DER `OCSPResponse` or a DER
/// `CertificateList`, as the source returned it (not yet validated).
final class RevocationData {
  RevocationData(this.kind, Uint8List der)
    : der = Uint8List.fromList(der).asUnmodifiableView();

  final RevocationKind kind;
  final Uint8List der;
}

/// Which certificate to look up revocation data for.
final class RevocationRequest {
  const RevocationRequest({required this.certificate, required this.issuer});

  final X509Certificate certificate;

  /// The certificate that issued [certificate] (needed to build an OCSP
  /// request and to pick CRLs).
  final X509Certificate issuer;
}

/// Gets revocation data (OCSP responses, CRLs) for a certificate.
abstract interface class RevocationSource {
  Future<List<RevocationData>> fetch(RevocationRequest request);
}

/// Finds certificates, for completing a chain (for example from the AIA
/// extension).
abstract interface class CertificateSource {
  /// DER candidates for the issuer of [certificate]. May contain
  /// certificates that are not its issuer; the caller checks.
  Future<List<Uint8List>> issuersOf(X509Certificate certificate);
}

import 'dart:typed_data';

import '../asn1/asn1.dart';
import '../asn1/structure.dart';
import '../bytes.dart';
import '../cms/signed_data.dart';
import '../crypto/algorithms.dart';
import '../crypto/crypto_provider.dart';
import '../validation/diagnostic_data.dart';
import '../validation/signer_checks.dart';
import '../x509/certificate.dart';
import 'rfc3161.dart';

/// What was read from a timestamp token (RFC 3161 `TimeStampToken`, a CMS
/// SignedData holding a TSTInfo) and checked without any trust decision.
/// Shared by creation (before a token is embedded) and by validation
/// (collect), so both look at a token the same way.
final class TokenInspection {
  TokenInspection._({
    this.formatFailure,
    this.cms,
    this.tst,
    this.certificates = const [],
    this.tsaCertificate,
    this.reference,
    this.referenceMatches,
    this.messageDigestMatches,
    this.signatureCheck,
    this.imprintMatches,
  });

  /// Set when the token could not be read; every other field is then null.
  final String? formatFailure;
  final CmsSignedData? cms;
  final TstInfo? tst;

  /// The certificates embedded in the token.
  final List<X509Certificate> certificates;

  /// The certificate named by the signer identifier, null when not embedded.
  final X509Certificate? tsaCertificate;

  /// The signing-certificate attribute of the token's signer.
  final SigningCertificateReference? reference;
  final bool? referenceMatches;

  /// The messageDigest attribute equals the digest of the TSTInfo.
  final bool? messageDigestMatches;

  /// Null when it could not run (no TSA certificate, no signed attributes).
  final SignatureCheckStatus? signatureCheck;

  /// The imprint equals the hash of the timestamped data under the token's
  /// hash algorithm; null when that algorithm is unknown.
  final bool? imprintMatches;

  /// Reads [token] (a DER ContentInfo) and checks it against [timestamped],
  /// the bytes that were timestamped (for a signature timestamp, the
  /// SignerInfo signature value). Never throws.
  static Future<TokenInspection> inspect(
    Uint8List token,
    Uint8List timestamped,
    CryptoProvider crypto,
  ) async {
    try {
      return await _inspect(token, timestamped, crypto);
    } on Object catch (e) {
      return TokenInspection._(formatFailure: 'unreadable timestamp token: $e');
    }
  }

  static Future<TokenInspection> _inspect(
    Uint8List token,
    Uint8List timestamped,
    CryptoProvider crypto,
  ) async {
    final CmsSignedData cms;
    final TstInfo tst;
    try {
      cms = CmsSignedData.parse(token);
      if (cms.contentType != TimestampOids.tstInfo) {
        return TokenInspection._(
          formatFailure: 'the token does not hold a TSTInfo',
        );
      }
      if (cms.content == null) {
        return TokenInspection._(formatFailure: 'the token has no TSTInfo');
      }
      tst = TstInfo.parse(cms.content!);
    } on Asn1Exception catch (e) {
      return TokenInspection._(formatFailure: 'invalid encoding: $e');
    } on StructureException catch (e) {
      return TokenInspection._(formatFailure: e.message);
    } on FormatException catch (e) {
      return TokenInspection._(formatFailure: e.message);
    }
    if (cms.signerInfos.length != 1) {
      return TokenInspection._(
        formatFailure: 'a timestamp token must have exactly one SignerInfo',
      );
    }
    final si = cms.signerInfos.single;
    final attrs = si.signedAttributes;
    if (attrs == null) {
      return TokenInspection._(
        formatFailure: 'the token has no signed attributes',
      );
    }

    final certs = <X509Certificate>[];
    for (final der in cms.certificates) {
      try {
        certs.add(X509Certificate.parse(der));
      } on FormatException {
        // ignored: if it was the TSA's, the TSA certificate is "not found"
      }
    }
    X509Certificate? tsa;
    for (final c in certs) {
      if (matchesSignerIdentifier(si.identifier, c)) {
        tsa = c;
        break;
      }
    }

    final digestAlg = DigestAlgorithm.fromOid(si.digestAlgorithmOid);
    bool? mdMatches;
    final md = attrs.byOid[CmsOids.messageDigest];
    if (digestAlg != null && md != null && md.length == 1) {
      try {
        mdMatches = bytesEqual(
          await crypto.digest(digestAlg, cms.content!),
          md.single.asOctetString,
        );
      } on Asn1Exception {
        mdMatches = false;
      }
    }

    SigningCertificateReference? ref;
    bool? refMatches;
    try {
      ref = await parseSigningCertificateReference(attrs, tsa, crypto);
    } on Object {
      ref = null; // reported as a missing reference
    }
    if (ref != null && tsa != null) {
      final alg = ref.hashAlgorithm;
      refMatches =
          alg != null &&
          bytesEqual(await crypto.digest(alg, tsa.der), ref.certHash);
    }

    SignatureCheckStatus? check;
    if (tsa != null) {
      check = await checkSignerInfoSignature(
        si,
        attrs.dtbs,
        digestAlg,
        tsa,
        crypto,
      );
    }

    final imprintAlg = DigestAlgorithm.fromOid(tst.hashAlgorithmOid);
    final bool? imprintMatches = imprintAlg == null
        ? null
        : bytesEqual(await crypto.digest(imprintAlg, timestamped), tst.imprint);

    return TokenInspection._(
      cms: cms,
      tst: tst,
      certificates: certs,
      tsaCertificate: tsa,
      reference: ref,
      referenceMatches: refMatches,
      messageDigestMatches: mdMatches,
      signatureCheck: check,
      imprintMatches: imprintMatches,
    );
  }
}

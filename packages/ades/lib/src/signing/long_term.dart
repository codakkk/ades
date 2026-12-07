import 'dart:typed_data';

import '../asn1/asn1.dart';
import '../bytes.dart';
import '../cms/signed_data.dart';
import '../crl/crl.dart';
import '../crypto/crypto_provider.dart';
import '../ocsp/ocsp.dart';
import '../sources/sources.dart';
import '../validation/diagnostic_data.dart' show OcspCertStatus;
import '../validation/signer_checks.dart' show issuedBy;
import '../x509/certificate.dart';
import 'exceptions.dart';

/// What a CAdES-B-LT signature carries beyond B-T (ETSI EN 319 122-1 6.3):
/// the certificates the signer's and the TSA's chains need, and one fresh
/// revocation answer per certificate that has an issuer.
final class LongTermMaterial {
  const LongTermMaterial(this.certificates, this.revocationValues);

  /// DER certificates for the SignedData `certificates` field.
  final List<Uint8List> certificates;

  /// The id-aa-ets-revocationValues attribute (unsigned).
  final Asn1Element revocationValues;
}

const _maxChain = 10;

/// Completes the chains of [signer] and of the TSA [tsa] and gathers, from
/// [revocation], answers issued after [genTime] (the signature timestamp)
/// for every certificate of both chains that is not self-signed. Throws
/// [LongTermException]; nothing partial is returned.
///
/// Chain order of preference for a missing issuer: [embedded] (the
/// credential's chain and the token's certificates), [pool], then
/// [certificateSource] (opt-in; AIA). A chain is complete at a self-signed
/// certificate: creation has no trust anchors and cannot know a shorter stop.
Future<LongTermMaterial> gatherLongTermMaterial({
  required X509Certificate signer,
  required X509Certificate tsa,
  required List<X509Certificate> embedded,
  required List<X509Certificate> tokenCertificates,
  required List<X509Certificate> pool,
  required CertificateSource? certificateSource,
  required RevocationSource revocation,
  required DateTime genTime,
  required CryptoProvider crypto,
}) async {
  final known = [...embedded, ...tokenCertificates, ...pool];
  final signerChain = await _complete(
    signer,
    known,
    certificateSource,
    crypto,
    'signer',
  );
  final tsaChain = await _complete(
    tsa,
    known,
    certificateSource,
    crypto,
    'timestamp authority',
  );

  final crls = <Uint8List>[];
  final ocsps = <Uint8List>[];
  final done = <X509Certificate>[];
  for (final chain in [signerChain, tsaChain]) {
    for (var i = 0; i + 1 < chain.length; i++) {
      final cert = chain[i];
      if (done.any((d) => bytesEqual(d.der, cert.der))) continue;
      done.add(cert);
      final List<RevocationData> offered;
      try {
        offered = await revocation.fetch(
          RevocationRequest(certificate: cert, issuer: chain[i + 1]),
        );
      } on Object catch (e) {
        throw LongTermException(
          LongTermFailure.missingRevocation,
          'the revocation source failed for ${cert.subject}: $e',
          cause: e,
        );
      }
      final pick = _fresh(offered, cert, genTime);
      if (pick == null) {
        throw LongTermException(
          LongTermFailure.missingRevocation,
          'no revocation data issued after the signature timestamp '
          '($genTime) for ${cert.subject}',
        );
      }
      (pick.kind == RevocationKind.ocsp ? ocsps : crls).add(pick.der);
    }
  }

  // The signer's whole chain goes into the signature; the TSA's only what
  // its token lacks.
  final tokenDers = [for (final c in tokenCertificates) c.der];
  final certificates = <Uint8List>[for (final c in signerChain) c.der];
  for (final c in tsaChain) {
    if (!tokenDers.any((d) => bytesEqual(d, c.der)) &&
        !certificates.any((d) => bytesEqual(d, c.der))) {
      certificates.add(c.der);
    }
  }
  const crlVals = Asn1Tag(Asn1Class.contextSpecific, true, 0);
  const ocspVals = Asn1Tag(Asn1Class.contextSpecific, true, 1);
  return LongTermMaterial(
    certificates,
    Asn1Element.sequence([
      Asn1Element.oid(CmsOids.revocationValues),
      Asn1Element.setOf([
        Asn1Element.sequence([
          if (crls.isNotEmpty)
            // EXPLICIT tags (RFC 5126 App. B), as DSS reads and writes them.
            Asn1Element.constructed(crlVals, [
              Asn1Element.sequence([for (final c in crls) decodeDer(c)]),
            ]),
          if (ocsps.isNotEmpty)
            Asn1Element.constructed(ocspVals, [
              Asn1Element.sequence([
                for (final o in ocsps) decodeDer(_basicOf(o)),
              ]),
            ]),
        ]),
      ]),
    ]),
  );
}

/// [leaf] up to a self-signed certificate (included).
Future<List<X509Certificate>> _complete(
  X509Certificate leaf,
  List<X509Certificate> known,
  CertificateSource? source,
  CryptoProvider crypto,
  String whose,
) async {
  final path = [leaf];
  while (true) {
    final cur = path.last;
    if (bytesEqual(cur.subjectDer, cur.issuerDer) &&
        await issuedBy(cur, cur, crypto)) {
      return path;
    }
    if (path.length >= _maxChain) break;
    X509Certificate? next;
    Future<X509Certificate?> find(Iterable<X509Certificate> from) async {
      for (final c in from) {
        if (bytesEqual(c.subjectDer, cur.issuerDer) &&
            !path.any((p) => bytesEqual(p.der, c.der)) &&
            await issuedBy(cur, c, crypto)) {
          return c;
        }
      }
      return null;
    }

    next = await find(known);
    if (next == null && source != null) {
      final List<Uint8List> offered;
      try {
        offered = await source.issuersOf(cur);
      } on Object catch (e) {
        throw LongTermException(
          LongTermFailure.incompleteChain,
          'the certificate source failed for ${cur.subject}: $e',
          cause: e,
        );
      }
      final parsed = <X509Certificate>[];
      for (final der in offered) {
        try {
          parsed.add(X509Certificate.parse(der));
        } on Object {
          // not a certificate: ignored, the chain is judged by what remains
        }
      }
      next = await find(parsed);
    }
    if (next == null) break;
    path.add(next);
  }
  throw LongTermException(
    LongTermFailure.incompleteChain,
    'the chain of the $whose does not reach a self-signed certificate: '
    'no issuer found for ${path.last.subject}',
  );
}

/// The first answer, OCSP before CRL, that says [cert] is good and was
/// issued after [genTime]. shortcut: an OCSP answer is matched on serial
/// number only and no signature is checked; validation checks both against
/// the issuer, and a wrong answer then reports the signature below B-LT.
RevocationData? _fresh(
  List<RevocationData> offered,
  X509Certificate cert,
  DateTime genTime,
) {
  bool ok(RevocationData d) {
    try {
      if (d.kind == RevocationKind.ocsp) {
        final basic = OcspResponse.parse(d.der).basic;
        return basic != null &&
            basic.responses.any(
              (r) =>
                  r.certId.serialNumber == cert.serialNumber &&
                  r.status == OcspCertStatus.good &&
                  r.thisUpdate.isAfter(genTime),
            );
      }
      final crl = CertificateList.parse(d.der);
      return bytesEqual(crl.issuerDer, cert.issuerDer) &&
          !crl.isDelta &&
          !crl.entries.containsKey(cert.serialNumber) &&
          crl.thisUpdate.isAfter(genTime);
    } on Object {
      return false;
    }
  }

  for (final kind in [RevocationKind.ocsp, RevocationKind.crl]) {
    for (final d in offered) {
      if (d.kind == kind && ok(d)) return d;
    }
  }
  return null;
}

/// The `BasicOCSPResponse` inside a DER `OCSPResponse`.
Uint8List _basicOf(Uint8List ocspResponse) {
  final bytes = decodeDer(ocspResponse).children![1].children!.single;
  return bytes.children![1].asOctetString;
}

import 'dart:typed_data';

import '../asn1/asn1.dart';
import '../crypto/algorithms.dart';
import '../crypto/crypto_provider.dart';
import '../crypto/default_crypto_provider.dart';
import '../x509/certificate.dart';

/// Builds a DER `OCSPRequest` (RFC 6960 4.1) asking about [certificate],
/// issued by [issuer]. Pure encoding; sending it is for `ades_online`.
///
/// The CertID is hashed with [digest]: SHA-1 by default, the one every
/// responder answers (RFC 5019). With a [nonce] the request carries the
/// nonce extension; the caller checks that the response echoes it.
Future<Uint8List> buildOcspRequest(
  X509Certificate certificate,
  X509Certificate issuer, {
  DigestAlgorithm digest = DigestAlgorithm.sha1,
  Uint8List? nonce,
  CryptoProvider crypto = const DefaultCryptoProvider(),
}) async {
  final certId = Asn1Element.sequence([
    Asn1Element.sequence([
      Asn1Element.oid(digest.oid),
      Asn1Element.nullValue(),
    ]),
    Asn1Element.octetString(await crypto.digest(digest, certificate.issuerDer)),
    Asn1Element.octetString(await crypto.digest(digest, issuer.publicKeyBytes)),
    Asn1Element.integer(certificate.serialNumber),
  ]);
  final tbs = Asn1Element.sequence([
    Asn1Element.sequence([
      Asn1Element.sequence([certId]),
    ]),
    if (nonce != null)
      Asn1Element.constructed(
        const Asn1Tag(Asn1Class.contextSpecific, true, 2),
        [
          Asn1Element.sequence([
            Asn1Element.sequence([
              Asn1Element.oid('1.3.6.1.5.5.7.48.1.2'),
              Asn1Element.octetString(Asn1Element.octetString(nonce).encode()),
            ]),
          ]),
        ],
      ),
  ]);
  return Asn1Element.sequence([tbs]).encode();
}

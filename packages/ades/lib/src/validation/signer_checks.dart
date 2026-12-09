import 'dart:typed_data';

import '../asn1/asn1.dart';
import '../asn1/structure.dart';
import '../bytes.dart';
import '../cms/signed_data.dart';
import '../crypto/algorithms.dart';
import '../crypto/crypto_provider.dart';
import '../x509/certificate.dart';
import 'diagnostic_data.dart';

// Checks on a CMS SignerInfo shared by the signature and the timestamp token
// (a timestamp token is itself a CMS SignedData).

bool matchesSignerIdentifier(SignerIdentifier sid, X509Certificate c) =>
    switch (sid) {
      IssuerAndSerial() =>
        bytesEqual(sid.issuerDer, c.issuerDer) &&
            sid.serialNumber == c.serialNumber,
      SubjectKeyId() =>
        c.subjectKeyIdentifier != null &&
            bytesEqual(sid.keyId, c.subjectKeyIdentifier!),
    };

Future<SigningCertificateReference?> parseSigningCertificateReference(
  CmsSignedAttributes? attrs,
  X509Certificate? signer,
  CryptoProvider crypto,
) async {
  if (attrs == null) return null;
  final v2 = attrs.byOid[CmsOids.signingCertificateV2];
  final v1 = attrs.byOid[CmsOids.signingCertificate];
  final isV2 = v2 != null && v2.isNotEmpty;
  final values = isV2 ? v2 : v1;
  if (values == null || values.isEmpty) return null;
  if (values.length != 1) throw const StructureException('duplicate attribute');
  final sc = values.single.sequenceOf('SigningCertificate');
  final certs = sc.first.sequenceOf('certs');
  if (certs.isEmpty) throw const StructureException('empty certs');
  final id = certs.first.sequenceOf('ESSCertID');
  var i = 0;
  DigestAlgorithm? alg = isV2 ? DigestAlgorithm.sha256 : DigestAlgorithm.sha1;
  if (isV2 && id[i].tag == Asn1Tag.sequence) {
    final p = id[i++].sequenceOf('hashAlgorithm');
    alg = DigestAlgorithm.fromOid(p[0].asOid);
  }
  final hash = id[i++].asOctetString;
  bool? issuerSerial;
  if (i < id.length && signer != null) {
    final is_ = id[i].sequenceOf('IssuerSerial');
    final gns = is_[0].sequenceOf('GeneralNames');
    final serial = is_[1].expect(Asn1Tag.integer, 'serialNumber').asInteger;
    final dir = gns.where((g) => g.isContext(4)).toList();
    issuerSerial =
        serial == signer.serialNumber &&
        dir.length == 1 &&
        bytesEqual(dir.single.children!.single.encoded, signer.issuerDer);
  }
  return SigningCertificateReference(
    version: isV2 ? 2 : 1,
    hashAlgorithm: alg,
    certHash: hash,
    issuerSerialMatches: issuerSerial,
  );
}

Future<SignatureCheckStatus> checkSignerInfoSignature(
  CmsSignerInfo si,
  Uint8List dtbs,
  DigestAlgorithm? digestAlg,
  X509Certificate signingCertificate,
  CryptoProvider crypto,
) async {
  final algorithm = SignatureAlgorithm.forCms(
    si.signatureAlgorithmOid,
    digestAlg,
  );
  if (algorithm == null) return SignatureCheckStatus.unsupported;
  try {
    final ok = await crypto.verify(
      algorithm: algorithm,
      key: signingCertificate.publicKey,
      message: dtbs,
      signature: si.signature,
    );
    return ok ? SignatureCheckStatus.verified : SignatureCheckStatus.invalid;
  } on UnsupportedAlgorithmException {
    return SignatureCheckStatus.unsupported;
  }
}

/// Whether [issuer]'s public key verifies the signature on [cert].
Future<bool> issuedBy(
  X509Certificate cert,
  X509Certificate issuer,
  CryptoProvider crypto,
) async {
  final algorithm = SignatureAlgorithm.fromOid(cert.signatureAlgorithmOid);
  if (algorithm == null) return false;
  try {
    return await crypto.verify(
      algorithm: algorithm,
      key: issuer.publicKey,
      message: cert.tbsBytes,
      signature: cert.signatureValue,
    );
  } on Object {
    return false;
  }
}

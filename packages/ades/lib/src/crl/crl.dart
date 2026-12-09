import 'dart:typed_data';

import '../asn1/asn1.dart';
import '../asn1/structure.dart';
import '../x509/time.dart';

/// One entry of `revokedCertificates` (RFC 5280 5.3).
final class CrlEntry {
  const CrlEntry(this.revocationDate, this.reason);

  final DateTime revocationDate;

  /// The CRLReason value (RFC 5280 5.3.1), when given.
  final int? reason;
}

/// The `issuingDistributionPoint` extension (RFC 5280 5.2.5), reduced to
/// what decides whether a CRL covers a certificate.
final class CrlScope {
  const CrlScope({
    this.onlyUserCerts = false,
    this.onlyCaCerts = false,
    this.onlyAttributeCerts = false,
    this.indirect = false,
    this.onlySomeReasons = false,
    this.hasDistributionPoint = false,
  });

  final bool onlyUserCerts;
  final bool onlyCaCerts;
  final bool onlyAttributeCerts;
  final bool indirect;
  final bool onlySomeReasons;

  /// Names a distribution point: the CRL is one partition of the issuer's
  /// revocations, for the certificates that point to it.
  final bool hasDistributionPoint;
}

/// A `CertificateList` (RFC 5280 5.1), read but not checked.
final class CertificateList {
  CertificateList._({
    required this.tbsBytes,
    required this.issuerDer,
    required this.thisUpdate,
    required this.nextUpdate,
    required this.entries,
    required this.scope,
    required this.isDelta,
    required this.unknownCriticalExtension,
    required this.signatureAlgorithmOid,
    required this.signature,
  });

  /// Parses a DER CRL. Throws [FormatException] when malformed.
  factory CertificateList.parse(Uint8List der) {
    try {
      return _parse(der);
    } on StructureException catch (e) {
      throw FormatException('malformed CRL: ${e.message}');
    } on Asn1Exception catch (e) {
      throw FormatException('malformed CRL: $e');
    }
  }

  static CertificateList _parse(Uint8List der) {
    final top = decodeDer(der).sequenceOf('CertificateList');
    if (top.length != 3) {
      throw const StructureException('CertificateList must have 3 parts');
    }
    final tbs = top[0];
    final f = tbs.sequenceOf('TBSCertList');
    var i = 0;
    if (i < f.length && f[i].tag == Asn1Tag.integer) i++; // version
    if (f.length < i + 3) {
      throw const StructureException('TBSCertList too short');
    }
    i++; // signature (the outer one is what is checked)
    final issuer = f[i++].expect(Asn1Tag.sequence, 'issuer');
    final thisUpdate = parseAsn1Time(f[i++], 'thisUpdate');
    DateTime? nextUpdate;
    if (i < f.length &&
        (f[i].tag == const Asn1Tag.universal(23) ||
            f[i].tag == const Asn1Tag.universal(24))) {
      nextUpdate = parseAsn1Time(f[i++], 'nextUpdate');
    }
    final entries = <BigInt, CrlEntry>{};
    if (i < f.length && f[i].tag == Asn1Tag.sequence) {
      for (final e in f[i++].sequenceOf('revokedCertificates')) {
        final p = e.sequenceOf('revokedCertificate');
        if (p.length < 2) throw const StructureException('entry too short');
        int? reason;
        if (p.length > 2) {
          for (final x in p[2].sequenceOf('crlEntryExtensions')) {
            final xp = x.sequenceOf('extension');
            if (xp.isNotEmpty && xp[0].asOid == _reasonCode) {
              reason = decodeDer(xp.last.asOctetString).asInteger.toInt();
            }
          }
        }
        entries[p[0].expect(Asn1Tag.integer, 'userCertificate').asInteger] =
            CrlEntry(parseAsn1Time(p[1], 'revocationDate'), reason);
      }
    }
    var scope = const CrlScope();
    var delta = false;
    String? unknownCritical;
    if (i < f.length && f[i].isContext(0)) {
      for (final x
          in f[i++]
              .childrenOf('crlExtensions')
              .single
              .sequenceOf('crlExtensions')) {
        final xp = x.sequenceOf('extension');
        if (xp.length < 2 || xp.length > 3) {
          throw const StructureException('extension malformed');
        }
        final oid = xp[0].asOid;
        final critical = xp.length == 3 && xp[1].asBoolean;
        final value = decodeDer(xp.last.asOctetString);
        if (oid == _issuingDistributionPoint) {
          scope = _parseScope(value);
        } else if (oid == _deltaCrlIndicator) {
          delta = true;
        } else if (critical && !_known.contains(oid)) {
          unknownCritical ??= oid;
        }
      }
    }
    if (i != f.length) {
      throw const StructureException('TBSCertList has unexpected elements');
    }
    final alg = top[1].sequenceOf('signatureAlgorithm');
    if (alg.isEmpty) throw const StructureException('empty signatureAlgorithm');
    return CertificateList._(
      tbsBytes: tbs.encoded,
      issuerDer: issuer.encoded,
      thisUpdate: thisUpdate,
      nextUpdate: nextUpdate,
      entries: Map.unmodifiable(entries),
      scope: scope,
      isDelta: delta,
      unknownCriticalExtension: unknownCritical,
      signatureAlgorithmOid: alg[0].asOid,
      signature: top[2].asBitString.bytes,
    );
  }

  static const _reasonCode = '2.5.29.21';
  static const _issuingDistributionPoint = '2.5.29.28';
  static const _deltaCrlIndicator = '2.5.29.27';
  // authorityKeyIdentifier, cRLNumber, issuerAltName, freshestCRL,
  // authorityInfoAccess: harmless when critical.
  static const _known = {'2.5.29.35', '2.5.29.20', '2.5.29.18', '2.5.29.46'};

  /// The exact `tbsCertList` bytes the issuer signed.
  final Uint8List tbsBytes;
  final Uint8List issuerDer;
  final DateTime thisUpdate;
  final DateTime? nextUpdate;

  /// Revoked certificates by serial number.
  final Map<BigInt, CrlEntry> entries;
  final CrlScope scope;

  /// A delta CRL (it lists changes only, not the full set).
  final bool isDelta;

  /// OID of the first critical extension this reader does not understand
  /// (RFC 5280 5.2: the CRL must then not be used).
  final String? unknownCriticalExtension;
  final String signatureAlgorithmOid;
  final Uint8List signature;
}

CrlScope _parseScope(Asn1Element e) {
  var user = false, ca = false, attr = false, indirect = false, reasons = false;
  var dp = false;
  for (final c in e.sequenceOf('issuingDistributionPoint')) {
    bool flag() => c.contentBytes.isNotEmpty && c.contentBytes[0] != 0;
    if (c.isContext(0)) dp = true;
    if (c.isContext(1)) user = flag();
    if (c.isContext(2)) ca = flag();
    if (c.isContext(3)) reasons = true;
    if (c.isContext(4)) indirect = flag();
    if (c.isContext(5)) attr = flag();
  }
  return CrlScope(
    onlyUserCerts: user,
    onlyCaCerts: ca,
    onlyAttributeCerts: attr,
    indirect: indirect,
    onlySomeReasons: reasons,
    hasDistributionPoint: dp,
  );
}

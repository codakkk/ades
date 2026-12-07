import 'dart:typed_data';

import '../asn1/asn1.dart';
import '../bytes.dart';
import '../asn1/structure.dart';
import '../cms/signed_data.dart';
import '../crypto/algorithms.dart';
import '../crypto/crypto_provider.dart';
import '../crypto/public_key.dart';
import '../crypto/stream_digester.dart';
import '../crl/crl.dart';
import '../ocsp/ocsp.dart';
import '../sources/sources.dart';
import '../timestamp/rfc3161.dart';
import '../timestamp/token.dart';
import '../x509/certificate.dart';
import '../x509/time.dart';
import '../x509/trust_anchor.dart';
import 'decide.dart' show unacceptableRevocation;
import 'diagnostic_data.dart';
import 'indication.dart';
import 'policy.dart';
import 'embedded_revocation.dart';
import 'signer_checks.dart';
import 'warning.dart';

/// Collect stage: parses [bytes] and gathers every fact decide needs.
/// Never throws on bad input; reports it in [DiagnosticData.formatFailure].
Future<DiagnosticData> collectDiagnosticData(
  Uint8List bytes, {
  required CryptoProvider crypto,
  required List<TrustAnchor> trustAnchors,
  List<X509Certificate> pool = const [],
  Uint8List? detachedContent,
  RevocationSource? revocationSource,
}) => _collect(
  () async => CmsSignedData.parse(bytes),
  detachedContent: detachedContent,
  crypto: crypto,
  trustAnchors: trustAnchors,
  pool: pool,
  revocationSource: revocationSource,
);

/// Like [collectDiagnosticData] for a stream: the encapsulated content is
/// hashed while it is read and never held in memory.
Future<DiagnosticData> collectDiagnosticDataStream(
  Stream<List<int>> input, {
  required CryptoProvider crypto,
  required List<TrustAnchor> trustAnchors,
  List<X509Certificate> pool = const [],
  Stream<List<int>>? detachedContent,
  RevocationSource? revocationSource,
}) => _collect(
  () => CmsSignedData.parseStream(input, crypto: crypto),
  detachedContent: null,
  detachedStream: detachedContent,
  crypto: crypto,
  trustAnchors: trustAnchors,
  pool: pool,
  revocationSource: revocationSource,
);

Future<DiagnosticData> _collect(
  Future<CmsSignedData> Function() read, {
  required CryptoProvider crypto,
  required List<TrustAnchor> trustAnchors,
  required List<X509Certificate> pool,
  required Uint8List? detachedContent,
  Stream<List<int>>? detachedStream,
  RevocationSource? revocationSource,
}) async {
  final CmsSignedData cms;
  try {
    cms = await read();
  } on Asn1Exception catch (e) {
    return _failure('invalid encoding: $e');
  } on StructureException catch (e) {
    return _failure(e.message);
  } on Object catch (e) {
    // Hostile input must never escape as an exception.
    return _failure('unreadable input: $e');
  }
  if (cms.signerInfos.isEmpty) return _failure('no SignerInfo present');

  final certs = <X509Certificate>[];
  final certDiags = <CertificateDiagnostic>[];
  for (final der in cms.certificates) {
    try {
      final c = X509Certificate.parse(der);
      certs.add(c);
      certDiags.add(_certDiag('C-${certDiags.length}', c, trustAnchors));
    } on Object {
      // An unparseable certificate is ignored; if it was the signer's, ISC
      // reports the signing certificate as not found.
    }
  }

  // A streamed detached document is read once, here, hashed for every digest
  // algorithm the signatures use. A document for an enveloping signature is
  // ignored (and not read). An error of the document stream propagates: it
  // is the caller's I/O, not a malformed signature.
  _StreamedDocument? streamed;
  if (cms.contentLength == null && detachedStream != null) {
    streamed = await _digestDocument(detachedStream, cms, crypto);
  }

  final signatures = <SignatureDiagnostic>[];
  for (var i = 0; i < cms.signerInfos.length; i++) {
    signatures.add(
      await _collectSignature(
        i,
        cms,
        cms.signerInfos[i],
        certs,
        certDiags,
        crypto,
        trustAnchors,
        pool,
        detachedContent,
        streamed,
        signatures.fold(0, (n, s) => n + s.timestamps.length),
      ),
    );
  }
  final embedded = [
    ...embeddedRevocation(cms),
    for (final s in signatures)
      for (final t in s.timestamps)
        if (t.formatFailure == null) ..._embeddedInToken(t.der),
  ];
  final revocations = revocationSource == null && embedded.isEmpty
      ? const <RevocationDiagnostic>[]
      : await _collectRevocation(
          revocationSource,
          embedded,
          signatures,
          certDiags,
          trustAnchors,
          crypto,
        );
  return DiagnosticData(
    formatFailure: null,
    certificates: List.unmodifiable(certDiags),
    signatures: List.unmodifiable(signatures),
    warnings: List.unmodifiable([for (final d in cms.deviations) _warning(d)]),
    revocations: List.unmodifiable(revocations),
  );
}

/// A detached document that was hashed while it was read.
final class _StreamedDocument {
  _StreamedDocument(this.length, this.digests);

  final int length;
  final Map<DigestAlgorithm, Uint8List> digests;
}

Future<_StreamedDocument> _digestDocument(
  Stream<List<int>> document,
  CmsSignedData cms,
  CryptoProvider crypto,
) async {
  final algorithms = {
    for (final si in cms.signerInfos)
      if (DigestAlgorithm.fromOid(si.digestAlgorithmOid)
          case final DigestAlgorithm a)
        a,
  };
  final digesters = {for (final a in algorithms) a: StreamDigester(crypto, a)};
  var length = 0;
  try {
    await for (final chunk in document) {
      length += chunk.length;
      for (final d in digesters.values) {
        d.add(chunk);
      }
    }
  } on Object {
    for (final d in digesters.values) {
      d.abort();
    }
    rethrow;
  }
  return _StreamedDocument(length, {
    for (final e in digesters.entries) e.key: await e.value.finish(),
  });
}

ValidationWarning _warning(BerDeviation d) {
  final code = switch (d.kind) {
    Asn1ErrorKind.indefiniteLength => WarningCode.indefiniteLength,
    Asn1ErrorKind.nonMinimalLength ||
    Asn1ErrorKind.nonMinimalTag ||
    Asn1ErrorKind.nonMinimalInteger => WarningCode.nonMinimalEncoding,
    Asn1ErrorKind.constructedNotAllowed => WarningCode.constructedString,
    Asn1ErrorKind.unsortedSet => WarningCode.unsortedSet,
    _ => WarningCode.nonDerEncoding,
  };
  return ValidationWarning(code, '${d.message} (offset ${d.offset})');
}

DiagnosticData _failure(String why) => DiagnosticData(
  formatFailure: why,
  certificates: const [],
  signatures: const [],
);

Future<SignatureDiagnostic> _collectSignature(
  int index,
  CmsSignedData cms,
  CmsSignerInfo si,
  List<X509Certificate> certs,
  List<CertificateDiagnostic> certDiags,
  CryptoProvider crypto,
  List<TrustAnchor> trustAnchors,
  List<X509Certificate> pool,
  Uint8List? detachedContent,
  _StreamedDocument? streamedDocument,
  int timestampOffset,
) async {
  final issues = <MessageCode>[];
  final attrs = si.signedAttributes;
  final digestAlg = DigestAlgorithm.fromOid(si.digestAlgorithmOid);

  Asn1Element? single(String oid, MessageCode missing) {
    final v = attrs?.byOid[oid];
    if (v == null || v.isEmpty) {
      issues.add(missing);
      return null;
    }
    if (v.length > 1) {
      issues.add(MessageCode.duplicateAttribute);
      return null;
    }
    return v.single;
  }

  String? contentTypeAttr;
  Uint8List? messageDigestAttr;
  DateTime? signingTime;
  try {
    final ct = single(CmsOids.contentType, MessageCode.missingContentType);
    contentTypeAttr = ct?.asOid;
    final md = single(CmsOids.messageDigest, MessageCode.missingMessageDigest);
    messageDigestAttr = md?.asOctetString;
    final st = attrs?.byOid[CmsOids.signingTime];
    if (st != null && st.length == 1) {
      signingTime = parseAsn1Time(st.single, 'signingTime');
    }
  } on Object {
    issues.add(MessageCode.malformedInput);
  }
  if (contentTypeAttr != null && contentTypeAttr != cms.contentType) {
    issues.add(MessageCode.contentTypeMismatch);
  }
  if (attrs == null) {
    issues
      ..clear()
      ..add(MessageCode.malformedInput);
  }

  // Signing certificate identification.
  int? certIdx;
  for (var i = 0; i < certs.length; i++) {
    if (matchesSignerIdentifier(si.identifier, certs[i])) {
      certIdx = i;
      break;
    }
  }

  // Signing certificate reference.
  SigningCertificateReference? ref;
  bool? refMatches;
  try {
    ref = await parseSigningCertificateReference(
      attrs,
      certIdx == null ? null : certs[certIdx],
      crypto,
    );
  } on Object {
    issues.add(MessageCode.malformedInput);
  }
  if (ref != null && certIdx != null) {
    final alg = ref.hashAlgorithm;
    if (alg == null) {
      refMatches = false;
    } else {
      final h = await crypto.digest(alg, certs[certIdx].der);
      refMatches = bytesEqual(h, ref.certHash);
    }
  }

  // Content and message digest. In-memory input is hashed here; streamed
  // input was hashed while reading, for the algorithms the SignedData lists.
  // A document supplied for an enveloping signature is ignored.
  final isDetached = cms.contentLength == null;
  final content = cms.content ?? detachedContent;
  final contentLength =
      cms.contentLength ?? detachedContent?.length ?? streamedDocument?.length;
  final scopeKind = isDetached
      ? SignatureScopeKind.detachedDocument
      : SignatureScopeKind.envelopedContent;
  final scopeName = isDetached ? 'Detached document' : 'Enveloped content';
  final scopeDescription = isDetached
      ? 'The document supplied alongside the detached signature'
      : 'The content encapsulated in the CMS SignedData';
  bool? mdMatches;
  SignatureScope? scope;
  if (contentLength != null) {
    Uint8List? h;
    if (digestAlg != null) {
      h = content != null
          ? await crypto.digest(digestAlg, content)
          : cms.contentDigests[digestAlg] ??
                streamedDocument?.digests[digestAlg];
      if (messageDigestAttr != null) {
        mdMatches = h != null && bytesEqual(h, messageDigestAttr);
      }
    }
    scope = SignatureScope(
      kind: scopeKind,
      name: scopeName,
      description: scopeDescription,
      length: contentLength,
      digestAlgorithm: h == null ? null : digestAlg,
      digest: h,
    );
  }

  // Cryptographic check.
  SignatureCheckStatus? check;
  if (certIdx != null && attrs != null) {
    check = await checkSignerInfoSignature(
      si,
      attrs.dtbs,
      digestAlg,
      certs[certIdx],
      crypto,
    );
  }

  List<String>? chain;
  if (certIdx != null) {
    chain = await _buildPath(
      certs[certIdx],
      certs,
      certDiags,
      trustAnchors,
      pool,
      crypto,
    );
  }

  final timestamps = <TimestampDiagnostic>[];
  for (final token
      in si.unsignedAttributes[TimestampOids.signatureTimeStampToken] ??
          const <Asn1Element>[]) {
    timestamps.add(
      await _collectTimestamp(
        'T-${timestampOffset + timestamps.length}',
        token.encoded,
        si.signature,
        certDiags,
        trustAnchors,
        pool,
        certs,
        crypto,
      ),
    );
  }

  return SignatureDiagnostic(
    index: index,
    formatIssues: List.unmodifiable(issues),
    digestAlgorithmOid: si.digestAlgorithmOid,
    signatureAlgorithmOid: si.signatureAlgorithmOid,
    signedAttributesPresent: attrs != null,
    signedAttributesDer: attrs?.isDer ?? false,
    signingTime: signingTime,
    signingCertificateReference: ref,
    signingCertificateId: certIdx == null ? null : certDiags[certIdx].id,
    signingCertificateReferenceMatches: refMatches,
    contentAvailable: contentLength != null,
    messageDigestMatches: mdMatches,
    signatureCheck: check,
    scope: scope,
    certificateChain: chain,
    timestamps: List.unmodifiable(timestamps),
  );
}

/// Facts about one signature timestamp: [token] covers [signatureValue].
/// The TSA certificate and the certificates of its path are registered in
/// [certDiags].
Future<TimestampDiagnostic> _collectTimestamp(
  String id,
  Uint8List token,
  Uint8List signatureValue,
  List<CertificateDiagnostic> certDiags,
  List<TrustAnchor> trustAnchors,
  List<X509Certificate> pool,
  List<X509Certificate> signatureCertificates,
  CryptoProvider crypto,
) async {
  final seen = await TokenInspection.inspect(token, signatureValue, crypto);
  final tst = seen.tst;
  if (seen.formatFailure != null || tst == null) {
    return TimestampDiagnostic(
      id: id,
      der: token,
      formatFailure: seen.formatFailure ?? 'unreadable timestamp token',
    );
  }
  final tsa = seen.tsaCertificate;
  String? tsaId;
  List<String>? chain;
  if (tsa != null) {
    var idx = certDiags.indexWhere((d) => bytesEqual(d.der, tsa.der));
    if (idx < 0) {
      certDiags.add(_certDiag('C-${certDiags.length}', tsa, trustAnchors));
      idx = certDiags.length - 1;
    }
    tsaId = certDiags[idx].id;
    chain = await _buildPath(
      tsa,
      // A B-LT signature carries the part of the TSA chain its token lacks.
      [...seen.certificates, ...signatureCertificates],
      certDiags,
      trustAnchors,
      pool,
      crypto,
    );
  }
  final si = seen.cms!.signerInfos.single;
  return TimestampDiagnostic(
    id: id,
    der: token,
    formatFailure: null,
    genTime: tst.genTime,
    imprintAlgorithmOid: tst.hashAlgorithmOid,
    imprintMatches: seen.imprintMatches,
    digestAlgorithmOid: si.digestAlgorithmOid,
    signatureAlgorithmOid: si.signatureAlgorithmOid,
    signedAttributesDer: si.signedAttributes?.isDer ?? false,
    messageDigestMatches: seen.messageDigestMatches,
    signatureCheck: seen.signatureCheck,
    signingCertificate: seen.reference,
    signingCertificateId: tsaId,
    signingCertificateReferenceMatches: seen.referenceMatches,
    certificateChain: chain,
  );
}

List<RevocationData> _embeddedInToken(Uint8List token) {
  try {
    return embeddedRevocation(CmsSignedData.parse(token));
  } on Object {
    return const [];
  }
}

/// Gathers every revocation candidate for every certificate of every path
/// (signatures and timestamps) that is not a trust anchor: what [embedded]
/// holds about it, and what [source] (if any) returns. A source that fails is
/// treated as having nothing. Embedded data that concerns no certificate of a
/// path is dropped, except unreadable data, kept once on the first
/// certificate so the report can say it was rejected. A delegated
/// responder without `id-pkix-ocsp-nocheck` must itself be proven not
/// revoked (RFC 6960 4.2.2.2.1), so its status is asked for as well, once:
/// that answer must come from its issuer directly.
Future<List<RevocationDiagnostic>> _collectRevocation(
  RevocationSource? source,
  List<RevocationData> embedded,
  List<SignatureDiagnostic> signatures,
  List<CertificateDiagnostic> certDiags,
  List<TrustAnchor> trustAnchors,
  CryptoProvider crypto,
) async {
  final queue = <(String, String, bool)>[]; // certificate, issuer, responder
  for (final chain in [
    for (final s in signatures) ...[
      s.certificateChain,
      for (final t in s.timestamps) t.certificateChain,
    ],
  ]) {
    if (chain == null) continue;
    for (var k = 0; k + 1 < chain.length; k++) {
      final id = chain[k];
      if (certDiags.firstWhere((d) => d.id == id).trustAnchor) continue;
      if (!queue.any((q) => q.$1 == id)) queue.add((id, chain[k + 1], false));
    }
  }
  final out = <RevocationDiagnostic>[];
  for (var q = 0; q < queue.length; q++) {
    final (certId, issuerId, isResponder) = queue[q];
    final cert = X509Certificate.parse(
      certDiags.firstWhere((d) => d.id == certId).der,
    );
    final issuer = X509Certificate.parse(
      certDiags.firstWhere((d) => d.id == issuerId).der,
    );
    var fetched = const <RevocationData>[];
    if (source != null) {
      try {
        fetched = await source.fetch(
          RevocationRequest(certificate: cert, issuer: issuer),
        );
      } on Object {
        // no data from this source
      }
    }
    for (final (d, isEmbedded) in [
      for (final d in embedded) (d, true),
      for (final d in fetched) (d, false),
    ]) {
      if (out.any(
        (r) => r.certificateId == certId && bytesEqual(r.der, d.der),
      )) {
        continue;
      }
      final id = 'R-${out.length}';
      final r = d.kind == RevocationKind.ocsp
          ? await _inspectOcsp(
              id,
              d.der,
              certId,
              cert,
              issuer,
              certDiags,
              trustAnchors,
              crypto,
              embedded: isEmbedded,
            )
          : await _inspectCrl(
              id,
              d.der,
              certId,
              cert,
              issuer,
              certDiags,
              crypto,
              embedded: isEmbedded,
            );
      if (isEmbedded) {
        final unreadable = r.formatFailure != null;
        final unrelated =
            !unreadable &&
            (d.kind == RevocationKind.ocsp
                ? r.status == null
                : r.crlScopeProblems.contains(CrlScopeProblem.wrongIssuer));
        if (unrelated || unreadable && q != 0) continue;
      }
      out.add(r);
      if (d.kind != RevocationKind.ocsp) continue;
      final responderId = r.responderCertificateId;
      if (!isResponder &&
          responderId != null &&
          r.responderIssuedByIssuer &&
          !certDiags.firstWhere((c) => c.id == responderId).ocspNoCheck &&
          !queue.any((e) => e.$1 == responderId)) {
        queue.add((responderId, issuerId, true));
      }
    }
  }
  return out;
}

/// Reads [d], offered for [cert] (issued by [issuer]), and judges it as
/// validation would (signature, scope, responder authorization). Returns the
/// facts when [policy] accepts it as revocation data for [cert], else null.
/// Never throws.
Future<RevocationDiagnostic?> acceptableRevocation(
  RevocationData d,
  X509Certificate cert,
  X509Certificate issuer,
  ValidationPolicy policy,
  CryptoProvider crypto,
) async {
  final certDiags = [
    _certDiag('C-0', cert, const []),
    _certDiag('C-1', issuer, const []),
  ];
  final r = d.kind == RevocationKind.ocsp
      ? await _inspectOcsp(
          'R-0',
          d.der,
          'C-0',
          cert,
          issuer,
          certDiags,
          const [],
          crypto,
          embedded: false,
        )
      : await _inspectCrl(
          'R-0',
          d.der,
          'C-0',
          cert,
          issuer,
          certDiags,
          crypto,
          embedded: false,
        );
  final data = DiagnosticData(
    formatFailure: null,
    certificates: certDiags,
    signatures: const [],
    revocations: [r],
  );
  return unacceptableRevocation(data, r, policy) == null ? r : null;
}

/// Reads one DER CRL fetched for [cert] (issued by [issuer]) and checks its
/// signature against [issuer], and whether it covers [cert]. Never throws.
Future<RevocationDiagnostic> _inspectCrl(
  String id,
  Uint8List der,
  String certId,
  X509Certificate cert,
  X509Certificate issuer,
  List<CertificateDiagnostic> certDiags,
  CryptoProvider crypto, {
  required bool embedded,
}) async {
  try {
    final CertificateList crl;
    try {
      crl = CertificateList.parse(der);
    } on FormatException catch (e) {
      return RevocationDiagnostic(
        id: id,
        kind: RevocationKind.crl,
        der: der,
        certificateId: certId,
        formatFailure: e.message,
        embedded: embedded,
      );
    }
    final problems = <CrlScopeProblem>[
      if (!bytesEqual(crl.issuerDer, cert.issuerDer))
        CrlScopeProblem.wrongIssuer,
      if (crl.isDelta) CrlScopeProblem.delta,
      if (crl.scope.indirect) CrlScopeProblem.indirect,
      if (crl.scope.onlyUserCerts && cert.basicConstraints?.isCa == true)
        CrlScopeProblem.onlyUserCerts,
      if (crl.scope.onlyCaCerts && cert.basicConstraints?.isCa != true)
        CrlScopeProblem.onlyCaCerts,
      if (crl.scope.onlyAttributeCerts) CrlScopeProblem.onlyAttributeCerts,
      if (crl.scope.onlySomeReasons) CrlScopeProblem.onlySomeReasons,
      if (crl.scope.hasDistributionPoint) CrlScopeProblem.partitioned,
      if (crl.unknownCriticalExtension != null)
        CrlScopeProblem.unknownCriticalExtension,
    ];
    SignatureCheckStatus? check;
    String? signerId;
    if (!problems.contains(CrlScopeProblem.wrongIssuer)) {
      signerId = certDiags.firstWhere((d) => bytesEqual(d.der, issuer.der)).id;
      final algorithm = SignatureAlgorithm.fromOid(crl.signatureAlgorithmOid);
      if (algorithm == null) {
        check = SignatureCheckStatus.unsupported;
      } else {
        try {
          check =
              await crypto.verify(
                algorithm: algorithm,
                key: issuer.publicKey,
                message: crl.tbsBytes,
                signature: crl.signature,
              )
              ? SignatureCheckStatus.verified
              : SignatureCheckStatus.invalid;
        } on UnsupportedAlgorithmException {
          check = SignatureCheckStatus.unsupported;
        }
      }
    }
    final entry = crl.entries[cert.serialNumber];
    return RevocationDiagnostic(
      id: id,
      kind: RevocationKind.crl,
      der: der,
      certificateId: certId,
      thisUpdate: crl.thisUpdate,
      nextUpdate: crl.nextUpdate,
      status: entry == null ? OcspCertStatus.good : OcspCertStatus.revoked,
      revocationTime: entry?.revocationDate,
      revocationReason: entry?.reason,
      signatureCheck: check,
      responderCertificateId: signerId,
      responderIsIssuer: signerId != null,
      embedded: embedded,
      crlScopeProblems: problems,
    );
  } on Object catch (e) {
    // Hostile input must never escape as an exception.
    return RevocationDiagnostic(
      id: id,
      kind: RevocationKind.crl,
      der: der,
      certificateId: certId,
      formatFailure: 'unreadable CRL: $e',
      embedded: embedded,
    );
  }
}

/// Reads one DER OCSP response about [cert] (issued by [issuer]) and checks
/// its signature against the responder certificate. Never throws.
Future<RevocationDiagnostic> _inspectOcsp(
  String id,
  Uint8List der,
  String certId,
  X509Certificate cert,
  X509Certificate issuer,
  List<CertificateDiagnostic> certDiags,
  List<TrustAnchor> trustAnchors,
  CryptoProvider crypto, {
  required bool embedded,
}) async {
  RevocationDiagnostic unusable(String why) => RevocationDiagnostic(
    id: id,
    kind: RevocationKind.ocsp,
    der: der,
    certificateId: certId,
    formatFailure: why,
    embedded: embedded,
  );
  try {
    final OcspResponse response;
    try {
      response = OcspResponse.parse(der);
    } on FormatException catch (e) {
      return unusable(e.message);
    }
    final basic = response.basic;
    if (!response.successful || basic == null) {
      return unusable(
        'the OCSP responder did not answer (status ${response.status})',
      );
    }
    // The single response about this certificate: same serial, same issuer
    // (name hash and key hash under the response's own hash algorithm).
    OcspSingleResponse? single;
    for (final r in basic.responses) {
      final alg = DigestAlgorithm.fromOid(r.certId.hashAlgorithmOid);
      if (alg == null || r.certId.serialNumber != cert.serialNumber) continue;
      if (bytesEqual(
            await crypto.digest(alg, cert.issuerDer),
            r.certId.issuerNameHash,
          ) &&
          bytesEqual(
            await crypto.digest(alg, issuer.publicKeyBytes),
            r.certId.issuerKeyHash,
          )) {
        single = r;
        break;
      }
    }
    // The responder: named by the response, among the certificates it
    // carries and the issuer itself.
    X509Certificate? responder;
    for (final c in [...basic.certificates, issuer]) {
      final byName = basic.responderId.nameDer;
      final byKey = basic.responderId.keyHash;
      if (byName != null && bytesEqual(c.subjectDer, byName) ||
          byKey != null &&
              bytesEqual(
                await crypto.digest(DigestAlgorithm.sha1, c.publicKeyBytes),
                byKey,
              )) {
        responder = c;
        break;
      }
    }
    SignatureCheckStatus? check;
    String? responderId;
    var isIssuer = false;
    var delegated = false;
    if (responder != null) {
      isIssuer = bytesEqual(responder.der, issuer.der);
      delegated = !isIssuer && await issuedBy(responder, issuer, crypto);
      var idx = certDiags.indexWhere((d) => bytesEqual(d.der, responder!.der));
      if (idx < 0) {
        certDiags.add(
          _certDiag('C-${certDiags.length}', responder, trustAnchors),
        );
        idx = certDiags.length - 1;
      }
      responderId = certDiags[idx].id;
      final algorithm = SignatureAlgorithm.fromOid(basic.signatureAlgorithmOid);
      if (algorithm == null) {
        check = SignatureCheckStatus.unsupported;
      } else {
        try {
          check =
              await crypto.verify(
                algorithm: algorithm,
                key: responder.publicKey,
                message: basic.tbsBytes,
                signature: basic.signature,
              )
              ? SignatureCheckStatus.verified
              : SignatureCheckStatus.invalid;
        } on UnsupportedAlgorithmException {
          check = SignatureCheckStatus.unsupported;
        }
      }
    }
    return RevocationDiagnostic(
      id: id,
      kind: RevocationKind.ocsp,
      der: der,
      certificateId: certId,
      producedAt: basic.producedAt,
      thisUpdate: single?.thisUpdate,
      nextUpdate: single?.nextUpdate,
      status: single?.status,
      revocationTime: single?.revocationTime,
      revocationReason: single?.revocationReason,
      signatureCheck: check,
      responderCertificateId: responderId,
      responderIsIssuer: isIssuer,
      responderIssuedByIssuer: delegated,
      embedded: embedded,
    );
  } on Object catch (e) {
    // Hostile input must never escape as an exception.
    return unusable('unreadable OCSP response: $e');
  }
}

CertificateDiagnostic _certDiag(
  String id,
  X509Certificate c,
  List<TrustAnchor> anchors,
) => CertificateDiagnostic(
  id: id,
  der: c.der,
  subject: c.subject,
  issuer: c.issuer,
  serialNumber: c.serialNumber.toRadixString(16),
  notBefore: c.notBefore,
  notAfter: c.notAfter,
  trustAnchor: anchors.any((a) => bytesEqual(a.certificate.der, c.der)),
  keyUsage: c.keyUsage,
  basicConstraints: c.basicConstraints,
  extendedKeyUsage: c.extendedKeyUsage,
  ocspNoCheck: c.extensions.any((e) => e.oid == OcspOids.noCheck),
  signatureAlgorithmOid: c.signatureAlgorithmOid,
  publicKeyAlgorithm: switch (c.publicKey) {
    RsaPublicKey() => PublicKeyAlgorithm.rsa,
    EcPublicKey() => PublicKeyAlgorithm.ecdsa,
    UnsupportedPublicKey() => PublicKeyAlgorithm.unsupported,
  },
  publicKeySize: switch (c.publicKey) {
    final RsaPublicKey k => k.modulusBitLength,
    final EcPublicKey k => k.curve.bits,
    UnsupportedPublicKey() => null,
  },
);

const _maxPathLength = 10;
const _maxSignatureChecks = 64;

/// Builds a certification path (RFC 5280 6.1 style) from [signer] to a trust
/// anchor: candidates are matched on issuer/subject name bytes and kept only
/// when the issuer's key verifies the certificate signature. Anchors are
/// tried first. Returns the certificate ids, signer first, anchor last, and
/// registers certificates taken from the pool or the anchors in [certDiags].
/// Validity, key usage and constraints are judged later by decide.
Future<List<String>?> _buildPath(
  X509Certificate signer,
  List<X509Certificate> embedded,
  List<CertificateDiagnostic> certDiags,
  List<TrustAnchor> anchors,
  List<X509Certificate> pool,
  CryptoProvider crypto,
) async {
  final candidates = <X509Certificate>[];
  for (final c in [
    ...anchors.map((a) => a.certificate),
    ...embedded,
    ...pool,
  ]) {
    if (!candidates.any((o) => bytesEqual(o.der, c.der))) candidates.add(c);
  }
  var budget = _maxSignatureChecks;

  bool isAnchor(X509Certificate c) =>
      anchors.any((a) => bytesEqual(a.certificate.der, c.der));

  Future<List<X509Certificate>?> extend(List<X509Certificate> path) async {
    final cur = path.last;
    if (isAnchor(cur)) return path;
    if (path.length >= _maxPathLength) return null;
    for (final cand in candidates) {
      if (!bytesEqual(cand.subjectDer, cur.issuerDer)) continue;
      if (path.any((p) => bytesEqual(p.der, cand.der))) continue;
      if (budget-- <= 0) return null;
      if (!await issuedBy(cur, cand, crypto)) continue;
      final found = await extend([...path, cand]);
      if (found != null) return found;
    }
    return null;
  }

  final path = await extend([signer]);
  if (path == null) return null;
  final ids = <String>[];
  for (final c in path) {
    var idx = certDiags.indexWhere((d) => bytesEqual(d.der, c.der));
    if (idx < 0) {
      certDiags.add(
        _certDiag('${isAnchor(c) ? 'A' : 'P'}-${certDiags.length}', c, anchors),
      );
      idx = certDiags.length - 1;
    }
    ids.add(certDiags[idx].id);
  }
  return ids;
}

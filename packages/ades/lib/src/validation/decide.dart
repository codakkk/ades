import '../crypto/algorithms.dart';
import '../ocsp/ocsp.dart' show OcspOids;
import '../sources/sources.dart' show RevocationKind;
import '../timestamp/rfc3161.dart' show TimestampOids;
import '../x509/certificate.dart' show KeyUsageFlag;
import 'cryptographic_constraints.dart';
import 'diagnostic_data.dart';
import 'indication.dart';
import 'policy.dart';
import 'report.dart';

/// Decide stage (ADR-0007): pure and synchronous. Runs the EN 319 102-1
/// basic validation process (clause 5.3) over [data], one function per
/// building block.
///
/// [policy] sets the level of each constraint; [validationTime] is the
/// moment certificates are judged at. Both are explicit: the caller
/// ([Validator]) resolves "now", so this function is pure.
ValidationReport decideReport(
  DiagnosticData data, {
  required ValidationPolicy policy,
  required DateTime validationTime,
}) {
  final time = validationTime.toUtc();
  if (data.formatFailure != null) {
    final block = BuildingBlockResult(
      BuildingBlock.formatChecking,
      BlockIndication.failed,
      subIndication: SubIndication.formatFailure,
      messages: [
        ValidationMessage(MessageCode.malformedInput, data.formatFailure!),
      ],
    );
    return ValidationReport(
      simple: SimpleReport([
        const SimpleSignatureReport(
          index: 0,
          indication: Indication.totalFailed,
          subIndication: SubIndication.formatFailure,
          scope: [],
          signedBy: null,
          signingTime: null,
        ),
      ]),
      detailed: DetailedReport([
        SignatureDetailedReport(
          index: 0,
          blocks: [block],
          indication: Indication.totalFailed,
          subIndication: SubIndication.formatFailure,
        ),
      ]),
    );
  }
  final simple = <SimpleSignatureReport>[];
  final detailed = <SignatureDetailedReport>[];
  for (final s in data.signatures) {
    SignatureDetailedReport d;
    var level = SignatureLevel.b;
    try {
      d = _decideSignature(data, s, policy, time);
      level = _achievedLevel(data, s, d);
    } on Error catch (e) {
      // Diagnostic data that contradicts itself (a dangling id, say) is
      // reported, never thrown: validation does not throw.
      d = SignatureDetailedReport(
        index: s.index,
        blocks: [
          BuildingBlockResult(
            BuildingBlock.formatChecking,
            BlockIndication.failed,
            subIndication: SubIndication.formatFailure,
            messages: [
              ValidationMessage(
                MessageCode.malformedInput,
                'the diagnostic data is inconsistent: $e',
              ),
            ],
          ),
        ],
        indication: Indication.totalFailed,
        subIndication: SubIndication.formatFailure,
      );
    }
    detailed.add(d);
    String? signedBy;
    for (final c in data.certificates) {
      if (c.id == s.signingCertificateId) signedBy = c.subject;
    }
    simple.add(
      SimpleSignatureReport(
        index: s.index,
        indication: d.indication,
        subIndication: d.subIndication,
        scope: [if (s.scope != null) s.scope!],
        signedBy: signedBy,
        signingTime: s.signingTime,
        level: level,
        bestSignatureTime: d.bestSignatureTime,
        timestamps: [
          for (final t in d.timestamps)
            SimpleTimestampReport(
              id: t.id,
              producedAt: t.genTime,
              indication: t.indication,
              subIndication: t.subIndication,
            ),
        ],
      ),
    );
  }
  return ValidationReport(
    simple: SimpleReport(simple),
    detailed: DetailedReport(simple.isEmpty ? [] : detailed),
    warnings: data.warnings,
  );
}

/// B-B, B-T or B-LT as far as the material goes (EN 319 122-1): B-LT needs
/// a valid timestamp, and for its chain and the signer's chain every
/// certificate below the anchor embedded in the signature, with embedded
/// revocation data saying good, verified, issued after the timestamp.
SignatureLevel _achievedLevel(
  DiagnosticData data,
  SignatureDiagnostic s,
  SignatureDetailedReport d,
) {
  final source = d.bestSignatureTimeSource;
  final bst = d.bestSignatureTime;
  if (source == null) {
    return d.timestamps.any((t) => t.indication == Indication.totalPassed)
        ? SignatureLevel.t
        : SignatureLevel.b;
  }
  bool covered(List<String>? chain) {
    if (chain == null) return false;
    for (final id in chain) {
      final cert = data.certificates.firstWhere((c) => c.id == id);
      if (cert.trustAnchor) continue;
      // P-n ids are certificates taken from the caller's pool.
      if (id.startsWith('P-')) return false;
      final ok = data.revocations.any(
        (r) =>
            r.certificateId == id &&
            r.embedded &&
            r.formatFailure == null &&
            r.status == OcspCertStatus.good &&
            r.signatureCheck == SignatureCheckStatus.verified &&
            r.thisUpdate != null &&
            r.thisUpdate!.isAfter(bst!),
      );
      if (!ok) return false;
    }
    return true;
  }

  final t = s.timestamps.firstWhere((t) => t.id == source);
  return covered(s.certificateChain) && covered(t.certificateChain)
      ? SignatureLevel.lt
      : SignatureLevel.t;
}

SignatureDetailedReport _decideSignature(
  DiagnosticData data,
  SignatureDiagnostic s,
  ValidationPolicy policy,
  DateTime time,
) {
  final blocks = <BuildingBlockResult>[];
  SignatureDetailedReport end(
    Indication i,
    SubIndication? sub, {
    List<TimestampDetailedReport> timestamps = const [],
    DateTime? bestSignatureTime,
    String? bestSignatureTimeSource,
  }) => SignatureDetailedReport(
    index: s.index,
    blocks: List.unmodifiable(blocks),
    indication: i,
    subIndication: sub,
    timestamps: timestamps,
    // Without a valid timestamp the only proof of existence is the present
    // (EN 319 102-1 5.6.2.4: the current time is a POE), as DSS reports it.
    bestSignatureTime: bestSignatureTime ?? time,
    bestSignatureTimeSource: bestSignatureTimeSource,
  );

  final fc = _checkFormat(s);
  blocks.add(fc);
  if (fc.indication != BlockIndication.passed) {
    return end(Indication.totalFailed, fc.subIndication);
  }
  final isc = _identifySigningCertificate(
    s.signingCertificateId,
    s.signingCertificateReference,
    s.signingCertificateReferenceMatches,
    policy,
  );
  blocks.add(isc);
  if (isc.indication != BlockIndication.passed) {
    return end(Indication.indeterminate, isc.subIndication);
  }
  blocks.add(
    const BuildingBlockResult(
      BuildingBlock.validationContextInitialization,
      BlockIndication.passed,
    ),
  );
  // Like DSS, every remaining block is evaluated whatever the others say;
  // the final indication is then picked in the order of EN 319 102-1 5.3.
  final timestamps = [
    for (final t in s.timestamps) _decideTimestamp(data, t, policy, time),
  ];
  TimestampDetailedReport? best;
  for (final t in timestamps) {
    // A timestamp from after the validation time proves nothing yet.
    if (t.indication != Indication.totalPassed || t.genTime!.isAfter(time)) {
      continue;
    }
    if (best == null || t.genTime!.isBefore(best.genTime!)) best = t;
  }
  final bestTime = best?.genTime;

  final cv = _verifyCryptography(s, policy);
  var verdict = _judge(data, s, policy, time, cv, bestTime);
  // EN 319 102-1 5.5 (signatures with time): when only the lack of a proof of
  // existence stops the signature (an expired certificate, an algorithm past
  // its expiry), a valid timestamp is that proof: certificates and
  // algorithms are judged at the best-signature-time instead; likewise a
  // revocation after that time does not touch the signature (5.6.2.4).
  if (bestTime != null &&
      verdict.indication == Indication.indeterminate &&
      (verdict.sub == SubIndication.outOfBoundsNoPoe ||
          verdict.sub == SubIndication.cryptoConstraintsFailureNoPoe ||
          verdict.sub == SubIndication.outOfBoundsNotRevoked ||
          verdict.sub == SubIndication.revokedNoPoe ||
          verdict.sub == SubIndication.revokedCaNoPoe)) {
    final again = _judge(
      data,
      s,
      policy,
      bestTime,
      cv,
      bestTime,
      atBestSignatureTime: true,
    );
    if (again.indication != Indication.indeterminate ||
        again.sub != verdict.sub) {
      verdict = again;
    }
  }
  blocks.addAll([verdict.xcv, cv, verdict.sav]);
  return end(
    verdict.indication,
    verdict.sub,
    timestamps: timestamps,
    bestSignatureTime: bestTime,
    bestSignatureTimeSource: best?.id,
  );
}

/// The verdict of XCV and SAV at one time, with the indication picked from
/// them and CV in the order of EN 319 102-1 5.3.
typedef _Verdict = ({
  BuildingBlockResult xcv,
  BuildingBlockResult sav,
  Indication indication,
  SubIndication? sub,
});

_Verdict _judge(
  DiagnosticData data,
  SignatureDiagnostic s,
  ValidationPolicy policy,
  DateTime time,
  BuildingBlockResult cv,
  DateTime? bestTime, {
  bool atBestSignatureTime = false,
}) {
  final xcv = _validateCertificates(
    data,
    s.certificateChain,
    s.signingCertificateId!,
    policy,
    time,
    atBestSignatureTime: atBestSignatureTime,
  );
  final sav = _validateAcceptance(data, s, policy, time, bestTime);
  final (indication, sub) = _pick(xcv, cv, sav);
  return (xcv: xcv, sav: sav, indication: indication, sub: sub);
}

(Indication, SubIndication?) _pick(
  BuildingBlockResult xcv,
  BuildingBlockResult cv,
  BuildingBlockResult sav,
) {
  if (xcv.indication == BlockIndication.failed) {
    return (Indication.totalFailed, xcv.subIndication);
  }
  if (cv.indication == BlockIndication.failed) {
    return (Indication.totalFailed, cv.subIndication);
  }
  if (cv.indication == BlockIndication.indeterminate) {
    return (Indication.indeterminate, cv.subIndication);
  }
  // An indeterminate certificate validation is the more fundamental reason
  // (an expired signing certificate also has a signing time outside its
  // validity, an untrusted one has no trusted algorithms).
  if (xcv.indication == BlockIndication.indeterminate) {
    return (Indication.indeterminate, xcv.subIndication);
  }
  if (sav.indication != BlockIndication.passed) {
    return (Indication.indeterminate, sav.subIndication);
  }
  return (Indication.totalPassed, null);
}

/// Validates one signature timestamp as a unit of its own (EN 319 102-1
/// clause 5.4, over the basic building blocks): the token is well formed, its
/// signer is identified, its certificate path and key usage hold, the imprint
/// and the token's own signature verify, and its algorithms are acceptable.
/// A TOTAL-PASSED timestamp is a proof of existence at its genTime.
TimestampDetailedReport _decideTimestamp(
  DiagnosticData data,
  TimestampDiagnostic t,
  ValidationPolicy policy,
  DateTime time,
) {
  final blocks = <BuildingBlockResult>[];
  TimestampDetailedReport end(Indication i, SubIndication? sub) =>
      TimestampDetailedReport(
        id: t.id,
        genTime: t.genTime,
        blocks: List.unmodifiable(blocks),
        indication: i,
        subIndication: sub,
      );

  if (t.formatFailure != null) {
    blocks.add(
      BuildingBlockResult(
        BuildingBlock.formatChecking,
        BlockIndication.failed,
        subIndication: SubIndication.formatFailure,
        messages: [
          ValidationMessage(
            MessageCode.malformedInput,
            t.formatFailure!,
            severity: MessageSeverity.error,
          ),
        ],
      ),
    );
    return end(Indication.totalFailed, SubIndication.formatFailure);
  }
  blocks.add(
    const BuildingBlockResult(
      BuildingBlock.formatChecking,
      BlockIndication.passed,
    ),
  );
  final isc = _identifySigningCertificate(
    t.signingCertificateId,
    t.signingCertificate,
    t.signingCertificateReferenceMatches,
    policy,
  );
  blocks.add(isc);
  if (isc.indication != BlockIndication.passed) {
    return end(Indication.indeterminate, isc.subIndication);
  }
  blocks.add(
    const BuildingBlockResult(
      BuildingBlock.validationContextInitialization,
      BlockIndication.passed,
    ),
  );
  final xcv = _validateCertificates(
    data,
    t.certificateChain,
    t.signingCertificateId!,
    policy,
    time,
    timestamp: true,
  );
  final cv = _verifyTimestampCryptography(t, policy);
  final sav = _validateTimestampAcceptance(data, t, policy, time);
  blocks.addAll([xcv, cv, sav]);
  final (indication, sub) = _pick(xcv, cv, sav);
  return end(indication, sub);
}

/// 5.2.7 for a timestamp: the imprint is the hash of the covered signature
/// value, the token's messageDigest is the hash of its TSTInfo, and the
/// token's signature verifies.
BuildingBlockResult _verifyTimestampCryptography(
  TimestampDiagnostic t,
  ValidationPolicy p,
) {
  final b = _Block(BuildingBlock.cryptographicVerification);
  if (t.imprintMatches == null) {
    b.fail(
      BlockIndication.indeterminate,
      SubIndication.cryptoConstraintsFailureNoPoe,
      MessageCode.unsupportedAlgorithm,
      'the hash algorithm of the timestamp imprint is not supported',
    );
    return b.build();
  }
  b.check(
    p.referenceDataIntact,
    t.imprintMatches == true,
    onFail: BlockIndication.failed,
    sub: SubIndication.hashFailure,
    code: MessageCode.timestampImprintMismatch,
    text: 'the timestamp imprint is not the hash of the signature value',
  );
  b.check(
    p.referenceDataIntact,
    t.messageDigestMatches != false,
    onFail: BlockIndication.failed,
    sub: SubIndication.hashFailure,
    code: MessageCode.messageDigestMismatch,
    text: 'the token digest differs from its messageDigest attribute',
  );
  if (b.failed) return b.build();
  if (!t.signedAttributesDer) {
    b.fail(
      BlockIndication.failed,
      SubIndication.sigCryptoFailure,
      MessageCode.signedAttributesNotDer,
      'the signed attributes of the token are not DER encoded',
    );
    return b.build();
  }
  if (t.signatureCheck == SignatureCheckStatus.unsupported) {
    b.fail(
      BlockIndication.indeterminate,
      SubIndication.cryptoConstraintsFailureNoPoe,
      MessageCode.unsupportedAlgorithm,
      'the token signature algorithm or key type is not supported',
    );
    return b.build();
  }
  final verified = t.signatureCheck == SignatureCheckStatus.verified;
  if (verified) {
    b.note(MessageCode.signatureValid, 'the token signature verifies');
  }
  b.check(
    p.signatureIntact,
    verified,
    onFail: BlockIndication.failed,
    sub: SubIndication.sigCryptoFailure,
    code: MessageCode.signatureInvalid,
    text: 'the token signature does not verify',
  );
  return b.build();
}

/// 5.2.8 for a timestamp: only the token's own algorithms are judged (it has
/// no signing time, and its certificate validity is XCV's).
BuildingBlockResult _validateTimestampAcceptance(
  DiagnosticData data,
  TimestampDiagnostic t,
  ValidationPolicy p,
  DateTime time,
) {
  final b = _Block(BuildingBlock.signatureAcceptanceValidation);
  final tsa = data.certificates.firstWhere(
    (c) => c.id == t.signingCertificateId,
  );
  b.check(
    p.prospectiveCertificateChain,
    t.certificateChain != null,
    onFail: BlockIndication.indeterminate,
    sub: SubIndication.cryptoConstraintsFailureNoPoe,
    code: MessageCode.noTrustedChainForCryptography,
    text:
        'without a path to a trust anchor nothing vouches for the '
        'algorithms of the timestamp',
  );
  final algorithm = SignatureAlgorithm.forCms(
    t.signatureAlgorithmOid ?? '',
    DigestAlgorithm.fromOid(t.digestAlgorithmOid ?? ''),
  );
  // An unsupported algorithm is already reported by CV.
  if (algorithm != null) {
    _applyCryptography(
      b,
      p,
      checkCryptography(
        what: 'the timestamp',
        digest: algorithm.digest,
        keyAlgorithm: tsa.publicKeyAlgorithm,
        keySize: tsa.publicKeySize,
        time: time,
      ),
    );
  }
  return b.build();
}

/// Collects the checks of one building block.
final class _Block {
  _Block(this.block);

  final BuildingBlock block;
  BlockIndication _indication = BlockIndication.passed;
  SubIndication? _sub;
  final _messages = <ValidationMessage>[];

  bool get passed => _indication == BlockIndication.passed;
  bool get failed => _indication == BlockIndication.failed;

  void note(MessageCode code, String text) =>
      _messages.add(ValidationMessage(code, text));

  /// Evaluates one constraint. When [ok] is false the policy [level] decides:
  /// fail sets the block to [onFail] with [sub], warn and inform only add a
  /// message, ignore does nothing.
  void check(
    ConstraintLevel level,
    bool ok, {
    required BlockIndication onFail,
    required SubIndication? sub,
    required MessageCode code,
    required String text,
  }) {
    if (ok || level == ConstraintLevel.ignore) return;
    _messages.add(
      ValidationMessage(
        code,
        text,
        severity: switch (level) {
          ConstraintLevel.fail => MessageSeverity.error,
          ConstraintLevel.warn => MessageSeverity.warning,
          _ => MessageSeverity.info,
        },
      ),
    );
    if (level != ConstraintLevel.fail || failed) return;
    if (passed || onFail == BlockIndication.failed) {
      _indication = onFail;
      _sub = sub;
    }
  }

  /// A fixed failure that no policy level can relax.
  void fail(
    BlockIndication onFail,
    SubIndication sub,
    MessageCode code,
    String text,
  ) => check(
    ConstraintLevel.fail,
    false,
    onFail: onFail,
    sub: sub,
    code: code,
    text: text,
  );

  BuildingBlockResult build() => BuildingBlockResult(
    block,
    _indication,
    subIndication: _sub,
    messages: List.unmodifiable(_messages),
  );
}

/// 5.2.2 Format checking.
BuildingBlockResult _checkFormat(SignatureDiagnostic s) {
  if (s.formatIssues.isEmpty) {
    return const BuildingBlockResult(
      BuildingBlock.formatChecking,
      BlockIndication.passed,
    );
  }
  return BuildingBlockResult(
    BuildingBlock.formatChecking,
    BlockIndication.failed,
    subIndication: SubIndication.formatFailure,
    messages: [
      for (final i in s.formatIssues)
        ValidationMessage(i, _formatText(i), severity: MessageSeverity.error),
    ],
  );
}

String _formatText(MessageCode c) => switch (c) {
  MessageCode.missingContentType => 'contentType signed attribute is missing',
  MessageCode.missingMessageDigest =>
    'messageDigest signed attribute is missing',
  MessageCode.duplicateAttribute => 'a signed attribute occurs more than once',
  MessageCode.contentTypeMismatch =>
    'contentType attribute differs from the encapsulated content type',
  _ => 'the signature is malformed (for example no signed attributes)',
};

/// 5.2.3 Identification of the signing certificate.
BuildingBlockResult _identifySigningCertificate(
  String? signingCertificateId,
  SigningCertificateReference? ref,
  bool? referenceMatches,
  ValidationPolicy p,
) {
  final b = _Block(BuildingBlock.identificationOfSigningCertificate);
  const indeterminate = BlockIndication.indeterminate;
  const sub = SubIndication.noSigningCertificateFound;
  if (signingCertificateId == null) {
    b.fail(
      indeterminate,
      sub,
      MessageCode.signingCertificateNotFound,
      'the certificate named by the signer identifier is not in the signature',
    );
    return b.build();
  }
  if (ref == null) {
    b.check(
      p.signingCertificatePresent,
      false,
      onFail: indeterminate,
      sub: sub,
      code: MessageCode.missingSigningCertificate,
      text: 'no signing-certificate or signing-certificate-v2 signed attribute',
    );
    b.check(
      p.certDigestPresent,
      false,
      onFail: indeterminate,
      sub: sub,
      code: MessageCode.certDigestMissing,
      text: 'the signing certificate digest is not present',
    );
    return b.build();
  }
  final digestMatches = referenceMatches == true;
  b.check(
    p.certDigestMatch,
    digestMatches,
    onFail: indeterminate,
    sub: sub,
    code: MessageCode.signingCertificateReferenceMismatch,
    text: 'the signing certificate does not match its signed reference',
  );
  b.check(
    p.issuerSerialMatch,
    ref.issuerSerialMatches != false,
    onFail: indeterminate,
    sub: sub,
    code: MessageCode.issuerSerialMismatch,
    text:
        'the issuer and serial in the signed reference differ from the '
        'signing certificate',
  );
  if (digestMatches) {
    b.note(
      MessageCode.signingCertificateReferenceMatches,
      'signing certificate matches its signed reference',
    );
  }
  return b.build();
}

/// 5.2.6 X.509 certificate validation, in DSS's order: a path to a trust
/// anchor must exist; then each certificate of it, signing certificate
/// first, is judged on its constraints, revocation data, cryptography and
/// validity period. The first failed check gives the block its
/// sub-indication. Trust anchors are not judged. Revocation data is never
/// collected yet, so with the default policy the best outcome is
/// INDETERMINATE / CERTIFICATE_CHAIN_GENERAL_FAILURE.
BuildingBlockResult _validateCertificates(
  DiagnosticData data,
  List<String>? chainIds,
  String signingCertificateId,
  ValidationPolicy p,
  DateTime time, {
  bool timestamp = false,
  bool atBestSignatureTime = false,
}) {
  final b = _Block(BuildingBlock.x509CertificateValidation);
  const indeterminate = BlockIndication.indeterminate;
  const chainFailure = SubIndication.chainConstraintsFailure;
  const generalFailure = SubIndication.certificateChainGeneralFailure;
  b.check(
    p.prospectiveCertificateChain,
    chainIds != null,
    onFail: indeterminate,
    sub: SubIndication.noCertificateChainFound,
    code: MessageCode.noCertificateChain,
    text: 'no path from the signing certificate to a trust anchor',
  );
  // Without a path there is nothing more to judge (DSS stops here too).
  if (chainIds == null && !b.passed) return b.build();
  // With the chain requirement relaxed, judge the signing certificate alone.
  final ids = chainIds ?? [signingCertificateId];
  final chain = [
    for (final id in ids) data.certificates.firstWhere((c) => c.id == id),
  ];
  b.note(
    MessageCode.certificateChainBuilt,
    'path of ${chain.length} certificate(s) to a trust anchor: '
    '${chain.map((c) => c.subject).join(' <- ')}',
  );
  if (chain.length == 1) {
    b.note(
      MessageCode.signerIsTrustAnchor,
      'the signing certificate is a trust anchor',
    );
  }

  for (var i = 0; i < chain.length; i++) {
    final cert = chain[i];
    final isSigningCertificate = i == 0;
    if (isSigningCertificate) {
      // Deliberate divergence from DSS (user story 27): a signing
      // certificate that may neither sign data nor give non-repudiation is
      // refused; DSS only warns about nonRepudiation.
      final ku = cert.keyUsage;
      if (ku != null &&
          !ku.contains(KeyUsageFlag.digitalSignature) &&
          !ku.contains(KeyUsageFlag.nonRepudiation)) {
        b.fail(
          indeterminate,
          chainFailure,
          MessageCode.signerKeyUsageNotSigning,
          'the key usage of ${cert.subject} has neither digitalSignature '
          'nor nonRepudiation',
        );
      }
    }
    if (isSigningCertificate &&
        timestamp &&
        cert.extendedKeyUsage?.contains(TimestampOids.keyPurposeTimeStamping) !=
            true) {
      // RFC 3161 2.3: the TSA certificate must carry id-kp-timeStamping.
      b.fail(
        indeterminate,
        chainFailure,
        MessageCode.tsaMissingTimeStampingUsage,
        '${cert.subject} lacks the timeStamping extended key usage',
      );
    }
    if (cert.trustAnchor) continue;

    if (!isSigningCertificate) {
      final bc = cert.basicConstraints;
      final isCa = bc != null && bc.isCa;
      b.check(
        p.caCertificateCa,
        isCa,
        onFail: indeterminate,
        sub: generalFailure,
        code: MessageCode.issuerNotCa,
        text: '${cert.subject} is not a CA (basicConstraints cA is not true)',
      );
      if (isCa) {
        final max = bc.pathLenConstraint;
        // i - 1 intermediate certificates sit between this CA and the
        // signing certificate.
        b.check(
          p.caCertificateMaxPathLength,
          max == null || i - 1 <= max,
          onFail: indeterminate,
          sub: generalFailure,
          code: MessageCode.pathLengthExceeded,
          text:
              '${cert.subject} allows $max intermediate CA(s) below it but '
              '${i - 1} are present',
        );
        final caKu = cert.keyUsage;
        b.check(
          p.caCertificateKeyUsage,
          caKu == null || caKu.contains(KeyUsageFlag.keyCertSign),
          onFail: indeterminate,
          sub: chainFailure,
          code: MessageCode.issuerKeyUsageNotCertSign,
          text: 'the key usage of ${cert.subject} lacks keyCertSign',
        );
      }
    }

    final revocation = _checkRevocation(
      b,
      data,
      cert,
      p,
      time,
      isCa: !isSigningCertificate,
      atBestSignatureTime: atBestSignatureTime,
    );

    // The certificate's signature was made by its issuer's key.
    final issuer = i + 1 < chain.length ? chain[i + 1] : cert;
    final algorithm = SignatureAlgorithm.fromOid(cert.signatureAlgorithmOid);
    _applyCryptography(
      b,
      p,
      algorithm == null
          ? [
              CryptographicFinding(
                CryptographicProblem.notAcceptable,
                '${cert.subject}: signature algorithm '
                '${cert.signatureAlgorithmOid} is not acceptable',
              ),
            ]
          : checkCryptography(
              what: cert.subject,
              digest: algorithm.digest,
              keyAlgorithm: issuer.publicKeyAlgorithm,
              keySize: issuer.publicKeySize,
              time: time,
            ),
    );

    final level = isSigningCertificate
        ? p.signingCertificateNotExpired
        : p.caCertificateNotExpired;
    b.check(
      isSigningCertificate && atBestSignatureTime
          ? p.bestSignatureTimeBeforeExpiration
          : level,
      !time.isAfter(cert.notAfter),
      onFail: indeterminate,
      // As DSS: expired, but revocation data shows it was not revoked.
      sub: revocation?.status == OcspCertStatus.good
          ? SubIndication.outOfBoundsNotRevoked
          : SubIndication.outOfBoundsNoPoe,
      code: MessageCode.certificateExpired,
      text: '${cert.subject} expired on ${cert.notAfter.toIso8601String()}',
    );
    b.check(
      level,
      !time.isBefore(cert.notBefore),
      onFail: indeterminate,
      sub: SubIndication.notYetValid,
      code: MessageCode.certificateNotYetValid,
      text: '${cert.subject} is valid from ${cert.notBefore.toIso8601String()}',
    );
  }
  return b.build();
}

/// Revocation of one certificate at [time] (EN 319 102-1 5.2.6): picks the
/// acceptable OCSP response or CRL with the latest `thisUpdate` (an OCSP
/// response wins a tie), and says for every candidate whether it was used
/// or why not (ADR-0007), then judges its
/// freshness and the status it gives. Without an acceptable response the
/// level of `revocationDataAvailable` decides, as in DSS. When [time] is the
/// best-signature-time ([atBestSignatureTime]) a response must also have been
/// issued after it (within the clock skew), else it proves nothing about
/// that moment. Returns the data used, if any.
RevocationDiagnostic? _checkRevocation(
  _Block b,
  DiagnosticData data,
  CertificateDiagnostic cert,
  ValidationPolicy p,
  DateTime time, {
  required bool isCa,
  required bool atBestSignatureTime,
}) {
  const indeterminate = BlockIndication.indeterminate;
  final candidates = [
    for (final r in data.revocations)
      if (r.certificateId == cert.id) r,
  ];
  final max = p.maxFreshness;
  bool isFresh(RevocationDiagnostic r) => max != null
      ? time.difference(r.thisUpdate!) <= max + p.clockSkew
      : !atBestSignatureTime || !r.thisUpdate!.add(p.clockSkew).isBefore(time);
  // DSS's order (probed): an OCSP response beats a CRL, even a fresher one;
  // among the same kind the latest thisUpdate wins.
  bool better(RevocationDiagnostic a, RevocationDiagnostic o) =>
      a.kind != o.kind
      ? a.kind == RevocationKind.ocsp
      : a.thisUpdate!.isAfter(o.thisUpdate!);
  RevocationDiagnostic? best;
  final rejected = <String>[];
  final acceptable = <RevocationDiagnostic>[];
  for (final r in candidates) {
    final why = unacceptableRevocation(data, r, p);
    if (why != null) {
      rejected.add('${r.id}: $why');
      b.note(
        MessageCode.revocationDataRejected,
        '${_describe(r)} for ${cert.subject} was not used: $why',
      );
    } else {
      acceptable.add(r);
      if (best == null || better(r, best)) best = r;
    }
  }
  for (final r in acceptable) {
    b.note(
      MessageCode.revocationDataUsed,
      r == best
          ? '${_describe(r)} was used for ${cert.subject}'
          : '${_describe(r)} was not used for ${cert.subject}: ${best!.id} '
                '${r.kind != best.kind ? 'is an OCSP response, preferred to a CRL' : 'is more recent'}',
    );
  }
  if (best == null) {
    b.check(
      p.revocationDataAvailable,
      false,
      onFail: indeterminate,
      sub: SubIndication.certificateChainGeneralFailure,
      code: candidates.isEmpty
          ? MessageCode.revocationNotChecked
          : MessageCode.revocationNotAcceptable,
      text: candidates.isEmpty
          ? 'no revocation data was checked for ${cert.subject}'
          : 'no acceptable revocation data for ${cert.subject} '
                '(${rejected.join('; ')})',
    );
    return null;
  }
  final signer = data.certificates.firstWhere(
    (c) => c.id == best!.responderCertificateId,
  );
  // At fail level an expired signer already made the data unacceptable.
  b.check(
    p.revocationIssuerNotExpired,
    !_signerExpired(signer, best, p),
    onFail: indeterminate,
    sub: SubIndication.certificateChainGeneralFailure,
    code: MessageCode.revocationIssuerExpired,
    text:
        '${signer.subject}, which signed ${best.id}, was not valid when '
        'it signed',
  );
  final thisUpdate = best.thisUpdate!;
  if (!isFresh(best)) {
    b.fail(
      indeterminate,
      SubIndication.tryLater,
      MessageCode.revocationNotFresh,
      'the revocation data ${best.id} for ${cert.subject} was issued '
      '${thisUpdate.toIso8601String()}, '
      '${max != null ? 'older than ${max.inSeconds} s' : 'before the best-signature-time'}'
      '${p.clockSkew == Duration.zero ? '' : ' (clock skew ${p.clockSkew.inSeconds} s)'}',
    );
  }
  b.check(
    atBestSignatureTime
        ? p.revocationTimeAgainstBestSignatureTime
        : p.notRevoked,
    best.status != OcspCertStatus.revoked || best.revocationTime!.isAfter(time),
    onFail: indeterminate,
    sub: isCa ? SubIndication.revokedCaNoPoe : SubIndication.revokedNoPoe,
    code: MessageCode.certificateRevoked,
    text:
        '${cert.subject} was revoked on '
        '${best.revocationTime?.toIso8601String()}'
        '${best.revocationReason == null ? '' : ' (reason ${best.revocationReason})'}'
        ' (${best.id})',
  );
  return best;
}

String _describe(RevocationDiagnostic r) =>
    '${r.id} (${r.kind == RevocationKind.ocsp ? 'OCSP response' : 'CRL'}, '
    '${r.embedded ? 'embedded' : 'from a source'}'
    '${r.thisUpdate == null ? '' : ', issued ${r.thisUpdate!.toIso8601String()}'})';

/// Public inside the package so B-LT creation judges data as validation does.
///
/// Why [r] cannot be used as the revocation data of its certificate (null
/// when it can): readable, a successful answer about this very certificate
/// and issuer that is not "unknown", signed by an authorized responder whose
/// certificate was valid when it signed (RFC 6960 4.2.2.2). A delegated
/// responder without `id-pkix-ocsp-nocheck` must itself be shown not revoked
/// by its issuer (4.2.2.2.1). Unlike DSS, a responder revoked before it
/// produced the response is refused.
String? unacceptableRevocation(
  DiagnosticData data,
  RevocationDiagnostic r,
  ValidationPolicy p, {
  bool nested = false,
}) {
  if (r.formatFailure != null) return r.formatFailure;
  if (r.kind == RevocationKind.crl) return _unacceptableCrl(data, r, p);
  final status = r.status;
  if (status == null) return 'it does not answer for this certificate';
  if (r.thisUpdate == null) return 'it has no thisUpdate';
  if (status == OcspCertStatus.unknown) {
    return 'the responder does not know this certificate';
  }
  final responderId = r.responderCertificateId;
  if (responderId == null) return 'the responder certificate was not found';
  switch (r.signatureCheck) {
    case SignatureCheckStatus.verified:
      break;
    case SignatureCheckStatus.invalid:
      return 'the response signature does not verify';
    case SignatureCheckStatus.unsupported || null:
      return 'the response signature algorithm is not supported';
  }
  final responder = data.certificates.firstWhere((c) => c.id == responderId);
  final authorized =
      r.responderIsIssuer ||
      r.responderIssuedByIssuer &&
          responder.extendedKeyUsage?.contains(
                OcspOids.keyPurposeOcspSigning,
              ) ==
              true;
  if (!authorized) {
    return 'the responder is neither the issuer nor a certificate it '
        'authorized for OCSP signing';
  }
  if (p.revocationIssuerNotExpired == ConstraintLevel.fail &&
      _signerExpired(responder, r, p)) {
    return 'the responder certificate was not valid when it signed';
  }
  if (!r.responderIsIssuer && !responder.ocspNoCheck) {
    if (nested) return 'a responder cannot vouch for its own status';
    final proven = data.revocations.any(
      (x) =>
          x.certificateId == responderId &&
          x.responderIsIssuer &&
          unacceptableRevocation(data, x, p, nested: true) == null &&
          (x.status == OcspCertStatus.good ||
              x.revocationTime!.isAfter(r.producedAt!)),
    );
    if (!proven) {
      return 'the delegated responder has no id-pkix-ocsp-nocheck and its own '
          'status is not shown good';
    }
  }
  return null;
}

/// [_unacceptable] for a CRL: it must cover the certificate (issuer, scope,
/// not a delta or indirect CRL) and be signed by the issuer, whose key usage
/// must allow signing CRLs (RFC 5280 5.2 and 6.3.3).
String? _unacceptableCrl(
  DiagnosticData data,
  RevocationDiagnostic r,
  ValidationPolicy p,
) {
  if (r.thisUpdate == null) return 'it has no thisUpdate';
  if (r.crlScopeProblems.isNotEmpty) {
    return r.crlScopeProblems
        .map(
          (x) => switch (x) {
            CrlScopeProblem.wrongIssuer =>
              'it was not issued by the certificate\'s issuer',
            CrlScopeProblem.delta => 'a delta CRL is not supported',
            CrlScopeProblem.indirect => 'an indirect CRL is not supported',
            CrlScopeProblem.onlyUserCerts =>
              'it covers user certificates only, this is a CA certificate',
            CrlScopeProblem.onlyCaCerts =>
              'it covers CA certificates only, this is not one',
            CrlScopeProblem.onlyAttributeCerts =>
              'it covers attribute certificates only',
            CrlScopeProblem.onlySomeReasons =>
              'it covers only some revocation reasons',
            CrlScopeProblem.partitioned =>
              'it is a partition of the issuer\'s CRLs, not supported',
            CrlScopeProblem.unknownCriticalExtension =>
              'it has a critical extension that is not understood',
          },
        )
        .join(', ');
  }
  switch (r.signatureCheck) {
    case SignatureCheckStatus.verified:
      break;
    case SignatureCheckStatus.invalid:
      return 'the CRL signature does not verify against the issuer';
    case SignatureCheckStatus.unsupported || null:
      return 'the CRL signature algorithm is not supported';
  }
  final issuer = data.certificates.firstWhere(
    (c) => c.id == r.responderCertificateId,
  );
  final ku = issuer.keyUsage;
  if (ku != null && !ku.contains(KeyUsageFlag.cRlSign)) {
    return 'the issuer\'s key usage does not allow signing CRLs';
  }
  if (p.revocationIssuerNotExpired == ConstraintLevel.fail &&
      _signerExpired(issuer, r, p)) {
    return 'the issuer certificate was not valid when it signed the CRL';
  }
  return null;
}

/// The certificate that signed [r] was not valid when it signed (an OCSP
/// response's `producedAt`, a CRL's `thisUpdate`).
bool _signerExpired(
  CertificateDiagnostic signer,
  RevocationDiagnostic r,
  ValidationPolicy p,
) {
  final at = r.producedAt ?? r.thisUpdate!;
  return at.isBefore(signer.notBefore.subtract(p.clockSkew)) ||
      at.isAfter(signer.notAfter.add(p.clockSkew));
}

/// Turns [findings] into checks at the policy's cryptographic levels. Both
/// kinds end INDETERMINATE / CRYPTO_CONSTRAINTS_FAILURE_NO_POE, as in DSS
/// (no proof of existence is collected that could vouch for a weak
/// algorithm).
void _applyCryptography(
  _Block b,
  ValidationPolicy p,
  List<CryptographicFinding> findings,
) {
  for (final f in findings) {
    final isExpiry = f.problem == CryptographicProblem.expired;
    var level = isExpiry ? p.algorithmExpiration : p.cryptographic;
    if (isExpiry &&
        f.expiresAfterPolicyUpdate &&
        level == ConstraintLevel.fail) {
      level = ConstraintLevel.warn;
    }
    b.check(
      level,
      false,
      onFail: BlockIndication.indeterminate,
      sub: SubIndication.cryptoConstraintsFailureNoPoe,
      code: isExpiry
          ? MessageCode.cryptographyExpired
          : MessageCode.cryptographyNotAcceptable,
      text: f.text,
    );
  }
}

/// 5.2.7 Cryptographic verification.
BuildingBlockResult _verifyCryptography(
  SignatureDiagnostic s,
  ValidationPolicy p,
) {
  final b = _Block(BuildingBlock.cryptographicVerification);
  b.check(
    p.referenceDataExistence,
    s.contentAvailable,
    onFail: BlockIndication.indeterminate,
    sub: SubIndication.signedDataNotFound,
    code: MessageCode.contentNotAvailable,
    text: 'the signed content is not available',
  );
  if (!s.contentAvailable) return b.build();
  b.check(
    p.referenceDataIntact,
    s.messageDigestMatches != false,
    onFail: BlockIndication.failed,
    sub: SubIndication.hashFailure,
    code: MessageCode.messageDigestMismatch,
    text: 'the content digest differs from the messageDigest attribute',
  );
  if (b.failed) return b.build();
  if (!s.signedAttributesDer) {
    b.fail(
      BlockIndication.failed,
      SubIndication.sigCryptoFailure,
      MessageCode.signedAttributesNotDer,
      'the signed attributes are not DER encoded',
    );
    return b.build();
  }
  if (s.signatureCheck == SignatureCheckStatus.unsupported) {
    b.fail(
      BlockIndication.indeterminate,
      SubIndication.cryptoConstraintsFailureNoPoe,
      MessageCode.unsupportedAlgorithm,
      'the signature algorithm or key type is not supported',
    );
    return b.build();
  }
  final verified = s.signatureCheck == SignatureCheckStatus.verified;
  if (verified) {
    b.note(MessageCode.signatureValid, 'the signature value verifies');
  }
  b.check(
    p.signatureIntact,
    verified,
    onFail: BlockIndication.failed,
    sub: SubIndication.sigCryptoFailure,
    code: MessageCode.signatureInvalid,
    text: 'the signature value does not verify',
  );
  return b.build();
}

/// 5.2.8 Signature acceptance validation. Like DSS it also judges the
/// signature's own algorithms, which needs a trusted path to vouch for them.
BuildingBlockResult _validateAcceptance(
  DiagnosticData data,
  SignatureDiagnostic s,
  ValidationPolicy p,
  DateTime time,
  DateTime? bestTime,
) {
  final b = _Block(BuildingBlock.signatureAcceptanceValidation);
  const indeterminate = BlockIndication.indeterminate;
  const sub = SubIndication.sigConstraintsFailure;
  final signingTime = s.signingTime;
  final signingCertificate = data.certificates.firstWhere(
    (c) => c.id == s.signingCertificateId,
  );
  b.check(
    p.signingTime,
    signingTime != null,
    onFail: indeterminate,
    sub: sub,
    code: MessageCode.signingTimeMissing,
    text: 'the signature has no signing-time attribute',
  );
  if (signingTime != null && bestTime != null) {
    b.check(
      p.timestampDelay,
      bestTime.difference(signingTime) <= p.maxTimestampDelay,
      onFail: indeterminate,
      sub: sub,
      code: MessageCode.timestampDelayExceeded,
      text:
          'the timestamp is ${bestTime.difference(signingTime).inSeconds} s '
          'after the claimed signing time, more than '
          '${p.maxTimestampDelay.inSeconds} s',
    );
  }
  if (signingTime != null) {
    b.check(
      p.signingTimeInCertRange,
      !signingTime.isBefore(signingCertificate.notBefore) &&
          !signingTime.isAfter(signingCertificate.notAfter),
      onFail: indeterminate,
      sub: sub,
      code: MessageCode.signingTimeOutOfCertRange,
      text:
          'the claimed signing time is outside the signing certificate '
          'validity',
    );
  }
  b.check(
    p.prospectiveCertificateChain,
    s.certificateChain != null,
    onFail: indeterminate,
    sub: SubIndication.cryptoConstraintsFailureNoPoe,
    code: MessageCode.noTrustedChainForCryptography,
    text:
        'without a path to a trust anchor nothing vouches for the '
        'algorithms of the signature',
  );
  final algorithm = SignatureAlgorithm.forCms(
    s.signatureAlgorithmOid,
    DigestAlgorithm.fromOid(s.digestAlgorithmOid),
  );
  // An unsupported algorithm is already reported by CV.
  if (algorithm != null) {
    _applyCryptography(
      b,
      p,
      checkCryptography(
        what: 'the signature',
        digest: algorithm.digest,
        keyAlgorithm: signingCertificate.publicKeyAlgorithm,
        keySize: signingCertificate.publicKeySize,
        time: time,
      ),
    );
  }
  return b.build();
}

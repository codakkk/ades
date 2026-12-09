import 'diagnostic_data.dart';
import 'indication.dart';
import 'warning.dart';

/// Result of one building block for one signature.
final class BuildingBlockResult {
  const BuildingBlockResult(
    this.block,
    this.indication, {
    this.subIndication,
    this.messages = const [],
  });

  final BuildingBlock block;
  final BlockIndication indication;
  final SubIndication? subIndication;
  final List<ValidationMessage> messages;

  Map<String, Object?> toJson() => {
    'block': block.abbreviation,
    'title': block.title,
    'clause': block.clause,
    'indication': indication.etsi,
    'subIndication': subIndication?.etsi,
    'messages': [
      for (final m in messages) {'code': m.code.name, 'text': m.text},
    ],
  };
}

/// The level of a signature as far as validation can tell (ETSI EN 319 122-1
/// baseline levels). B-LTA comes with a later ticket.
enum SignatureLevel {
  /// B-B: no valid signature timestamp.
  b('B-B'),

  /// B-T: at least one valid signature timestamp.
  t('B-T'),

  /// B-LT: B-T, and the signer's chain and the chain of the best
  /// signature timestamp are in the signature, each certificate below the
  /// anchor with revocation data in the signature that was issued after that
  /// timestamp and verifies (used offline, no source needed).
  lt('B-LT');

  const SignatureLevel(this.etsi);

  /// The spelling used in reports.
  final String etsi;
}

/// Detailed report for one signature timestamp token, validated as a unit of
/// its own (EN 319 102-1 clause 5.4): the same building blocks as a
/// signature, minus the signed attributes that only a signature has.
final class TimestampDetailedReport {
  const TimestampDetailedReport({
    required this.id,
    required this.genTime,
    required this.blocks,
    required this.indication,
    required this.subIndication,
  });

  /// The id of the timestamp in the diagnostic data, e.g. `T-0`.
  final String id;

  /// The time the TSA attests; null for a token that could not be read.
  final DateTime? genTime;
  final List<BuildingBlockResult> blocks;
  final Indication indication;
  final SubIndication? subIndication;

  /// The result of [block], or null if it did not run.
  BuildingBlockResult? result(BuildingBlock block) {
    for (final b in blocks) {
      if (b.block == block) return b;
    }
    return null;
  }

  Map<String, Object?> toJson() => {
    'id': id,
    'genTime': genTime?.toUtc().toIso8601String(),
    'indication': indication.etsi,
    'subIndication': subIndication?.etsi,
    'blocks': [for (final b in blocks) b.toJson()],
  };
}

/// Detailed report for one signature: every building block that ran.
final class SignatureDetailedReport {
  const SignatureDetailedReport({
    required this.index,
    required this.blocks,
    required this.indication,
    required this.subIndication,
    this.timestamps = const [],
    this.bestSignatureTime,
    this.bestSignatureTimeSource,
  });

  final int index;

  /// The signature timestamps, each validated on its own, in the order they
  /// appear in the signature.
  final List<TimestampDetailedReport> timestamps;

  /// The earliest genTime among the valid signature timestamps (GLOSSARY:
  /// best-signature-time); the validation time when there is none, because
  /// the present is the only other proof of existence.
  final DateTime? bestSignatureTime;

  /// The id of the timestamp that provided [bestSignatureTime]; null when it
  /// is the validation time.
  final String? bestSignatureTimeSource;

  /// Blocks in execution order. A block that did not run (because an
  /// earlier one already decided the outcome) is absent.
  final List<BuildingBlockResult> blocks;
  final Indication indication;
  final SubIndication? subIndication;

  /// The result of [block], or null if it did not run.
  BuildingBlockResult? result(BuildingBlock block) {
    for (final b in blocks) {
      if (b.block == block) return b;
    }
    return null;
  }

  Map<String, Object?> toJson() => {
    'index': index,
    'indication': indication.etsi,
    'subIndication': subIndication?.etsi,
    'bestSignatureTime': bestSignatureTime?.toUtc().toIso8601String(),
    'bestSignatureTimeSource': bestSignatureTimeSource,
    'blocks': [for (final b in blocks) b.toJson()],
    'timestamps': [for (final t in timestamps) t.toJson()],
  };
}

final class DetailedReport {
  const DetailedReport(this.signatures);

  final List<SignatureDetailedReport> signatures;

  Map<String, Object?> toJson() => {
    'signatures': [for (final s in signatures) s.toJson()],
  };
}

/// Simple report entry for one signature timestamp.
final class SimpleTimestampReport {
  const SimpleTimestampReport({
    required this.id,
    required this.producedAt,
    required this.indication,
    required this.subIndication,
  });

  final String id;

  /// The time the TSA attests; null for a token that could not be read.
  final DateTime? producedAt;
  final Indication indication;

  /// Present unless the indication is [Indication.totalPassed].
  final SubIndication? subIndication;

  Map<String, Object?> toJson() => {
    'id': id,
    'producedAt': producedAt?.toUtc().toIso8601String(),
    'indication': indication.etsi,
    'subIndication': subIndication?.etsi,
  };
}

/// Simple report entry for one signature.
final class SimpleSignatureReport {
  const SimpleSignatureReport({
    required this.index,
    required this.indication,
    required this.subIndication,
    required this.scope,
    required this.signedBy,
    required this.signingTime,
    this.level = SignatureLevel.b,
    this.bestSignatureTime,
    this.timestamps = const [],
  });

  final int index;
  final Indication indication;

  /// Present unless the indication is [Indication.totalPassed].
  final SubIndication? subIndication;

  /// What the signature covers; empty when the input was unreadable.
  final List<SignatureScope> scope;

  /// Subject of the signing certificate, when identified.
  final String? signedBy;

  /// The signer's claimed signing time (not proven; see GLOSSARY).
  final DateTime? signingTime;

  /// The level achieved: B-T when a valid signature timestamp exists.
  final SignatureLevel level;

  /// The earliest time the signature is proven to have existed (GLOSSARY:
  /// best-signature-time): the earliest valid signature timestamp, else the
  /// validation time.
  final DateTime? bestSignatureTime;

  /// The signature timestamps and their outcomes, valid or not.
  final List<SimpleTimestampReport> timestamps;

  Map<String, Object?> toJson() => {
    'index': index,
    'indication': indication.etsi,
    'subIndication': subIndication?.etsi,
    'level': level.etsi,
    'signedBy': signedBy,
    'signingTime': signingTime?.toUtc().toIso8601String(),
    'bestSignatureTime': bestSignatureTime?.toUtc().toIso8601String(),
    'timestamps': [for (final t in timestamps) t.toJson()],
    'scope': [
      for (final sc in scope)
        {'kind': sc.kind.name, 'name': sc.name, 'description': sc.description},
    ],
  };
}

final class SimpleReport {
  const SimpleReport(this.signatures);

  final List<SimpleSignatureReport> signatures;

  Map<String, Object?> toJson() => {
    'signatures': [for (final s in signatures) s.toJson()],
  };
}

/// Output of `Validator.decide`.
final class ValidationReport {
  const ValidationReport({
    required this.simple,
    required this.detailed,
    this.warnings = const [],
  });

  final SimpleReport simple;
  final DetailedReport detailed;

  /// Non-fatal observations about the input, for example indefinite-length
  /// BER from a legacy tool (ADR-0004). They never change an indication.
  final List<ValidationWarning> warnings;

  /// The simple and detailed reports as JSON-encodable objects (enums by
  /// their EN 319 102-1 spelling, times ISO 8601 UTC).
  Map<String, Object?> toJson() => {
    'simple': simple.toJson(),
    'detailed': detailed.toJson(),
  };
}

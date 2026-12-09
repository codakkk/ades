import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:ades/ades.dart';
import 'package:args/args.dart';

import 'core_bridge.dart';
import 'credential_source.dart';
import 'environment.dart';
import 'exit_codes.dart';
import 'oracle/oracle_command.dart';
import 'online_options.dart';

const String _usageHeader =
    '''
ades $adesVersion: sign and validate AdES signatures.

Usage: ades <command> [options]

Commands:
  validate   Validate a .p7m / .p7s and print the simple report.
  oracle     Compare our verdict with the pinned DSS (dev tool).
  sign       Create a CAdES signature (B-B, B-T or B-LT).
  extend     Upgrade a CAdES signature to B-T or B-LT.
''';

/// Runs the `ades` command line and returns the process exit code
/// (see [ExitCode]). Never throws for user errors.
Future<int> runCli(List<String> args, {required CliEnvironment env}) async {
  final validate = _validateParser();
  addRevocationOptions(validate);
  final sign = _signParser();
  final extend = _extendParser();
  if (args.isEmpty || args.first == '-h' || args.first == '--help') {
    env.out.writeln(_usageHeader);
    return args.isEmpty ? ExitCode.usage : ExitCode.ok;
  }
  final command = args.first;
  final rest = args.sublist(1);
  if (command == 'oracle') return _runOracle(rest, env);
  final parser = switch (command) {
    'validate' => validate,
    'sign' => sign,
    'extend' => extend,
    _ => null,
  };
  if (parser == null) {
    env.err.writeln('Unknown command "$command".\n$_usageHeader');
    return ExitCode.usage;
  }
  final ArgResults results;
  try {
    results = parser.parse(rest);
  } on FormatException catch (e) {
    env.err.writeln('${e.message}\n\n${_commandUsage(command, parser)}');
    return ExitCode.usage;
  }
  if (results['help'] as bool) {
    env.out.writeln(_commandUsage(command, parser));
    return ExitCode.ok;
  }
  try {
    final usage = _commandUsage(command, parser);
    return switch (command) {
      'validate' => await _runValidate(results, env, usage),
      'extend' => await _runExtend(results, env),
      _ => await _runSign(results, env, usage),
    };
  } on OnlineOptionException catch (e) {
    if (e.noInput) {
      env.err.writeln(e.message);
      return ExitCode.noInput;
    }
    env.err.writeln('${e.message}\n\n${_commandUsage(command, parser)}');
    return ExitCode.usage;
  } on _UsageError catch (e) {
    env.err.writeln('${e.message}\n\n${_commandUsage(command, parser)}');
    return ExitCode.usage;
  } on _InputError catch (e) {
    env.err.writeln(e.message);
    return e.code;
  }
}

final class _UsageError implements Exception {
  _UsageError(this.message);
  final String message;
}

final class _InputError implements Exception {
  _InputError(this.message, this.code);
  final String message;
  final int code;
}

String _commandUsage(String command, ArgParser p) =>
    'Usage: ades $command <file> [options]\n\n${p.usage}';

ArgParser _validateParser() => ArgParser()
  ..addFlag('help', abbr: 'h', negatable: false, help: 'Show this help.')
  ..addMultiOption(
    'trust-anchor',
    abbr: 't',
    valueHelp: 'file',
    help: 'Trust anchor certificate (PEM or DER). Repeatable.',
  )
  ..addMultiOption(
    'certificate',
    abbr: 'c',
    valueHelp: 'file',
    help:
        'Extra certificate for path building, such as a missing\n'
        'intermediate (PEM or DER). Repeatable.',
  )
  ..addOption(
    'document',
    abbr: 'd',
    valueHelp: 'file',
    help: 'Signed document, for a detached signature (.p7s).',
  )
  ..addOption(
    'validation-time',
    valueHelp: 'ISO-8601',
    help: 'Validate as of this time (default: now).',
  )
  ..addOption(
    'policy',
    valueHelp: 'file',
    help: 'Validation policy as JSON (default: the DSS default policy).',
  )
  ..addFlag(
    'ignore-revocation',
    negatable: false,
    help: 'Do not require revocation data (applied on top of --policy).',
  )
  ..addFlag(
    'online',
    negatable: false,
    help:
        'Fetch revocation data (OCSP, CRL) from the network. Default: offline.',
  )
  ..addOption(
    'report-json',
    valueHelp: 'file|-',
    help: 'Write the simple and detailed reports as JSON.',
  )
  ..addOption(
    'diagnostic-json',
    valueHelp: 'file|-',
    help: 'Write the diagnostic data as JSON.',
  );

ArgParser _extendParser() {
  final p = ArgParser()
    ..addFlag('help', abbr: 'h', negatable: false, help: 'Show this help.')
    ..addOption(
      'level',
      valueHelp: 'B-T|B-LT',
      help: 'Level to extend to (required).',
    )
    ..addOption(
      'out',
      abbr: 'o',
      valueHelp: 'file',
      help: 'Output file (default: <file> with -bt / -blt before the suffix).',
    )
    ..addFlag('force', abbr: 'f', negatable: false, help: 'Overwrite output.')
    ..addMultiOption(
      'trust-anchor',
      abbr: 't',
      valueHelp: 'file',
      help: 'Trust anchor certificate (PEM or DER). Repeatable.',
    )
    ..addMultiOption(
      'certificate',
      abbr: 'c',
      valueHelp: 'file',
      help: 'Intermediate or root certificate (PEM or DER). Repeatable.',
    )
    ..addOption(
      'document',
      abbr: 'd',
      valueHelp: 'file',
      help: 'Signed document, for a detached signature (.p7s).',
    )
    ..addOption(
      'validation-time',
      valueHelp: 'ISO-8601',
      help: 'Check the signature as of this time (default: now).',
    )
    ..addOption(
      'policy',
      valueHelp: 'file',
      help: 'Policy (JSON) the signature must pass before it is extended.',
    )
    ..addFlag(
      'aia',
      negatable: false,
      help: 'Fetch missing issuer certificates from the AIA URLs.',
    );
  addTsaOptions(p);
  addRevocationOptions(p);
  return p;
}

ArgParser _signParser() {
  final p = ArgParser()
    ..addFlag('help', abbr: 'h', negatable: false, help: 'Show this help.')
    ..addOption(
      'out',
      abbr: 'o',
      valueHelp: 'file',
      help: 'Output file (default: <file>.p7m, or <file>.p7s if detached).',
    )
    ..addFlag(
      'detached',
      negatable: false,
      help: 'Create a detached signature instead of an enveloping one.',
    )
    ..addFlag('force', abbr: 'f', negatable: false, help: 'Overwrite output.')
    ..addOption(
      'level',
      valueHelp: 'B-B|B-T|B-LT',
      defaultsTo: 'B-B',
      help: 'Signature level. B-T and B-LT need --tsa; B-LT also OCSP/CRL.',
    )
    ..addMultiOption(
      'certificate',
      abbr: 'c',
      valueHelp: 'file',
      help:
          'B-LT: intermediate and root certificates missing from the\n'
          'credential (PEM or DER). Repeatable.',
    )
    ..addFlag(
      'aia',
      negatable: false,
      help: 'B-LT: fetch missing issuer certificates from the AIA URLs.',
    );
  addTsaOptions(p);
  addRevocationOptions(p);
  for (final s in CredentialSource.registry) {
    s.addOptions(p);
  }
  return p;
}

Uint8List _readFile(String path, String what) {
  final f = File(path);
  try {
    return f.readAsBytesSync();
  } on FileSystemException catch (e) {
    throw _InputError(
      'Cannot read $what "$path": ${e.osError?.message ?? e.message}',
      ExitCode.noInput,
    );
  }
}

String _singleFile(ArgResults r) {
  if (r.rest.isEmpty) throw _UsageError('Missing <file> argument.');
  if (r.rest.length > 1) {
    throw _UsageError('Too many arguments: ${r.rest.skip(1).join(' ')}');
  }
  return r.rest.first;
}

/// PEM or DER certificate file -> DER bytes of every certificate in it.
List<Uint8List> _certificates(String path, String what) {
  final bytes = _readFile(path, what);
  final text = latin1.decode(bytes, allowInvalid: true);
  if (!text.contains('-----BEGIN')) return [bytes];
  final out = <Uint8List>[];
  final re = RegExp(
    r'-----BEGIN CERTIFICATE-----([^-]*)-----END CERTIFICATE-----',
  );
  for (final m in re.allMatches(text)) {
    try {
      out.add(base64.decode(m.group(1)!.replaceAll(RegExp(r'\s'), '')));
    } on FormatException {
      throw _InputError('$what "$path" is not valid PEM.', ExitCode.dataError);
    }
  }
  if (out.isEmpty) {
    throw _InputError('$what "$path" has no certificate.', ExitCode.dataError);
  }
  return out;
}

List<TrustAnchor> _anchors(List<String> paths) {
  final anchors = <TrustAnchor>[];
  for (final path in paths) {
    for (final der in _certificates(path, 'trust anchor')) {
      try {
        anchors.add(TrustAnchor.fromDer(der));
      } on FormatException catch (e) {
        throw _InputError(
          'Trust anchor "$path" is not a certificate: ${e.message}',
          ExitCode.dataError,
        );
      }
    }
  }
  return anchors;
}

List<Uint8List> _pool(List<String> paths) => [
  for (final path in paths) ..._certificates(path, 'certificate'),
];

ValidationPolicy _policyFile(String path) {
  try {
    return ValidationPolicy.fromJsonString(
      utf8.decode(_readFile(path, 'policy'), allowMalformed: true),
    );
  } on PolicyFormatException catch (e) {
    throw _InputError('Invalid policy: ${e.message}', ExitCode.dataError);
  }
}

DateTime? _validationTime(ArgResults r) {
  final t = r['validation-time'] as String?;
  if (t == null) return null;
  return DateTime.tryParse(t)?.toUtc() ??
      (throw _UsageError('Invalid --validation-time "$t".'));
}

Future<int> _runValidate(ArgResults r, CliEnvironment env, String usage) async {
  final file = _singleFile(r);
  final time = _validationTime(r);
  final anchors = _anchors(r['trust-anchor'] as List<String>);
  final pool = _pool(r['certificate'] as List<String>);
  final policyPath = r['policy'] as String?;
  var policy = policyPath == null
      ? const ValidationPolicy()
      : _policyFile(policyPath);
  if (r['ignore-revocation'] as bool) {
    policy = ValidationPolicy.fromJson({
      ...policy.toJson(),
      'revocationDataAvailable': ConstraintLevel.ignore.name,
    });
  }
  final signature = _readFile(file, 'signature');
  final docPath = r['document'] as String?;
  final document = docPath == null ? null : _readFile(docPath, 'document');

  final CoreOutcome outcome;
  try {
    outcome = await runCoreValidation(
      signature: signature,
      document: document,
      trustAnchors: anchors,
      pool: pool,
      validationTime: time,
      policy: policy,
      revocationSource: (r['online'] as bool) ? revocationFromArgs(r) : null,
    );
  } on FormatException catch (e) {
    throw _InputError('Invalid certificate: ${e.message}', ExitCode.dataError);
  }
  final report = outcome.report;

  final diag = r['diagnostic-json'] as String?;
  if (diag != null) {
    _writeJson(diag, outcome.diagnosticJson, env);
  }
  final rep = r['report-json'] as String?;
  if (rep != null) _writeJson(rep, report.toJson(), env);

  _printSimpleReport(report, file, env.out);
  return _exitFor(report);
}

void _writeJson(String target, Object json, CliEnvironment env) {
  final text = '${const JsonEncoder.withIndent('  ').convert(json)}\n';
  if (target == '-') {
    env.out.write(text);
  } else {
    File(target).writeAsStringSync(text);
  }
}

int _exitFor(ValidationReport report) {
  var code = ExitCode.ok;
  for (final s in report.simple.signatures) {
    switch (s.indication) {
      case Indication.totalFailed:
        return ExitCode.failed;
      case Indication.indeterminate:
        code = ExitCode.indeterminate;
      case Indication.totalPassed:
        break;
    }
  }
  return code;
}

void _printSimpleReport(ValidationReport report, String file, StringSink out) {
  out.writeln('File: $file');
  final sigs = report.simple.signatures;
  out.writeln('Signatures: ${sigs.length}');
  for (final s in sigs) {
    out.writeln('Signature #${s.index}');
    out.writeln(
      '  Indication: ${s.indication.etsi}'
      '${s.subIndication == null ? '' : ' / ${s.subIndication!.etsi}'}',
    );
    if (s.signedBy != null) out.writeln('  Signed by: ${s.signedBy}');
    if (s.signingTime != null) {
      out.writeln(
        '  Claimed signing time: ${s.signingTime!.toUtc().toIso8601String()}',
      );
    }
    out.writeln('  Level: ${s.level.etsi}');
    for (final sc in s.scope) {
      out.writeln('  Scope: ${sc.name} (${sc.description})');
    }
  }
}

Future<int> _runSign(ArgResults r, CliEnvironment env, String usage) async {
  try {
    return await _runSignInner(r, env, usage);
  } finally {
    await env.runCleanups();
  }
}

Future<int> _runSignInner(
  ArgResults r,
  CliEnvironment env,
  String usage,
) async {
  final file = _singleFile(r);
  final selected = [
    for (final s in CredentialSource.registry)
      if (s.selected(r)) s,
  ];
  if (selected.isEmpty) {
    throw _UsageError(
      'No signing credential given. Use one of: '
      '${CredentialSource.registry.map((s) => s.name).join(', ')}.',
    );
  }
  if (selected.length > 1) {
    throw _UsageError('Choose only one signing credential.');
  }
  final level = CliLevel.parse(r['level'] as String?);
  if (level == null) {
    throw _UsageError('Invalid --level "${r['level']}" (B-B, B-T or B-LT).');
  }
  final tsa = await tsaFromArgs(r, env);
  if (level == CliLevel.bb && tsa != null) {
    throw _UsageError('--tsa needs --level B-T or B-LT.');
  }
  if (level != CliLevel.bb && tsa == null) {
    throw _UsageError('--level ${level.label} needs --tsa <url>.');
  }
  final detached = r['detached'] as bool;
  final out = (r['out'] as String?) ?? '$file${detached ? '.p7s' : '.p7m'}';
  if (!(r['force'] as bool) && File(out).existsSync()) {
    throw _InputError(
      'Output "$out" exists; use --force to overwrite.',
      ExitCode.dataError,
    );
  }
  final document = _readFile(file, 'document');

  final SigningCredential credential;
  try {
    credential = await selected.single.open(r, env);
  } on CredentialSourceException catch (e) {
    throw _InputError(e.message, ExitCode.dataError);
  }

  final Uint8List signature;
  try {
    signature = await signWithCore(
      document: document,
      credential: credential,
      detached: detached,
      signingTime: env.now?.call(),
      timestampSource: tsa,
      timestampNonce: env.timestampNonce,
      longTerm: level == CliLevel.blt
          ? (
              revocationSource: revocationFromArgs(r),
              certificateSource: certificateSourceFromArgs(r, env.err),
              pool: _x509Pool(r['certificate'] as List<String>),
            )
          : null,
    );
  } on AdesException catch (e) {
    final cause = e is SigningFailedException && e.cause != null
        ? ': ${e.cause}'
        : '';
    env.err.writeln('Signing failed: ${e.message}$cause');
    return ExitCode.dataError;
  }
  File(out).writeAsBytesSync(signature);
  env.out.writeln('Wrote $out');
  return ExitCode.ok;
}

List<X509Certificate> _x509Pool(List<String> paths) {
  try {
    return [for (final der in _pool(paths)) X509Certificate.parse(der)];
  } on FormatException catch (e) {
    throw _InputError('Invalid certificate: ${e.message}', ExitCode.dataError);
  }
}

Future<int> _runExtend(ArgResults r, CliEnvironment env) async {
  final file = _singleFile(r);
  final level = CliLevel.parse(r['level'] as String?);
  if (level == null || level == CliLevel.bb) {
    throw _UsageError('--level B-T or B-LT is required.');
  }
  final tsa = await tsaFromArgs(r, env);
  if (level == CliLevel.bt && tsa == null) {
    throw _UsageError('--level B-T needs --tsa <url>.');
  }
  final time = _validationTime(r);
  final out = (r['out'] as String?) ?? _defaultExtendOut(file, level);
  if (!(r['force'] as bool) && File(out).existsSync()) {
    throw _InputError(
      'Output "$out" exists; use --force to overwrite.',
      ExitCode.dataError,
    );
  }
  final policyPath = r['policy'] as String?;
  final anchors = _anchors(r['trust-anchor'] as List<String>);
  final pool = _x509Pool(r['certificate'] as List<String>);
  final docPath = r['document'] as String?;
  final signature = _readFile(file, 'signature');
  final document = docPath == null ? null : _readFile(docPath, 'document');
  final Uint8List extended;
  try {
    extended = await extendWithCore(
      signature: signature,
      document: document,
      trustAnchors: anchors,
      pool: pool,
      validationTime: time,
      policy: policyPath == null ? null : _policyFile(policyPath),
      timestampSource: tsa,
      timestampNonce: env.timestampNonce,
      revocationSource: level == CliLevel.blt ? revocationFromArgs(r) : null,
      certificateSource: certificateSourceFromArgs(r, env.err),
    );
  } on AdesException catch (e) {
    env.err.writeln('Extension failed: ${e.message}');
    return ExitCode.dataError;
  } on ArgumentError catch (e) {
    throw _UsageError('${e.message}');
  }
  File(out).writeAsBytesSync(extended);
  env.out.writeln('Wrote $out');
  return ExitCode.ok;
}

String _defaultExtendOut(String file, CliLevel level) {
  final dot = file.lastIndexOf('.');
  final slash = file.lastIndexOf(Platform.pathSeparator);
  final tag = '-${level.name}';
  return dot > slash + 1
      ? '${file.substring(0, dot)}$tag${file.substring(dot)}'
      : '$file$tag';
}

Future<int> _runOracle(List<String> args, CliEnvironment env) async {
  try {
    return await runOracle(args, env: env);
  } on DssBackendException catch (e) {
    env.err.writeln('DSS unavailable: ${e.message}');
    return ExitCode.unavailable;
  }
}

import 'dart:io';

import 'package:ades/ades.dart';
import 'package:ades_online/ades_online.dart';
import 'package:args/args.dart';

import 'environment.dart';

/// Thrown for a bad value of an online option; the runner maps it to exit
/// code 64 (usage) or 66 (unreadable file).
final class OnlineOptionException implements Exception {
  OnlineOptionException(this.message, {this.noInput = false});
  final String message;
  final bool noInput;
}

/// The signature levels `sign` and `extend` can build.
enum CliLevel {
  bb('B-B'),
  bt('B-T'),
  blt('B-LT');

  const CliLevel(this.label);
  final String label;

  static CliLevel? parse(String? s) {
    for (final l in values) {
      if (l.label == s?.toUpperCase()) return l;
    }
    return null;
  }
}

/// Options for the revocation sources (ADR-0011: network only on request).
void addRevocationOptions(ArgParser p) {
  p
    ..addMultiOption(
      'ocsp-url',
      valueHelp: 'url',
      help:
          'OCSP responder for certificates that name none (AIA).\n'
          'Repeatable.',
    )
    ..addMultiOption(
      'crl-url',
      valueHelp: 'url',
      help:
          'CRL location for certificates that name none (CDP).\n'
          'Repeatable.',
    );
}

/// Options for the timestamp authority. Secrets never go on the command
/// line: the password comes from `--tsa-password-file`, the
/// `ADES_TSA_PASSWORD` variable or a prompt; headers from a file.
void addTsaOptions(ArgParser p) {
  p
    ..addOption(
      'tsa',
      valueHelp: 'url',
      help: 'Timestamp authority (RFC 3161).',
    )
    ..addOption(
      'tsa-user',
      valueHelp: 'name',
      help: 'User name for HTTP basic authentication to the TSA.',
    )
    ..addOption(
      'tsa-password-file',
      valueHelp: 'file',
      help:
          'Read the TSA password from this file (first line).\n'
          'Else ADES_TSA_PASSWORD, else it is prompted.',
    )
    ..addOption(
      'tsa-header-file',
      valueHelp: 'file',
      help: 'Extra TSA request headers, one "Name: value" per line.',
    );
}

Uri _httpUrl(String raw, String option) {
  final u = Uri.tryParse(raw);
  if (u == null ||
      !(u.scheme == 'http' || u.scheme == 'https') ||
      u.host.isEmpty) {
    throw OnlineOptionException('--$option must be an http(s) URL.');
  }
  if (u.userInfo.isNotEmpty) {
    throw OnlineOptionException(
      '--$option must not contain credentials; use --tsa-user and a '
      'password file, ADES_TSA_PASSWORD or the prompt.',
    );
  }
  return u;
}

/// The TSA named by `--tsa`, or null without it.
Future<TimestampSource?> tsaFromArgs(ArgResults r, CliEnvironment env) async {
  final url = r['tsa'] as String?;
  if (url == null) {
    for (final o in ['tsa-user', 'tsa-password-file', 'tsa-header-file']) {
      if (r.wasParsed(o)) throw OnlineOptionException('--$o needs --tsa.');
    }
    return null;
  }
  final uri = _httpUrl(url, 'tsa');
  final user = r['tsa-user'] as String?;
  String? password;
  if (user != null) {
    if (uri.scheme == 'http') {
      env.err.writeln(
        'Warning: the TSA credentials are sent over plain http and can be '
        'read on the network; use an https URL.',
      );
    }
    final file = r['tsa-password-file'] as String?;
    if (file != null) {
      final lines = _lines(file, 'TSA password file');
      password = lines.isEmpty ? '' : lines.first;
    } else {
      password =
          env.variables['ADES_TSA_PASSWORD'] ??
          await env.promptPassword('TSA password for $user: ');
    }
  }
  final headers = <String, String>{};
  final hf = r['tsa-header-file'] as String?;
  if (hf != null) {
    for (final line in _lines(hf, 'TSA header file')) {
      if (line.trim().isEmpty) continue;
      final i = line.indexOf(':');
      if (i <= 0) {
        throw OnlineOptionException(
          'TSA header file: lines must look like "Name: value".',
        );
      }
      headers[line.substring(0, i).trim()] = line.substring(i + 1).trim();
    }
  }
  return HttpTimestampSource(
    uri,
    username: user,
    password: password,
    headers: headers,
  );
}

List<String> _lines(String path, String what) {
  try {
    return File(path).readAsLinesSync();
  } on FileSystemException catch (e) {
    throw OnlineOptionException(
      'Cannot read $what "$path": ${e.osError?.message ?? e.message}',
      noInput: true,
    );
  }
}

RevocationSource revocationFromArgs(ArgResults r) => HttpRevocationSource(
  fallbackOcspUrls: [
    for (final u in r['ocsp-url'] as List<String>) _httpUrl(u, 'ocsp-url'),
  ],
  fallbackCrlUrls: [
    for (final u in r['crl-url'] as List<String>) _httpUrl(u, 'crl-url'),
  ],
);

/// Issuer certificates are fetched from AIA only when asked for (`--aia`).
CertificateSource? certificateSourceFromArgs(ArgResults r, StringSink err) =>
    (r['aia'] as bool)
    ? HttpCertificateSource(
        onWarning: (url, message) => err.writeln('Warning: $message'),
      )
    : null;

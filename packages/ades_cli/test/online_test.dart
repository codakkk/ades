// `ades sign --level`, `ades extend` and `ades validate --online` against a
// loopback responder serving tier-1 fixtures (no real network). The TSA
// replays the recorded B-T token, so the test environment pins the nonce.
@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:ades/ades.dart';
import 'package:ades_cli/ades_cli.dart';
import 'package:test/test.dart';

const _fx = '../../fixtures/tier1';
const _p12 = '$_fx/pki/rsa2048/leaf-qsign.p12';
const _root = '$_fx/pki/rsa2048/root.pem';
const _inter = '$_fx/pki/rsa2048/intermediate.pem';
const _doc = '$_fx/content/hello.txt';
final _nonce = BigInt.parse('1311768467463790320');
final _at = DateTime.utc(2026, 6, 1, 12);
const _validAt = '2027-06-01T00:00:00Z';

List<int> _file(String p) => File('$_fx/$p').readAsBytesSync();

final class R {
  R(this.code, this.out, this.err, this.prompts);
  final int code;
  final String out;
  final String err;
  final List<String> prompts;
  List<String> get tsaPrompts => [
    for (final p in prompts)
      if (p.contains('TSA')) p,
  ];
}

Future<R> ades(
  List<String> args, {
  Map<String, String> environment = const {},
}) async {
  final out = StringBuffer();
  final err = StringBuffer();
  final prompts = <String>[];
  final code = await runCli(
    args,
    env: CliEnvironment(
      out: out,
      err: err,
      promptPassword: (m) async {
        prompts.add(m);
        return m.contains('TSA') ? 'tsa-secret' : 'test';
      },
      now: () => _at,
      timestampNonce: _nonce,
      variables: environment,
    ),
  );
  return R(code, '$out', '$err', prompts);
}

void main() {
  late Directory tmp;
  late HttpServer server;
  late List<HttpRequest> seen;
  late String base;

  setUp(() async {
    tmp = Directory.systemTemp.createTempSync('ades_cli_online');
    seen = [];
    final ocsp = <String, List<int>>{};
    for (final (cert, issuer, fixture) in [
      ('leaf-qsign', 'intermediate', 'good-late'),
      ('intermediate', 'root', 'intermediate-good-past'),
      ('tsa', 'intermediate', 'tsa-good-late'),
    ]) {
      ocsp[base64.encode(
        await buildOcspRequest(
          X509Certificate.parse(_bytes('pki/rsa2048/$cert.der')),
          X509Certificate.parse(_bytes('pki/rsa2048/$issuer.der')),
        ),
      )] = _file(
        'sources/rsa2048-ocsp-$fixture.der',
      );
    }
    server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    base = 'http://127.0.0.1:${server.port}';
    server.listen((r) async {
      final body = await r.fold<List<int>>([], (a, b) => a..addAll(b));
      seen.add(r);
      final answer = r.uri.path == '/tsa'
          ? _file('sources/rsa2048-bt.tsr')
          : ocsp[base64.encode(body)];
      if (answer == null) {
        r.response.statusCode = 404;
      } else {
        r.response.add(answer);
      }
      await r.response.close();
    });
  });
  tearDown(() async {
    await server.close(force: true);
    tmp.deleteSync(recursive: true);
  });

  List<String> sign(String out, List<String> more) => [
    'sign',
    _doc,
    '--p12',
    _p12,
    '-o',
    out,
    ...more,
  ];
  // Offline; revocation is not required so a plain B-T reads as B-T.
  Future<R> validate(String file) => ades([
    'validate',
    file,
    '-t',
    _root,
    '-c',
    _inter,
    '--ignore-revocation',
    '--validation-time',
    _validAt,
  ]);

  group('sign --level', () {
    test('B-T adds a timestamp from the TSA', () async {
      final out = '${tmp.path}/bt.p7m';
      final s = await ades(sign(out, ['--level', 'B-T', '--tsa', '$base/tsa']));
      expect(s.code, ExitCode.ok, reason: s.err);
      expect((await validate(out)).out, contains('Level: B-T'));
    });

    test('B-LT embeds revocation data and validates offline', () async {
      final out = '${tmp.path}/blt.p7m';
      final s = await ades(
        sign(out, [
          '--level',
          'B-LT',
          '--tsa',
          '$base/tsa',
          '--ocsp-url',
          '$base/ocsp',
          '-c',
          _inter,
          '-c',
          _root,
        ]),
      );
      expect(s.code, ExitCode.ok, reason: s.err);
      seen.clear();
      final v = await validate(out);
      expect(v.code, ExitCode.ok, reason: v.out);
      expect(v.out, contains('Level: B-LT'));
      expect(seen, isEmpty, reason: 'validation is offline by default');
    });

    test('B-T without --tsa and B-B with --tsa are usage errors', () async {
      final out = '${tmp.path}/x.p7m';
      expect((await ades(sign(out, ['--level', 'B-T']))).code, ExitCode.usage);
      expect(
        (await ades(sign(out, ['--tsa', '$base/tsa']))).code,
        ExitCode.usage,
      );
    });

    test('TSA credentials: prompted, basic auth, never printed', () async {
      final out = '${tmp.path}/auth.p7m';
      final s = await ades(
        sign(out, [
          '--level',
          'B-T',
          '--tsa',
          '$base/tsa',
          '--tsa-user',
          'bob',
        ]),
      );
      expect(s.code, ExitCode.ok, reason: s.err);
      expect(s.tsaPrompts, hasLength(1));
      expect(
        seen.single.headers.value('authorization'),
        'Basic ${base64.encode(utf8.encode('bob:tsa-secret'))}',
      );
      expect('${s.out}${s.err}', isNot(contains('tsa-secret')));
    });

    test(
      'basic auth over plain http warns on stderr, without the secret',
      () async {
        final s = await ades(
          sign('${tmp.path}/warn.p7m', [
            '--level',
            'B-T',
            '--tsa',
            '$base/tsa',
            '--tsa-user',
            'bob',
          ]),
        );
        expect(s.code, ExitCode.ok, reason: s.err);
        expect(s.err, contains('plain http'));
        expect(s.err, isNot(contains('tsa-secret')));
      },
    );

    test('no warning without credentials, nor over https', () async {
      final plain = await ades(
        sign('${tmp.path}/nowarn.p7m', [
          '--level',
          'B-T',
          '--tsa',
          '$base/tsa',
        ]),
      );
      expect(plain.err, isNot(contains('plain http')));
      // Nothing listens on this port: the run fails, after parsing options.
      final tls = await ades(
        sign('${tmp.path}/tls.p7m', [
          '--level',
          'B-T',
          '--tsa',
          'https://127.0.0.1:1/tsa',
          '--tsa-user',
          'bob',
        ]),
      );
      expect(tls.err, isNot(contains('plain http')));
    });

    test('the TSA password may come from the environment', () async {
      final out = '${tmp.path}/env.p7m';
      final s = await ades(
        sign(out, [
          '--level',
          'B-T',
          '--tsa',
          '$base/tsa',
          '--tsa-user',
          'bob',
        ]),
        environment: {'ADES_TSA_PASSWORD': 'from-env'},
      );
      expect(s.code, ExitCode.ok, reason: s.err);
      expect(s.tsaPrompts, isEmpty);
      expect(
        seen.single.headers.value('authorization'),
        'Basic ${base64.encode(utf8.encode('bob:from-env'))}',
      );
    });

    test('headers come from a file, not the command line', () async {
      final hf = File('${tmp.path}/h.txt')
        ..writeAsStringSync('X-Api-Key: k123\n');
      final s = await ades(
        sign('${tmp.path}/h.p7m', [
          '--level',
          'B-T',
          '--tsa',
          '$base/tsa',
          '--tsa-header-file',
          hf.path,
        ]),
      );
      expect(s.code, ExitCode.ok, reason: s.err);
      expect(seen.single.headers.value('x-api-key'), 'k123');
    });

    test('a URL with embedded credentials is refused', () async {
      final r = await ades(
        sign('${tmp.path}/u.p7m', [
          '--level',
          'B-T',
          '--tsa',
          'http://bob:pw@127.0.0.1:1/tsa',
        ]),
      );
      expect(r.code, ExitCode.usage);
      expect('${r.out}${r.err}', isNot(contains('bob:pw')));
    });

    test('a failing TSA is reported, not thrown', () async {
      final s = await ades(
        sign('${tmp.path}/f.p7m', ['--level', 'B-T', '--tsa', '$base/nowhere']),
      );
      expect(s.code, ExitCode.dataError);
      expect(s.err, contains('Signing failed'));
    });
  });

  group('extend', () {
    Future<String> bb() async {
      final out = '${tmp.path}/bb.p7m';
      expect((await ades(sign(out, []))).code, ExitCode.ok);
      return out;
    }

    List<String> extend(String file, String out, List<String> more) => [
      'extend',
      file,
      '-o',
      out,
      '-t',
      _root,
      '-c',
      _inter,
      '-c',
      _root,
      '--validation-time',
      _validAt,
      ...more,
    ];

    test('B-B to B-T, then B-T to B-LT', () async {
      final bt = '${tmp.path}/bt.p7m';
      final a = await ades(
        extend(await bb(), bt, ['--level', 'B-T', '--tsa', '$base/tsa']),
      );
      expect(a.code, ExitCode.ok, reason: a.err);
      expect((await validate(bt)).out, contains('Level: B-T'));
      final lt = '${tmp.path}/lt.p7m';
      final b = await ades(
        extend(bt, lt, ['--level', 'B-LT', '--ocsp-url', '$base/ocsp']),
      );
      expect(b.code, ExitCode.ok, reason: b.err);
      expect((await validate(lt)).out, contains('Level: B-LT'));
    });

    test('B-B to B-LT in one step', () async {
      final lt = '${tmp.path}/lt.p7m';
      final r = await ades(
        extend(await bb(), lt, [
          '--level',
          'B-LT',
          '--tsa',
          '$base/tsa',
          '--ocsp-url',
          '$base/ocsp',
        ]),
      );
      expect(r.code, ExitCode.ok, reason: r.err);
      expect((await validate(lt)).out, contains('Level: B-LT'));
    });

    test('refuses an existing output and a tampered signature', () async {
      final f = await bb();
      final out = '${tmp.path}/o.p7m';
      File(out).writeAsStringSync('x');
      final exists = await ades(
        extend(f, out, ['--level', 'B-T', '--tsa', '$base/tsa']),
      );
      expect(exists.code, ExitCode.dataError);
      final bad = await ades(
        extend(
          '$_fx/signatures/negative/rsa2048-tampered-content.p7m',
          '${tmp.path}/t.p7m',
          ['--level', 'B-T', '--tsa', '$base/tsa'],
        ),
      );
      expect(bad.code, ExitCode.dataError);
      expect(bad.err, contains('Extension failed'));
    });

    test('--level is required', () async {
      final r = await ades(extend(await bb(), '${tmp.path}/o.p7m', []));
      expect(r.code, ExitCode.usage);
    });
  });

  group('validate --online', () {
    test('asks the responder; the default stays offline', () async {
      final f = '${tmp.path}/bb.p7m';
      await ades(sign(f, []));
      seen.clear();
      await validate(f);
      expect(seen, isEmpty);
      final r = await ades([
        'validate',
        f,
        '-t',
        _root,
        '-c',
        _inter,
        '--validation-time',
        _validAt,
        '--online',
        '--ocsp-url',
        '$base/ocsp',
      ]);
      expect(seen, isNotEmpty, reason: '${r.out}${r.err}');
      expect(r.out, contains('Signatures: 1'));
    });
  });
}

Uint8List _bytes(String p) => Uint8List.fromList(_file(p));

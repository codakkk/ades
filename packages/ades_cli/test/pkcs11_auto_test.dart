import 'package:ades_cli/src/credential_source.dart';
import 'package:ades_cli/src/pkcs11_credential_source.dart';
import 'package:test/test.dart';

void main() {
  Future<int> Function(String) counts(Map<String, int> m) =>
      (p) async => m[p] ?? (throw StateError('cannot load $p'));

  test('a single module is used without probing it', () async {
    final p = await pickAutoModule(['/a.so'], (_) => fail('probed'));
    expect(p, '/a.so');
  });

  test('picks the only module that sees credentials', () async {
    final p = await pickAutoModule([
      '/opensc.so',
      '/bit4id.dylib',
    ], counts({'/opensc.so': 0, '/bit4id.dylib': 2}));
    expect(p, '/bit4id.dylib');
  });

  test('a module that fails while listing is skipped', () async {
    final p = await pickAutoModule([
      '/broken.so',
      '/bit4id.dylib',
    ], counts({'/bit4id.dylib': 2}));
    expect(p, '/bit4id.dylib');
  });

  test('none with credentials: error lists every module tried', () async {
    await expectLater(
      pickAutoModule(['/a.so', '/b.so'], counts({'/a.so': 0})),
      throwsA(
        isA<CredentialSourceException>().having(
          (e) => e.message,
          'message',
          allOf(
            contains('Is the card inserted?'),
            contains('/a.so (0 credential(s))'),
            contains('/b.so (failed:'),
          ),
        ),
      ),
    );
  });

  test('several with credentials: error lists only those', () async {
    await expectLater(
      pickAutoModule([
        '/a.so',
        '/b.so',
        '/c.so',
      ], counts({'/a.so': 2, '/b.so': 0, '/c.so': 1})),
      throwsA(
        isA<CredentialSourceException>().having(
          (e) => e.message,
          'message',
          allOf(
            contains('choose one with --pkcs11'),
            contains('/a.so (2 credential(s))'),
            contains('/c.so (1 credential(s))'),
            isNot(contains('/b.so')),
          ),
        ),
      ),
    );
  });
}

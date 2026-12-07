import 'package:ades_cli/src/pkcs11_credential_source.dart';
import 'package:ades_pkcs11/ades_pkcs11.dart';
import 'package:test/test.dart';

void main() {
  PinRequest req({required bool forSignature}) => PinRequest(
    slotId: 0,
    tokenLabel: 'CNS',
    credentialLabel: 'DS3',
    forSignature: forSignature,
  );

  test('login PIN prompt names the token', () {
    expect(pkcs11PinPrompt(req(forSignature: false)), 'PIN for "CNS": ');
  });

  test('per-signature PIN prompt is worded differently', () {
    final p = pkcs11PinPrompt(req(forSignature: true));
    expect(p, contains('authorise the signature'));
    expect(p, contains('"DS3"'));
    expect(p, isNot(pkcs11PinPrompt(req(forSignature: false))));
  });
}

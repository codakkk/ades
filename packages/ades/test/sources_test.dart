import 'package:ades/ades.dart';
import 'package:test/test.dart';

import 'support/fake_sources.dart';
import 'support/tier1.dart';

void main() {
  final leaf = X509Certificate.parse(tier1('pki/rsa2048/leaf-qsign.der'));
  final intermediate = tier1('pki/rsa2048/intermediate.der');
  final issuer = X509Certificate.parse(intermediate);

  test('timestamp source returns the response for a request', () async {
    final tsr = tier1('sources/rsa2048-hello.tsr');
    final req = tier1('sources/rsa2048-hello.tsq');
    final fake = FakeTimestampSource(tsr);
    final TimestampSource s = fake;
    expect(await s.timestamp(req), tsr);
    expect(fake.requests, [req]);
  });

  test('certificate source finds the issuer of a certificate', () async {
    final root = tier1('pki/rsa2048/root.der');
    final CertificateSource s = FakeCertificateSource([root, intermediate]);
    expect(await s.issuersOf(leaf), [intermediate]);
    expect(await s.issuersOf(issuer), [root]);
  });

  test('revocation source serves CRL and OCSP data per certificate', () async {
    final revoked = X509Certificate.parse(
      tier1('pki/rsa2048/leaf-revoked.der'),
    );
    final crl = RevocationData(
      RevocationKind.crl,
      tier1('sources/rsa2048-crl-revoked.crl'),
    );
    final ocsp = RevocationData(
      RevocationKind.ocsp,
      tier1('sources/rsa2048-ocsp-revoked.der'),
    );
    final RevocationSource s = FakeRevocationSource({
      revoked.serialNumber: [crl, ocsp],
    });
    final got = await s.fetch(
      RevocationRequest(certificate: revoked, issuer: issuer),
    );
    expect(got.map((d) => d.kind), [RevocationKind.crl, RevocationKind.ocsp]);
    expect(got.first.der, tier1('sources/rsa2048-crl-revoked.crl'));
    expect(
      await s.fetch(RevocationRequest(certificate: leaf, issuer: issuer)),
      isEmpty,
    );
  });
}

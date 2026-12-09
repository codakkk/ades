// CAdES-B-LT creation (ticket 11): chains completed, revocation data of the
// signer's and the TSA's chains embedded, validation offline.
//
// The token is the OpenSSL one of the B-T tests (replayed: signature and nonce
// are fixed); the OCSP answers are OpenSSL fixtures issued after its genTime.
import 'dart:typed_data';

import 'package:ades/ades.dart';
import 'package:test/test.dart';

import 'support/crl_sources.dart';
import 'support/fake_sources.dart';
import 'support/ocsp_sources.dart';
import 'support/test_credential.dart';
import 'support/tier1.dart';

Uint8List _doc() => tier1('content/hello.txt');
final _nonce = BigInt.parse('1311768467463790320');
final _pool = [
  X509Certificate.parse(tier1('pki/rsa2048/intermediate.der')),
  X509Certificate.parse(tier1('pki/rsa2048/root.der')),
];

FakeRevocationSource _fresh() => ocspSource(
  leaf: ['good-late'],
  intermediate: ['intermediate-good-past'],
  tsa: ['tsa-good-late'],
);

Future<Uint8List> _blt({
  RevocationSource? revocation,
  List<X509Certificate>? pool,
  CertificateSource? certificateSource,
  bool detached = false,
}) => Cades.sign(
  document: _doc(),
  credential: TestRsaCredential(),
  detached: detached,
  signingTime: DateTime.utc(2026, 6, 1, 12),
  timestampSource: FakeTimestampSource(tier1('sources/rsa2048-bt.tsr')),
  timestampNonce: _nonce,
  revocationSource: revocation ?? _fresh(),
  pool: pool ?? _pool,
  certificateSource: certificateSource,
);

Future<ValidationReport> _validate(Uint8List p, {Uint8List? detached}) =>
    Validator(
      trustAnchors: [TrustAnchor.fromDer(tier1('pki/rsa2048/root.der'))],
    ).validate(
      p,
      detachedContent: detached,
      validationTime: DateTime.utc(2027, 6, 1),
    );

Matcher _fails(LongTermFailure reason) =>
    throwsA(isA<LongTermException>().having((e) => e.reason, 'reason', reason));

void main() {
  test(
    'B-LT validates offline from embedded data and is reported as B-LT',
    () async {
      // The default credential holds the leaf only: the pool is the only
      // route to the chain, AIA is off.
      final r = await _validate(await _blt());
      final s = r.simple.signatures.single;
      expect(s.indication, Indication.totalPassed);
      expect(s.level, SignatureLevel.lt);
    },
  );

  test('creation reproduces the fixtures', () async {
    expect(await _blt(), tier1('signatures/ours/rsa2048-qsign-blt.p7m'));
    expect(
      await _blt(detached: true),
      tier1('signatures/ours/rsa2048-qsign-blt.p7s'),
    );
  });

  test('a signature claiming B-LT without enough material is B-T', () async {
    // Revocation values for the TSA and the intermediate CA only: the
    // timestamp is valid, but the signer's leaf has no embedded answer.
    final partial = splice(
      tier1('signatures/ours/rsa2048-qsign-bt.p7m'),
      crlsField: [
        otherOcsp(tier1('sources/rsa2048-ocsp-tsa-good-late.der')),
        otherOcsp(tier1('sources/rsa2048-ocsp-intermediate-good-past.der')),
      ],
    );
    final r = await _validate(partial);
    expect(r.simple.signatures.single.level, SignatureLevel.t);
    // And with none at all, the TSA cannot be trusted: B-B.
    final bare = await _validate(tier1('signatures/ours/rsa2048-qsign-bt.p7m'));
    expect(bare.simple.signatures.single.level, SignatureLevel.b);
  });

  test('a chain reachable only through the certificate source', () async {
    final source = FakeCertificateSource([
      tier1('pki/rsa2048/intermediate.der'),
      tier1('pki/rsa2048/root.der'),
    ]);
    await expectLater(
      _blt(pool: const []),
      _fails(LongTermFailure.incompleteChain),
    );
    final r = await _validate(
      await _blt(pool: const [], certificateSource: source),
    );
    expect(r.simple.signatures.single.level, SignatureLevel.lt);
  });

  test('a chain that stops short is a typed error', () async {
    await expectLater(
      _blt(pool: [_pool.first]),
      _fails(LongTermFailure.incompleteChain),
    );
  });

  test('missing or old revocation data is a typed error', () async {
    await expectLater(
      _blt(
        revocation: ocspSource(
          leaf: [],
          intermediate: ['intermediate-good-past'],
        ),
      ),
      _fails(LongTermFailure.missingRevocation),
    );
    // The leaf answer was issued before the timestamp.
    await expectLater(
      _blt(revocation: ocspSource(leaf: ['good'])),
      _fails(LongTermFailure.missingRevocation),
    );
    // Nothing for the TSA.
    await expectLater(
      _blt(
        revocation: ocspSource(
          leaf: ['good-late'],
          intermediate: ['intermediate-good-past'],
          tsa: [],
        ),
      ),
      _fails(LongTermFailure.missingRevocation),
    );
  });

  test('answers validation would reject are not embedded', () async {
    // Right serial and fresh, but the signature does not verify.
    await expectLater(
      _blt(
        revocation: ocspSource(
          leaf: [forged('good-late')],
          intermediate: ['intermediate-good-past'],
          tsa: ['tsa-good-late'],
        ),
      ),
      _fails(LongTermFailure.missingRevocation),
    );
    await expectLater(
      _blt(
        revocation: revocationSource(
          leaf: [
            RevocationData(RevocationKind.crl, forgedCrl('qsign-good-late')),
          ],
          intermediate: [ocsp('intermediate-good-past')],
        ),
      ),
      _fails(LongTermFailure.missingRevocation),
    );
    // A CRL of another issuer.
    await expectLater(
      _blt(
        revocation: revocationSource(
          leaf: [crl('wrong-issuer')],
          intermediate: [ocsp('intermediate-good-past')],
        ),
      ),
      _fails(LongTermFailure.missingRevocation),
    );
  });

  test('a source that fails is a typed error', () async {
    await expectLater(
      _blt(revocation: _Failing()),
      _fails(LongTermFailure.missingRevocation),
    );
  });

  test('B-B signing still needs only the leaf certificate', () async {
    final p7m = await Cades.sign(
      document: _doc(),
      credential: TestRsaCredential(),
    );
    final r = await _validate(p7m);
    expect(r.simple.signatures.single.level, SignatureLevel.b);
  });

  test('a B-T signature stays B-T, even with data from a source', () async {
    final r =
        await Validator(
          trustAnchors: [TrustAnchor.fromDer(tier1('pki/rsa2048/root.der'))],
          revocationSource: _fresh(),
        ).validate(
          tier1('signatures/ours/rsa2048-qsign-bt.p7m'),
          validationTime: DateTime.utc(2027, 6, 1),
        );
    expect(r.simple.signatures.single.level, SignatureLevel.t);
  });

  test('detached B-LT validates with the document', () async {
    final r = await _validate(await _blt(detached: true), detached: _doc());
    expect(r.simple.signatures.single.level, SignatureLevel.lt);
  });

  test('the streaming completion gives the same bytes', () async {
    final cred = TestRsaCredential();
    final draft = await Cades.prepareEnveloping(
      document: _doc(),
      credential: cred,
      signingTime: DateTime.utc(2026, 6, 1, 12),
    );
    final value = await cred.sign(await draft.signRequest());
    final out = BytesBuilder();
    await for (final chunk in Cades.completeEnvelopingStream(
      draft: draft,
      value: value,
      document: Stream.value(_doc()),
      documentLength: _doc().length,
      timestampSource: FakeTimestampSource(tier1('sources/rsa2048-bt.tsr')),
      timestampNonce: _nonce,
      revocationSource: _fresh(),
      pool: _pool,
    )) {
      out.add(chunk);
    }
    expect(out.takeBytes(), await _blt());
  });
}

final class _Failing implements RevocationSource {
  @override
  Future<List<RevocationData>> fetch(RevocationRequest request) =>
      throw StateError('offline');
}

// In-memory fake sources for core tests: no network (ADR-0011). Serve bytes
// from the tier-1 fixtures (fixtures/tier1/sources/, made by OpenSSL).
import 'dart:typed_data';

import 'package:ades/ades.dart';

/// Answers every request with [response] (a DER `TimeStampResp`), or throws
/// [failure] when set. Records the requests it saw.
final class FakeTimestampSource implements TimestampSource {
  FakeTimestampSource(this.response, {this.failure});

  final Uint8List response;
  final Object? failure;
  final List<Uint8List> requests = [];

  @override
  Future<Uint8List> timestamp(Uint8List timeStampReq) async {
    requests.add(timeStampReq);
    if (failure != null) throw failure!;
    return response;
  }
}

/// Serves revocation data per certificate serial number.
final class FakeRevocationSource implements RevocationSource {
  FakeRevocationSource(this.bySerial);

  final Map<BigInt, List<RevocationData>> bySerial;
  final List<RevocationRequest> requests = [];

  @override
  Future<List<RevocationData>> fetch(RevocationRequest request) async {
    requests.add(request);
    return bySerial[request.certificate.serialNumber] ?? const [];
  }
}

/// Serves issuer candidates from a fixed pool, by subject name.
final class FakeCertificateSource implements CertificateSource {
  FakeCertificateSource(Iterable<Uint8List> pool)
    : _pool = [for (final d in pool) X509Certificate.parse(d)];

  final List<X509Certificate> _pool;

  @override
  Future<List<Uint8List>> issuersOf(X509Certificate certificate) async => [
    for (final c in _pool)
      if (_same(c.subjectDer, certificate.issuerDer)) c.der,
  ];
}

bool _same(Uint8List a, Uint8List b) =>
    a.length == b.length &&
    Iterable<int>.generate(a.length).every((i) => a[i] == b[i]);

# Rust admission gate benchmarks (ADR-0006)

Data for the ADR-0006 gate. No Rust work follows from it.

Runner: `packages/ades/benchmark/` (`rust_gate.dart`, through the public `CryptoProvider` seam; synthetic data and freshly generated keys only).

```sh
cd packages/ades
dart compile exe benchmark/run.dart -o /tmp/bench && /tmp/bench          # AOT
dart test -p chrome -c dart2js   benchmark/rust_gate_web_test.dart       # web
dart test -p chrome -c dart2wasm benchmark/rust_gate_web_test.dart       # web
```

## Run of 2026-12-07

Machine: Apple M5 Pro, macOS 27.2.1. Dart 3.14.0 (stable, macos_arm64). Browser: Chrome for Testing 159.0.8154.6, headless.

| Workload | AOT (`dart compile exe`) | dart2js | dart2wasm | ADR-0006 threshold (AOT) |
| --- | --- | --- | --- | --- |
| SHA-256, 1 MiB chunks through the streaming digester | 199.6 to 201.1 MiB/s (about 209 MB/s) | 57.6 MiB/s | 18.8 MiB/s | >= 300 MB/s: **FAIL** |
| RSA-2048 PKCS#1 v1.5 SHA-256 verify | 15,319 to 15,768 /s | 160.5 /s | 596.9 /s | >= 2,000/s: **PASS** |
| ECDSA P-256 SHA-256 verify | 205.6 to 209.6 /s | 17.7 /s | 32.5 /s | none (information) |

AOT was run twice; the range is the two runs. Web was run once. The web and ECDSA numbers are for information: ADR-0006 sends web performance to a WebCrypto provider, never Rust.

## Reading the result

Gate condition (1) ("pure-Dart AOT below target") is met for SHA-256 only. Conditions (2) to (4) are untouched: Rust has not been measured on this workload, and the gate also needs it to be at least 3x faster. Whether SHA-256 over very large streams justifies opening the gate is the maintainer's decision; this note makes none.

/// HTTP implementations of the `ades` source interfaces (ADR-0011).
/// Works on the VM and in the browser (subject to CORS).
library;

export 'src/http_fetch.dart' show HttpSourceException;
export 'src/http_revocation_source.dart';
export 'src/http_timestamp_source.dart';

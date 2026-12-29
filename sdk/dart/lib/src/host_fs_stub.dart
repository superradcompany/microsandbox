import 'dart:typed_data';

import 'errors.dart';

Future<Uint8List> readHostFileBytes(String hostPath) {
  throw const MicrosandboxException(
    MicrosandboxErrorCode.unsupported,
    'copyFromHost is unavailable on web targets without a local host filesystem',
  );
}

Future<void> writeHostFileBytes(String hostPath, Uint8List data) {
  throw const MicrosandboxException(
    MicrosandboxErrorCode.unsupported,
    'copyToHost is unavailable on web targets without a local host filesystem',
  );
}

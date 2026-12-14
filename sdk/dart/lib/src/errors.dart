/// Typed error codes matching `@microsandbox/wasm`, Swift, Kotlin, and `sdk/rust`.
enum MicrosandboxErrorCode {
  agentClient('agentClient'),
  bootStart('bootStart'),
  execFailed('execFailed'),
  execTimeout('execTimeout'),
  invalidConfig('invalidConfig'),
  io('io'),
  networkBuilder('networkBuilder'),
  noDefaultCommand('noDefaultCommand'),
  patchFailed('patchFailed'),
  protocol('protocol'),
  runtime('runtime'),
  sandboxAlreadyExists('sandboxAlreadyExists'),
  sandboxFsOps('sandboxFsOps'),
  sandboxNotFound('sandboxNotFound'),
  sandboxNotRunning('sandboxNotRunning'),
  sandboxStillRunning('sandboxStillRunning'),
  snapshotAlreadyExists('snapshotAlreadyExists'),
  snapshotNotFound('snapshotNotFound'),
  stopTimeout('stopTimeout'),
  unsupported('unsupported'),
  unsupportedOperation('unsupportedOperation'),
  volumeAlreadyExists('volumeAlreadyExists'),
  volumeNotFound('volumeNotFound'),
  custom('custom');

  final String wireCode;
  const MicrosandboxErrorCode(this.wireCode);

  static MicrosandboxErrorCode fromWire(String? raw) {
    if (raw == null || raw.isEmpty) return MicrosandboxErrorCode.runtime;
    // Exact camelCase match first.
    for (final value in MicrosandboxErrorCode.values) {
      if (value.wireCode == raw) return value;
    }
    // Normalize SCREAMING_SNAKE_CASE / snake_case / lowercase variants
    // (e.g. EXEC_FAILED, SNAPSHOT_NOT_FOUND, INVALID_CONFIG).
    final normalized = raw.replaceAll('_', '').toLowerCase();
    for (final value in MicrosandboxErrorCode.values) {
      if (value.wireCode.toLowerCase() == normalized) return value;
    }
    switch (normalized) {
      case 'timeout':
        return MicrosandboxErrorCode.execTimeout;
      case 'notfound':
        return MicrosandboxErrorCode.sandboxNotFound;
      case 'alreadyexists':
        return MicrosandboxErrorCode.sandboxAlreadyExists;
      case 'notrunning':
        return MicrosandboxErrorCode.sandboxNotRunning;
      case 'protocolerror':
        return MicrosandboxErrorCode.protocol;
      default:
        return MicrosandboxErrorCode.custom;
    }
  }
}

/// Typed exception thrown by all Microsandbox Dart / Flutter SDK operations.
class MicrosandboxException implements Exception {
  final MicrosandboxErrorCode code;
  final String message;

  const MicrosandboxException(this.code, this.message);

  factory MicrosandboxException.fromWire(String? code, String message) {
    return MicrosandboxException(MicrosandboxErrorCode.fromWire(code), message);
  }

  @override
  String toString() => 'MicrosandboxException(${code.wireCode}: $message)';
}

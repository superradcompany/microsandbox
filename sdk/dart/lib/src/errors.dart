/// Typed error codes matching `@microsandbox/unkernel`, Swift, Kotlin, and `sdk/rust`.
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
    if (raw == null) return MicrosandboxErrorCode.runtime;
    switch (raw) {
      case 'INVALID_CONFIG':
      case 'invalidConfig':
        return MicrosandboxErrorCode.invalidConfig;
      case 'NETWORK_BUILDER':
      case 'networkBuilder':
        return MicrosandboxErrorCode.networkBuilder;
      case 'SANDBOX_NOT_FOUND':
      case 'sandboxNotFound':
        return MicrosandboxErrorCode.sandboxNotFound;
      case 'SANDBOX_ALREADY_EXISTS':
      case 'sandboxAlreadyExists':
        return MicrosandboxErrorCode.sandboxAlreadyExists;
      case 'SANDBOX_NOT_RUNNING':
      case 'sandboxNotRunning':
        return MicrosandboxErrorCode.sandboxNotRunning;
      case 'VOLUME_NOT_FOUND':
      case 'volumeNotFound':
        return MicrosandboxErrorCode.volumeNotFound;
      case 'VOLUME_ALREADY_EXISTS':
      case 'volumeAlreadyExists':
        return MicrosandboxErrorCode.volumeAlreadyExists;
      case 'UNSUPPORTED':
      case 'unsupported':
        return MicrosandboxErrorCode.unsupported;
      default:
        for (final value in MicrosandboxErrorCode.values) {
          if (value.wireCode == raw) return value;
        }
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

/// Typed error codes matching `@microsandbox/wasm`, Swift, Kotlin, and `sdk/rust`.
enum MicrosandboxErrorCode {
  agentClient('agentClient'),
  bootStart('bootStart'),
  connectFailed('connectFailed'),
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
  serviceAlreadyExists('serviceAlreadyExists'),
  serviceError('serviceError'),
  serviceNotFound('serviceNotFound'),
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

/// Whether a failed operation is known to have left remote/local state unchanged.
enum ChangeState {
  /// The requested change is guaranteed not to have been applied.
  unchanged,

  /// The outcome could not be confirmed; the change may have been applied.
  unknown,
}

/// Structured metadata attached to Cloud Service errors (`MicrosandboxErrorCode.serviceError`).
class ServiceErrorDetails {
  final String slug;
  final String reason;
  final String changeState;
  final int? retryAfterMs;
  final String? rawCode;
  final int? httpStatus;

  const ServiceErrorDetails({
    required this.slug,
    required this.reason,
    required this.changeState,
    this.retryAfterMs,
    this.rawCode,
    this.httpStatus,
  });

  factory ServiceErrorDetails.fromJson(Map<String, dynamic> json) => ServiceErrorDetails(
        slug: (json['slug'] as String?) ?? '',
        reason: (json['reason'] as String?) ?? 'other',
        changeState: (json['changeState'] as String?) ?? 'unknown',
        retryAfterMs: (json['retryAfterMs'] as num?)?.toInt(),
        rawCode: json['rawCode'] as String?,
        httpStatus: (json['httpStatus'] as num?)?.toInt(),
      );

  @override
  String toString() => 'ServiceErrorDetails(slug: $slug, reason: $reason, changeState: $changeState'
      '${retryAfterMs != null ? ', retryAfterMs: $retryAfterMs' : ''}'
      '${rawCode != null ? ', rawCode: $rawCode' : ''}'
      '${httpStatus != null ? ', httpStatus: $httpStatus' : ''})';
}

/// Typed exception thrown by all Microsandbox Dart / Flutter SDK operations.
class MicrosandboxException implements Exception {
  final MicrosandboxErrorCode code;
  final String message;
  final ServiceErrorDetails? serviceError;

  const MicrosandboxException(this.code, this.message, {this.serviceError});

  factory MicrosandboxException.fromWire(
    String? code,
    String message, {
    ServiceErrorDetails? serviceError,
  }) {
    return MicrosandboxException(
      MicrosandboxErrorCode.fromWire(code),
      message,
      serviceError: serviceError,
    );
  }

  /// Whether the requested change may have been applied before this error occurred.
  ///
  /// Matches Rust `MicrosandboxError::changed()`, failing closed to
  /// [ChangeState.unknown] when the outcome cannot be proven unchanged.
  ChangeState get changed {
    final details = serviceError;
    if (details != null) {
      return details.changeState == 'unchanged'
          ? ChangeState.unchanged
          : ChangeState.unknown;
    }
    switch (code) {
      case MicrosandboxErrorCode.connectFailed:
      case MicrosandboxErrorCode.invalidConfig:
      case MicrosandboxErrorCode.networkBuilder:
      case MicrosandboxErrorCode.serviceNotFound:
      case MicrosandboxErrorCode.serviceAlreadyExists:
      case MicrosandboxErrorCode.sandboxNotFound:
      case MicrosandboxErrorCode.unsupported:
      case MicrosandboxErrorCode.unsupportedOperation:
        return ChangeState.unchanged;
      default:
        return ChangeState.unknown;
    }
  }

  @override
  String toString() => 'MicrosandboxException(${code.wireCode}: $message)';
}

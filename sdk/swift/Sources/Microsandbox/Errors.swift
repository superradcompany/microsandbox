import Foundation

/// Typed error codes matching `@microsandbox/wasm` (`errors.ts`) and `msb.v1` RPC error payloads.
public enum MicrosandboxErrorCode: String, Sendable, Codable, Hashable, CaseIterable {
    case agentClient
    case bootStart
    case connectFailed
    case execFailed
    case execTimeout
    case invalidConfig
    case io
    case networkBuilder
    case noDefaultCommand
    case patchFailed
    case `protocol`
    case runtime
    case sandboxAlreadyExists
    case sandboxFsOps
    case sandboxNotFound
    case sandboxNotRunning
    case sandboxStillRunning
    case serviceAlreadyExists
    case serviceError
    case serviceNotFound
    case snapshotAlreadyExists
    case snapshotNotFound
    case stopTimeout
    case unsupported
    case unsupportedOperation
    case volumeAlreadyExists
    case volumeNotFound
    case custom
}

/// Whether a failed operation is known to have left remote or local state unchanged.
public enum ChangeState: String, Sendable, Equatable, Hashable, Codable {
    case unchanged
    case unknown
}

/// Structured metadata attached to Cloud Service errors (`MicrosandboxErrorCode.serviceError`).
public struct ServiceErrorDetails: Sendable, Equatable, Codable {
    /// Target Cloud Service slug.
    public let slug: String

    /// Machine-readable reason code (e.g. `"target_unreachable"`, `"outcome_unknown"`).
    public let reason: String

    /// Whether the service state is known to be unchanged or unknown (`"unchanged"` or `"unknown"`).
    public let changeState: String

    /// Optional server-advised retry delay in milliseconds.
    public let retryAfterMs: UInt64?

    /// Optional raw cloud API error code.
    public let rawCode: String?

    /// Optional HTTP status code returned by the Cloud API.
    public let httpStatus: UInt16?

    public init(
        slug: String,
        reason: String,
        changeState: String,
        retryAfterMs: UInt64? = nil,
        rawCode: String? = nil,
        httpStatus: UInt16? = nil
    ) {
        self.slug = slug
        self.reason = reason
        self.changeState = changeState
        self.retryAfterMs = retryAfterMs
        self.rawCode = rawCode
        self.httpStatus = httpStatus
    }

    internal static func decode(metadataJson: String) -> ServiceErrorDetails? {
        try? JSONDecoder().decode(ServiceErrorDetails.self, from: Data(metadataJson.utf8))
    }
}

/// Typed error thrown by all Microsandbox SDK operations.
public struct MicrosandboxError: Error, LocalizedError, Sendable, Equatable, CustomStringConvertible {
    /// Machine-readable error code.
    public let code: MicrosandboxErrorCode

    /// Human-readable diagnostic message.
    public let message: String

    /// Optional associated job identifier.
    public let jobId: String?

    /// Optional structured Cloud Service error metadata (present when `code == .serviceError`).
    public let serviceError: ServiceErrorDetails?

    public init(
        code: MicrosandboxErrorCode,
        message: String,
        jobId: String? = nil,
        serviceError: ServiceErrorDetails? = nil
    ) {
        self.code = code
        self.message = message
        self.jobId = jobId
        self.serviceError = serviceError
    }

    public var errorDescription: String? {
        "[\(code.rawValue)] \(message)"
    }

    public var description: String {
        "MicrosandboxError(\(code.rawValue): \(message))"
    }

    /// Whether the failed operation is known to have left state unchanged or whether the outcome is unknown.
    ///
    /// Fails closed to ``ChangeState/unknown`` for errors that may have occurred after a mutation was sent.
    public var changed: ChangeState {
        if let serviceError {
            return serviceError.changeState == "unchanged" ? .unchanged : .unknown
        }
        switch code {
        case .connectFailed,
             .invalidConfig,
             .networkBuilder,
             .serviceNotFound,
             .serviceAlreadyExists,
             .sandboxNotFound,
             .unsupported,
             .unsupportedOperation:
            return .unchanged
        default:
            return .unknown
        }
    }

    /// Construct a ``MicrosandboxError`` from a raw `msb.v1` JSON-RPC error payload.
    public static func fromRPC(code rawCode: String?, message: String) -> MicrosandboxError {
        let parsed = rawCode.flatMap(MicrosandboxErrorCode.init(rawValue:)) ?? .runtime
        return MicrosandboxError(code: parsed, message: message)
    }

    // MARK: - Typed Factories

    public static func agentClient(_ message: String) -> MicrosandboxError {
        MicrosandboxError(code: .agentClient, message: message)
    }

    public static func bootStart(_ message: String) -> MicrosandboxError {
        MicrosandboxError(code: .bootStart, message: message)
    }

    public static func connectFailed(_ detail: String) -> MicrosandboxError {
        MicrosandboxError(code: .connectFailed, message: detail)
    }

    public static func execFailed(_ message: String) -> MicrosandboxError {
        MicrosandboxError(code: .execFailed, message: message)
    }

    public static func execTimeout(_ message: String) -> MicrosandboxError {
        MicrosandboxError(code: .execTimeout, message: message)
    }

    public static func invalidConfig(_ message: String) -> MicrosandboxError {
        MicrosandboxError(code: .invalidConfig, message: message)
    }

    public static func io(_ message: String) -> MicrosandboxError {
        MicrosandboxError(code: .io, message: message)
    }

    public static func networkBuilder(_ message: String) -> MicrosandboxError {
        MicrosandboxError(code: .networkBuilder, message: message)
    }

    public static func noDefaultCommand(
        _ message: String = "sandbox has no default entrypoint or cmd"
    ) -> MicrosandboxError {
        MicrosandboxError(code: .noDefaultCommand, message: message)
    }

    public static func patchFailed(_ message: String) -> MicrosandboxError {
        MicrosandboxError(code: .patchFailed, message: message)
    }

    public static func `protocol`(_ message: String) -> MicrosandboxError {
        MicrosandboxError(code: .protocol, message: message)
    }

    public static func runtime(_ message: String) -> MicrosandboxError {
        MicrosandboxError(code: .runtime, message: message)
    }

    public static func sandboxAlreadyExists(_ name: String) -> MicrosandboxError {
        MicrosandboxError(code: .sandboxAlreadyExists, message: "sandbox \"\(name)\" already exists")
    }

    public static func sandboxFsOps(_ message: String) -> MicrosandboxError {
        MicrosandboxError(code: .sandboxFsOps, message: message)
    }

    public static func sandboxNotFound(_ name: String) -> MicrosandboxError {
        MicrosandboxError(code: .sandboxNotFound, message: "sandbox \"\(name)\" not found")
    }

    public static func sandboxNotRunning(_ name: String) -> MicrosandboxError {
        MicrosandboxError(code: .sandboxNotRunning, message: "sandbox \"\(name)\" is not running")
    }

    public static func sandboxStillRunning(_ name: String) -> MicrosandboxError {
        MicrosandboxError(code: .sandboxStillRunning, message: "sandbox \"\(name)\" is still running")
    }

    public static func serviceAlreadyExists(_ slug: String) -> MicrosandboxError {
        MicrosandboxError(code: .serviceAlreadyExists, message: "service \"\(slug)\" already exists")
    }

    public static func serviceError(
        _ message: String,
        details: ServiceErrorDetails? = nil
    ) -> MicrosandboxError {
        MicrosandboxError(code: .serviceError, message: message, serviceError: details)
    }

    public static func serviceNotFound(_ slug: String) -> MicrosandboxError {
        MicrosandboxError(code: .serviceNotFound, message: "service \"\(slug)\" not found")
    }

    public static func snapshotAlreadyExists(_ name: String) -> MicrosandboxError {
        MicrosandboxError(code: .snapshotAlreadyExists, message: "snapshot \"\(name)\" already exists")
    }

    public static func snapshotNotFound(_ name: String) -> MicrosandboxError {
        MicrosandboxError(code: .snapshotNotFound, message: "snapshot \"\(name)\" not found")
    }

    public static func stopTimeout(_ message: String) -> MicrosandboxError {
        MicrosandboxError(code: .stopTimeout, message: message)
    }

    public static func unsupported(_ message: String) -> MicrosandboxError {
        MicrosandboxError(code: .unsupported, message: message)
    }

    public static func unsupportedOperation(_ message: String) -> MicrosandboxError {
        MicrosandboxError(code: .unsupportedOperation, message: message)
    }

    public static func volumeAlreadyExists(_ name: String) -> MicrosandboxError {
        MicrosandboxError(code: .volumeAlreadyExists, message: "volume \"\(name)\" already exists")
    }

    public static func volumeNotFound(_ name: String) -> MicrosandboxError {
        MicrosandboxError(code: .volumeNotFound, message: "volume \"\(name)\" not found")
    }

    public static func custom(_ message: String) -> MicrosandboxError {
        MicrosandboxError(code: .custom, message: message)
    }
}

/// Error associated with detached job execution.
public struct JobError: Error, LocalizedError, Sendable, Equatable {
    public let code: String
    public let message: String
    public let jobId: String?

    public init(code: String, message: String, jobId: String? = nil) {
        self.code = code
        self.message = message
        self.jobId = jobId
    }

    public var errorDescription: String? {
        if let jobId {
            return "JobError(\(code), jobId=\(jobId)): \(message)"
        }
        return "JobError(\(code)): \(message)"
    }
}

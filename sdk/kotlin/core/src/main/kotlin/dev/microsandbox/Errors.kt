package dev.microsandbox

/**
 * Typed error codes matching `@microsandbox/wasm` (`errors.ts`) and the
 * `msb.v1` JSON-RPC bridge contract.
 */
enum class MicrosandboxErrorCode(val wireCode: String) {
    AGENT_CLIENT("agentClient"),
    BOOT_START("bootStart"),
    CONNECT_FAILED("connectFailed"),
    EXEC_FAILED("execFailed"),
    EXEC_TIMEOUT("execTimeout"),
    INVALID_CONFIG("invalidConfig"),
    IO("io"),
    NETWORK_BUILDER("networkBuilder"),
    NO_DEFAULT_COMMAND("noDefaultCommand"),
    PATCH_FAILED("patchFailed"),
    PROTOCOL("protocol"),
    RUNTIME("runtime"),
    SANDBOX_ALREADY_EXISTS("sandboxAlreadyExists"),
    SANDBOX_FS_OPS("sandboxFsOps"),
    SANDBOX_NOT_FOUND("sandboxNotFound"),
    SANDBOX_NOT_RUNNING("sandboxNotRunning"),
    SANDBOX_STILL_RUNNING("sandboxStillRunning"),
    SERVICE_ALREADY_EXISTS("serviceAlreadyExists"),
    SERVICE_ERROR("serviceError"),
    SERVICE_NOT_FOUND("serviceNotFound"),
    SNAPSHOT_ALREADY_EXISTS("snapshotAlreadyExists"),
    SNAPSHOT_NOT_FOUND("snapshotNotFound"),
    STOP_TIMEOUT("stopTimeout"),
    UNSUPPORTED("unsupported"),
    UNSUPPORTED_OPERATION("unsupportedOperation"),
    VOLUME_ALREADY_EXISTS("volumeAlreadyExists"),
    VOLUME_NOT_FOUND("volumeNotFound"),
    CUSTOM("custom");

    companion object {
        private val byWire = entries.associateBy { it.wireCode }

        fun fromWire(code: String?): MicrosandboxErrorCode =
            if (code == null) RUNTIME else byWire[code] ?: CUSTOM
    }
}

/**
 * Whether a failed operation is known to have left remote/host state unchanged.
 *
 * Defaults to [UNKNOWN] (fail-closed) on [MicrosandboxException] and is overridden to
 * [UNCHANGED] when the failure guarantees no mutation occurred.
 */
enum class ChangeState(val wireValue: String) {
    UNCHANGED("unchanged"),
    UNKNOWN("unknown");
}

/** Base exception for all Microsandbox SDK failures. */
open class MicrosandboxException(
    val code: MicrosandboxErrorCode,
    override val message: String,
    cause: Throwable? = null,
) : RuntimeException(message, cause) {
    open val changed: ChangeState
        get() = ChangeState.UNKNOWN
    companion object {
        /** Map a wire error `{ code, message }` from `msb.v1` to the matching typed subclass. */
        fun fromWire(wireCode: String?, message: String, cause: Throwable? = null): MicrosandboxException {
            return when (val code = MicrosandboxErrorCode.fromWire(wireCode)) {
                MicrosandboxErrorCode.AGENT_CLIENT -> AgentClientException(message, cause)
                MicrosandboxErrorCode.BOOT_START -> BootStartException(message, cause)
                MicrosandboxErrorCode.CONNECT_FAILED -> ConnectionFailedException(message, cause)
                MicrosandboxErrorCode.EXEC_FAILED -> ExecFailedException(message, cause)
                MicrosandboxErrorCode.EXEC_TIMEOUT -> ExecTimeoutException(message, cause)
                MicrosandboxErrorCode.INVALID_CONFIG -> InvalidConfigException(message, cause)
                MicrosandboxErrorCode.IO -> SandboxIoException(message, cause)
                MicrosandboxErrorCode.NETWORK_BUILDER -> NetworkBuilderException(message, cause)
                MicrosandboxErrorCode.NO_DEFAULT_COMMAND -> NoDefaultCommandException(message, cause)
                MicrosandboxErrorCode.PATCH_FAILED -> PatchFailedException(message, cause)
                MicrosandboxErrorCode.PROTOCOL -> ProtocolException(message, cause)
                MicrosandboxErrorCode.RUNTIME -> SandboxRuntimeException(message, cause)
                MicrosandboxErrorCode.SANDBOX_ALREADY_EXISTS -> SandboxAlreadyExistsException.raw(message, cause)
                MicrosandboxErrorCode.SANDBOX_FS_OPS -> SandboxFsOpsException(message, cause)
                MicrosandboxErrorCode.SANDBOX_NOT_FOUND -> SandboxNotFoundException.raw(message, cause)
                MicrosandboxErrorCode.SANDBOX_NOT_RUNNING -> SandboxNotRunningException.raw(message, cause)
                MicrosandboxErrorCode.SANDBOX_STILL_RUNNING -> SandboxStillRunningException(message, cause)
                MicrosandboxErrorCode.SERVICE_ALREADY_EXISTS -> ServiceAlreadyExistsException.raw(message, cause)
                MicrosandboxErrorCode.SERVICE_ERROR -> ServiceException.raw(message, cause)
                MicrosandboxErrorCode.SERVICE_NOT_FOUND -> ServiceNotFoundException.raw(message, cause)
                MicrosandboxErrorCode.SNAPSHOT_ALREADY_EXISTS -> SnapshotAlreadyExistsException.raw(message, cause)
                MicrosandboxErrorCode.SNAPSHOT_NOT_FOUND -> SnapshotNotFoundException.raw(message, cause)
                MicrosandboxErrorCode.STOP_TIMEOUT -> StopTimeoutException(message, cause)
                MicrosandboxErrorCode.UNSUPPORTED -> UnsupportedException(message, cause)
                MicrosandboxErrorCode.UNSUPPORTED_OPERATION -> UnsupportedOperationMicrosandboxException(message, cause)
                MicrosandboxErrorCode.VOLUME_ALREADY_EXISTS -> VolumeAlreadyExistsException.raw(message, cause)
                MicrosandboxErrorCode.VOLUME_NOT_FOUND -> VolumeNotFoundException.raw(message, cause)
                MicrosandboxErrorCode.CUSTOM -> MicrosandboxException(code, message, cause)
            }
        }
    }
}

class AgentClientException(message: String, cause: Throwable? = null) :
    MicrosandboxException(MicrosandboxErrorCode.AGENT_CLIENT, message, cause)

class BootStartException(message: String, cause: Throwable? = null) :
    MicrosandboxException(MicrosandboxErrorCode.BOOT_START, message, cause)

class ConnectionFailedException(message: String, cause: Throwable? = null) :
    MicrosandboxException(MicrosandboxErrorCode.CONNECT_FAILED, message, cause) {
    override val changed: ChangeState = ChangeState.UNCHANGED
}

class ExecFailedException(message: String, cause: Throwable? = null) :
    MicrosandboxException(MicrosandboxErrorCode.EXEC_FAILED, message, cause)

class ExecTimeoutException(message: String, cause: Throwable? = null) :
    MicrosandboxException(MicrosandboxErrorCode.EXEC_TIMEOUT, message, cause)

class InvalidConfigException(message: String, cause: Throwable? = null) :
    MicrosandboxException(MicrosandboxErrorCode.INVALID_CONFIG, message, cause) {
    override val changed: ChangeState = ChangeState.UNCHANGED
}

class SandboxIoException(message: String, cause: Throwable? = null) :
    MicrosandboxException(MicrosandboxErrorCode.IO, message, cause)

class NetworkBuilderException(message: String, cause: Throwable? = null) :
    MicrosandboxException(MicrosandboxErrorCode.NETWORK_BUILDER, message, cause) {
    override val changed: ChangeState = ChangeState.UNCHANGED
}

class NoDefaultCommandException(
    message: String = "sandbox has no default entrypoint or cmd",
    cause: Throwable? = null,
) : MicrosandboxException(MicrosandboxErrorCode.NO_DEFAULT_COMMAND, message, cause)

class PatchFailedException(message: String, cause: Throwable? = null) :
    MicrosandboxException(MicrosandboxErrorCode.PATCH_FAILED, message, cause)

class ProtocolException(message: String, cause: Throwable? = null) :
    MicrosandboxException(MicrosandboxErrorCode.PROTOCOL, message, cause)

class SandboxRuntimeException(message: String, cause: Throwable? = null) :
    MicrosandboxException(MicrosandboxErrorCode.RUNTIME, message, cause)

class SandboxAlreadyExistsException private constructor(
    message: String,
    cause: Throwable?,
    @Suppress("UNUSED_PARAMETER") rawTag: Boolean,
) : MicrosandboxException(MicrosandboxErrorCode.SANDBOX_ALREADY_EXISTS, message, cause) {
    constructor(name: String, cause: Throwable? = null) : this(
        "sandbox \"$name\" already exists",
        cause,
        rawTag = true,
    )

    companion object {
        internal fun raw(message: String, cause: Throwable? = null) =
            SandboxAlreadyExistsException(message, cause, rawTag = true)
    }
}

class SandboxFsOpsException(message: String, cause: Throwable? = null) :
    MicrosandboxException(MicrosandboxErrorCode.SANDBOX_FS_OPS, message, cause)

class SandboxNotFoundException private constructor(
    message: String,
    cause: Throwable?,
    @Suppress("UNUSED_PARAMETER") rawTag: Boolean,
) : MicrosandboxException(MicrosandboxErrorCode.SANDBOX_NOT_FOUND, message, cause) {
    override val changed: ChangeState = ChangeState.UNCHANGED

    constructor(name: String, cause: Throwable? = null) : this(
        "sandbox \"$name\" not found",
        cause,
        rawTag = true,
    )

    companion object {
        internal fun raw(message: String, cause: Throwable? = null) =
            SandboxNotFoundException(message, cause, rawTag = true)
    }
}

class SandboxNotRunningException private constructor(
    message: String,
    cause: Throwable?,
    @Suppress("UNUSED_PARAMETER") rawTag: Boolean,
) : MicrosandboxException(MicrosandboxErrorCode.SANDBOX_NOT_RUNNING, message, cause) {
    constructor(name: String, cause: Throwable? = null) : this(
        "sandbox \"$name\" is not running",
        cause,
        rawTag = true,
    )

    companion object {
        internal fun raw(message: String, cause: Throwable? = null) =
            SandboxNotRunningException(message, cause, rawTag = true)
    }
}

class SandboxStillRunningException(message: String, cause: Throwable? = null) :
    MicrosandboxException(MicrosandboxErrorCode.SANDBOX_STILL_RUNNING, message, cause)

class ServiceAlreadyExistsException private constructor(
    message: String,
    cause: Throwable?,
    @Suppress("UNUSED_PARAMETER") rawTag: Boolean,
) : MicrosandboxException(MicrosandboxErrorCode.SERVICE_ALREADY_EXISTS, message, cause) {
    override val changed: ChangeState = ChangeState.UNCHANGED

    constructor(slug: String, cause: Throwable? = null) : this(
        "service \"$slug\" already exists",
        cause,
        rawTag = true,
    )

    companion object {
        internal fun raw(message: String, cause: Throwable? = null) =
            ServiceAlreadyExistsException(message, cause, rawTag = true)
    }
}

class ServiceNotFoundException private constructor(
    message: String,
    cause: Throwable?,
    @Suppress("UNUSED_PARAMETER") rawTag: Boolean,
) : MicrosandboxException(MicrosandboxErrorCode.SERVICE_NOT_FOUND, message, cause) {
    override val changed: ChangeState = ChangeState.UNCHANGED

    constructor(slug: String, cause: Throwable? = null) : this(
        "service \"$slug\" not found",
        cause,
        rawTag = true,
    )

    companion object {
        internal fun raw(message: String, cause: Throwable? = null) =
            ServiceNotFoundException(message, cause, rawTag = true)
    }
}

/** Structured Cloud Service mutation failure with change-state and retry metadata. */
class ServiceException(
    val slug: String,
    val reason: String,
    val changeState: String,
    override val message: String,
    val retryAfterMs: Long? = null,
    val rawCode: String? = null,
    val httpStatus: Int? = null,
    cause: Throwable? = null,
) : MicrosandboxException(MicrosandboxErrorCode.SERVICE_ERROR, message, cause) {
    override val changed: ChangeState
        get() = if (changeState == "unchanged") ChangeState.UNCHANGED else ChangeState.UNKNOWN
    companion object {
        internal fun fromNative(
            metadataJson: String,
            detail: String,
            cause: Throwable? = null,
        ): ServiceException {
            val meta = runCatching { JsonCodec.parseObject(metadataJson) }.getOrNull()
            return ServiceException(
                slug = meta?.string("slug") ?: "",
                reason = meta?.string("reason") ?: "other",
                changeState = meta?.string("changeState") ?: "unknown",
                message = detail,
                retryAfterMs = meta?.long("retryAfterMs"),
                rawCode = meta?.string("rawCode"),
                httpStatus = meta?.int("httpStatus"),
                cause = cause,
            )
        }

        internal fun raw(message: String, cause: Throwable? = null): ServiceException =
            ServiceException(
                slug = "",
                reason = "other",
                changeState = "unknown",
                message = message,
                cause = cause,
            )
    }
}

class SnapshotAlreadyExistsException private constructor(
    message: String,
    cause: Throwable?,
    @Suppress("UNUSED_PARAMETER") rawTag: Boolean,
) : MicrosandboxException(MicrosandboxErrorCode.SNAPSHOT_ALREADY_EXISTS, message, cause) {
    constructor(name: String, cause: Throwable? = null) : this(
        "snapshot \"$name\" already exists",
        cause,
        rawTag = true,
    )

    companion object {
        internal fun raw(message: String, cause: Throwable? = null) =
            SnapshotAlreadyExistsException(message, cause, rawTag = true)
    }
}

class SnapshotNotFoundException private constructor(
    message: String,
    cause: Throwable?,
    @Suppress("UNUSED_PARAMETER") rawTag: Boolean,
) : MicrosandboxException(MicrosandboxErrorCode.SNAPSHOT_NOT_FOUND, message, cause) {
    constructor(name: String, cause: Throwable? = null) : this(
        "snapshot \"$name\" not found",
        cause,
        rawTag = true,
    )

    companion object {
        internal fun raw(message: String, cause: Throwable? = null) =
            SnapshotNotFoundException(message, cause, rawTag = true)
    }
}

class StopTimeoutException(message: String, cause: Throwable? = null) :
    MicrosandboxException(MicrosandboxErrorCode.STOP_TIMEOUT, message, cause)

class UnsupportedException(message: String, cause: Throwable? = null) :
    MicrosandboxException(MicrosandboxErrorCode.UNSUPPORTED, message, cause) {
    override val changed: ChangeState = ChangeState.UNCHANGED
}

class UnsupportedOperationMicrosandboxException(message: String, cause: Throwable? = null) :
    MicrosandboxException(MicrosandboxErrorCode.UNSUPPORTED_OPERATION, message, cause) {
    override val changed: ChangeState = ChangeState.UNCHANGED
}

class VolumeAlreadyExistsException private constructor(
    message: String,
    cause: Throwable?,
    @Suppress("UNUSED_PARAMETER") rawTag: Boolean,
) : MicrosandboxException(MicrosandboxErrorCode.VOLUME_ALREADY_EXISTS, message, cause) {
    constructor(name: String, cause: Throwable? = null) : this(
        "volume \"$name\" already exists",
        cause,
        rawTag = true,
    )

    companion object {
        internal fun raw(message: String, cause: Throwable? = null) =
            VolumeAlreadyExistsException(message, cause, rawTag = true)
    }
}

class VolumeNotFoundException private constructor(
    message: String,
    cause: Throwable?,
    @Suppress("UNUSED_PARAMETER") rawTag: Boolean,
) : MicrosandboxException(MicrosandboxErrorCode.VOLUME_NOT_FOUND, message, cause) {
    constructor(name: String, cause: Throwable? = null) : this(
        "volume \"$name\" not found",
        cause,
        rawTag = true,
    )

    companion object {
        internal fun raw(message: String, cause: Throwable? = null) =
            VolumeNotFoundException(message, cause, rawTag = true)
    }
}

/** Exception raised for detached job execution failures. */
class JobException(
    val jobErrorCode: String,
    override val message: String,
    val jobId: String? = null,
    cause: Throwable? = null,
) : RuntimeException(message, cause)

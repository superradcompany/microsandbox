package dev.microsandbox

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.nio.charset.StandardCharsets

/** Filesystem entry kind reported by [SandboxFsOps.list] and [SandboxFsOps.stat]. */
enum class FsEntryKind(val wireValue: String) {
    FILE("file"),
    DIRECTORY("directory"),
    SYMLINK("symlink"),
    OTHER("other");

    companion object {
        fun fromWire(kind: String?): FsEntryKind = when (kind) {
            "file" -> FILE
            "dir", "directory" -> DIRECTORY
            "symlink" -> SYMLINK
            else -> OTHER
        }
    }
}

/** Directory listing entry returned by [SandboxFsOps.list]. */
data class FsEntry(
    val path: String,
    val kind: FsEntryKind,
    val size: Long,
    val mode: Int,
    val modifiedIso: String? = null,
) {
    companion object {
        fun fromJson(obj: JsonObject): FsEntry = FsEntry(
            path = obj.requireString("path"),
            kind = FsEntryKind.fromWire(obj.string("kind")),
            size = obj.long("size") ?: 0L,
            mode = obj.int("mode") ?: 0,
            modifiedIso = obj.string("modified"),
        )
    }
}

/** File metadata returned by [SandboxFsOps.stat]. */
data class FsMetadata(
    val kind: FsEntryKind,
    val size: Long,
    val mode: Int,
    val readonly: Boolean,
    val modifiedIso: String? = null,
    val createdIso: String? = null,
) {
    companion object {
        fun fromJson(obj: JsonObject): FsMetadata = FsMetadata(
            kind = FsEntryKind.fromWire(obj.string("kind")),
            size = obj.long("size") ?: 0L,
            mode = obj.int("mode") ?: 0,
            readonly = obj.bool("readonly") ?: ((obj.int("mode") ?: 0) and 0b010010010 == 0),
            modifiedIso = obj.string("modified"),
            createdIso = obj.string("created"),
        )
    }
}

/**
 * Guest filesystem operations matching `microsandbox`'s `SandboxFsOps`,
 * including host file transfer helpers (`copyFromHost`, `copyToHost`).
 */
class SandboxFsOps internal constructor(
    private val sandboxId: String,
    private val engine: SandboxEngine,
    internal val handleLease: SandboxHandleLease? = null,
) {
    suspend fun read(path: String): ByteArray = engine.fsRead(sandboxId, path)

    suspend fun readToString(path: String): String =
        String(read(path), StandardCharsets.UTF_8)

    suspend fun write(path: String, data: ByteArray) {
        engine.fsWrite(sandboxId, path, data)
    }

    suspend fun write(path: String, text: String) {
        engine.fsWrite(sandboxId, path, text.toByteArray(StandardCharsets.UTF_8))
    }

    suspend fun list(path: String): List<FsEntry> = engine.fsList(sandboxId, path)

    suspend fun mkdir(path: String) {
        engine.fsMkdir(sandboxId, path)
    }

    suspend fun removeDir(path: String) {
        engine.fsRemoveDir(sandboxId, path)
    }

    suspend fun remove(path: String) {
        engine.fsRemove(sandboxId, path)
    }

    suspend fun copy(from: String, to: String) {
        engine.fsCopy(sandboxId, from, to)
    }

    suspend fun rename(from: String, to: String) {
        engine.fsRename(sandboxId, from, to)
    }

    suspend fun stat(path: String): FsMetadata = engine.fsStat(sandboxId, path)

    suspend fun exists(path: String): Boolean = engine.fsExists(sandboxId, path)

    /** Copy a local host [File] into the guest at [guestPath]. */
    suspend fun copyFromHost(hostFile: File, guestPath: String) {
        val resolved = resolveHostFile(hostFile)
        val bytes = withContext(Dispatchers.IO) {
            if (!resolved.exists()) {
                throw SandboxIoException("host file does not exist: ${resolved.path}")
            }
            if (!resolved.isFile) {
                throw SandboxIoException("host path is not a regular file: ${resolved.path}")
            }
            resolved.readBytes()
        }
        write(guestPath, bytes)
    }

    /** Copy a local host file at [hostPath] into the guest at [guestPath]. */
    suspend fun copyFromHost(hostPath: String, guestPath: String) {
        copyFromHost(resolveHostFile(File(hostPath)), guestPath)
    }

    /** Copy a guest file at [guestPath] to a local host [File] (creating parent directories). */
    suspend fun copyToHost(guestPath: String, hostFile: File) {
        val resolved = resolveHostFile(hostFile)
        val bytes = read(guestPath)
        withContext(Dispatchers.IO) {
            resolved.parentFile?.mkdirs()
            resolved.writeBytes(bytes)
        }
    }

    /** Copy a guest file at [guestPath] to a local host path [hostPath]. */
    suspend fun copyToHost(guestPath: String, hostPath: String) {
        copyToHost(guestPath, resolveHostFile(File(hostPath)))
    }

    private fun resolveHostFile(file: File): File =
        if (file.isAbsolute) file else file.absoluteFile
}

package dev.microsandbox.android

import android.content.res.AssetFileDescriptor
import android.content.res.AssetManager
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.io.RandomAccessFile
import java.nio.file.Files

/**
 * `WebViewClient` serving bundled `@microsandbox/unkernel` runtime assets and
 * local `.erofs` images under `https://msb.local/` with:
 * - Cross-origin isolation headers (`COOP`, `COEP`, `CORP`) so Chromium WebView
 *   enables `crossOriginIsolated`, `SharedArrayBuffer`, and multi-vCPU workers.
 * - Full HTTP `Range` (`206 Partial Content` / `Accept-Ranges: bytes` / `416`)
 *   support required for on-demand `.erofs` block reads.
 * - Strict path containment rejecting traversal (`..`) and symlink escapes.
 */
class MsbAssetRequestHandler(
    private val assets: AssetManager,
    private val assetPrefix: String = "msb-runtime",
    private val imagesDir: File? = null,
    private val originHost: String = DEFAULT_ORIGIN_HOST,
) : WebViewClient() {
    private val canonicalImagesRoot: File? = imagesDir?.apply { mkdirs() }?.canonicalFile

    override fun shouldInterceptRequest(
        view: WebView,
        request: WebResourceRequest,
    ): WebResourceResponse? {
        val uri = request.url
        if (uri.scheme != "https" || uri.host != originHost) {
            return super.shouldInterceptRequest(view, request)
        }

        val rawPath = (uri.path ?: "/").let { if (it.isEmpty() || it == "/") "/index.html" else it }
        val segments = rawPath.split('/').filter { it.isNotEmpty() }
        if (segments.any { !isSafeSegment(it) }) {
            return plainError(400, "Bad Request")
        }

        val rangeHeader = request.requestHeaders?.entries
            ?.firstOrNull { it.key.equals("Range", ignoreCase = true) }
            ?.value
        val isHead = request.method.equals("HEAD", ignoreCase = true)

        // 1. Check local images directory for `/images/...` (or direct match).
        val localFile = resolveLocalImageFile(segments)
        if (localFile != null) {
            return serveLocalFile(localFile, rangeHeader, isHead)
        }

        // 2. Serve bundled APK assets under `assetPrefix`.
        val assetPath = if (assetPrefix.isEmpty()) {
            segments.joinToString("/")
        } else {
            "$assetPrefix/${segments.joinToString("/")}"
        }
        return serveAsset(assetPath, rangeHeader, isHead)
    }

    private fun resolveLocalImageFile(segments: List<String>): File? {
        val root = canonicalImagesRoot ?: return null
        val relative = if (segments.firstOrNull() == "images" && segments.size > 1) {
            segments.drop(1)
        } else {
            segments
        }

        val rootPath = root.path
        val rootPrefix = if (rootPath.endsWith(File.separator)) rootPath else "$rootPath${File.separator}"
        var current = root
        for (segment in relative) {
            if (!isSafeSegment(segment)) return null
            val next = File(current, segment)
            if (Files.isSymbolicLink(next.toPath())) return null
            current = next
        }
        if (!current.exists() || !current.isFile || Files.isSymbolicLink(current.toPath())) {
            return null
        }
        val canonical = current.canonicalFile.path
        if (canonical != rootPath && !canonical.startsWith(rootPrefix)) {
            return null
        }
        return current
    }

    private fun serveLocalFile(file: File, rangeHeader: String?, isHead: Boolean): WebResourceResponse {
        val total = file.length()
        val mime = mimeType(file.name.substringAfterLast('.', "").lowercase())

        if (rangeHeader != null) {
            val range = parseByteRange(rangeHeader, total)
                ?: return rangeNotSatisfiable(total)
            val length = range.last - range.first + 1L
            val headers = baseHeaders(
                "Content-Length" to length.toString(),
                "Content-Range" to "bytes ${range.first}-${range.last}/$total",
            )
            if (isHead) {
                return WebResourceResponse(mime, null, 206, "Partial Content", headers, emptyStream())
            }
            val raf = RandomAccessFile(file, "r")
            raf.seek(range.first)
            return WebResourceResponse(
                mime,
                null,
                206,
                "Partial Content",
                headers,
                BoundedRandomAccessInputStream(raf, length),
            )
        }

        val headers = baseHeaders("Content-Length" to total.toString())
        val stream: InputStream = if (isHead) emptyStream() else FileInputStream(file)
        return WebResourceResponse(mime, encodingForMime(mime), 200, "OK", headers, stream)
    }

    private fun serveAsset(assetPath: String, rangeHeader: String?, isHead: Boolean): WebResourceResponse {
        val mime = mimeType(assetPath.substringAfterLast('.', "").lowercase())

        // Fast path for uncompressed assets (e.g. `.erofs`, `.wasm` via androidResources.noCompress).
        val afd: AssetFileDescriptor? = runCatching { assets.openFd(assetPath) }.getOrNull()
        if (afd != null) {
            val total = afd.length
            if (rangeHeader != null) {
                val range = parseByteRange(rangeHeader, total)
                if (range == null) {
                    runCatching { afd.close() }
                    return rangeNotSatisfiable(total)
                }
                val length = range.last - range.first + 1L
                val headers = baseHeaders(
                    "Content-Length" to length.toString(),
                    "Content-Range" to "bytes ${range.first}-${range.last}/$total",
                )
                if (isHead) {
                    runCatching { afd.close() }
                    return WebResourceResponse(mime, null, 206, "Partial Content", headers, emptyStream())
                }
                val fis = afd.createInputStream()
                fis.channel.position(afd.startOffset + range.first)
                return WebResourceResponse(
                    mime,
                    null,
                    206,
                    "Partial Content",
                    headers,
                    BoundedInputStream(fis, length) { runCatching { afd.close() } },
                )
            }

            val headers = baseHeaders("Content-Length" to total.toString())
            if (isHead) {
                runCatching { afd.close() }
                return WebResourceResponse(mime, encodingForMime(mime), 200, "OK", headers, emptyStream())
            }
            val fis = afd.createInputStream()
            return WebResourceResponse(
                mime,
                encodingForMime(mime),
                200,
                "OK",
                headers,
                BoundedInputStream(fis, total) { runCatching { afd.close() } },
            )
        }

        // Fallback for compressed APK assets.
        val rawStream = runCatching { assets.open(assetPath) }.getOrNull()
            ?: return plainError(404, "Not Found")

        if (rangeHeader != null || isHead) {
            val bytes = rawStream.use { it.readBytes() }
            val total = bytes.size.toLong()
            if (rangeHeader != null) {
                val range = parseByteRange(rangeHeader, total)
                    ?: return rangeNotSatisfiable(total)
                val start = range.first.toInt()
                val length = (range.last - range.first + 1L).toInt()
                val headers = baseHeaders(
                    "Content-Length" to length.toString(),
                    "Content-Range" to "bytes ${range.first}-${range.last}/$total",
                )
                val body = if (isHead) emptyStream() else ByteArrayInputStream(bytes, start, length)
                return WebResourceResponse(mime, null, 206, "Partial Content", headers, body)
            }
            val headers = baseHeaders("Content-Length" to total.toString())
            return WebResourceResponse(mime, encodingForMime(mime), 200, "OK", headers, emptyStream())
        }

        return WebResourceResponse(mime, encodingForMime(mime), 200, "OK", baseHeaders(), rawStream)
    }

    private fun baseHeaders(vararg extra: Pair<String, String>): Map<String, String> {
        val map = LinkedHashMap<String, String>(6 + extra.size)
        map["Cross-Origin-Opener-Policy"] = "same-origin"
        map["Cross-Origin-Embedder-Policy"] = "require-corp"
        map["Cross-Origin-Resource-Policy"] = "cross-origin"
        map["Accept-Ranges"] = "bytes"
        map["Cache-Control"] = "no-cache"
        for ((k, v) in extra) map[k] = v
        return map
    }

    private fun plainError(status: Int, reason: String): WebResourceResponse =
        WebResourceResponse(
            "text/plain",
            "UTF-8",
            status,
            reason,
            baseHeaders(),
            emptyStream(),
        )

    private fun rangeNotSatisfiable(total: Long): WebResourceResponse =
        WebResourceResponse(
            "text/plain",
            "UTF-8",
            416,
            "Range Not Satisfiable",
            baseHeaders("Content-Range" to "bytes */$total"),
            emptyStream(),
        )

    private fun emptyStream(): InputStream = ByteArrayInputStream(ByteArray(0))

    private fun isSafeSegment(segment: String): Boolean =
        segment.isNotEmpty() &&
            segment != "." &&
            segment != ".." &&
            !segment.contains('/') &&
            !segment.contains('\\') &&
            !segment.contains('\u0000')

    private fun encodingForMime(mime: String): String? =
        if (mime.startsWith("text/") || mime == "application/javascript" || mime == "application/json") {
            "UTF-8"
        } else {
            null
        }

    private fun mimeType(ext: String): String = when (ext) {
        "html", "htm" -> "text/html"
        "js", "mjs" -> "application/javascript"
        "wasm" -> "application/wasm"
        "json" -> "application/json"
        "css" -> "text/css"
        "erofs", "img", "bin" -> "application/octet-stream"
        else -> "application/octet-stream"
    }

    private class BoundedRandomAccessInputStream(
        private val raf: RandomAccessFile,
        private var remaining: Long,
    ) : InputStream() {
        override fun read(): Int {
            if (remaining <= 0L) return -1
            val b = raf.read()
            if (b >= 0) remaining--
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (remaining <= 0L) return -1
            val toRead = minOf(len.toLong(), remaining).toInt()
            val n = raf.read(b, off, toRead)
            if (n > 0) remaining -= n
            return n
        }

        override fun close() {
            raf.close()
        }
    }

    private class BoundedInputStream(
        private val inner: InputStream,
        private var remaining: Long,
        private val onClose: () -> Unit,
    ) : InputStream() {
        override fun read(): Int {
            if (remaining <= 0L) return -1
            val b = inner.read()
            if (b >= 0) remaining--
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (remaining <= 0L) return -1
            val toRead = minOf(len.toLong(), remaining).toInt()
            val n = inner.read(b, off, toRead)
            if (n > 0) remaining -= n
            return n
        }

        override fun close() {
            try {
                inner.close()
            } finally {
                onClose()
            }
        }
    }

    companion object {
        const val DEFAULT_ORIGIN_HOST: String = "msb.local"
        const val DEFAULT_ORIGIN_URL: String = "https://msb.local/"

        /** Parse a single HTTP `Range: bytes=...` header against [totalSize]. */
        internal fun parseByteRange(header: String, totalSize: Long): LongRange? {
            if (totalSize <= 0L) return null
            val trimmed = header.trim()
            if (!trimmed.startsWith("bytes=", ignoreCase = true)) return null
            val spec = trimmed.substring(6).substringBefore(',').trim()
            val dash = spec.indexOf('-')
            if (dash < 0) return null

            val startPart = spec.substring(0, dash).trim()
            val endPart = spec.substring(dash + 1).trim()

            return if (startPart.isEmpty()) {
                val suffix = endPart.toLongOrNull() ?: return null
                if (suffix <= 0L) return null
                val start = (totalSize - suffix).coerceAtLeast(0L)
                start..(totalSize - 1L)
            } else {
                val start = startPart.toLongOrNull() ?: return null
                if (start < 0L || start >= totalSize) return null
                val end = if (endPart.isEmpty()) {
                    totalSize - 1L
                } else {
                    val parsedEnd = endPart.toLongOrNull() ?: return null
                    if (parsedEnd < start) return null
                    parsedEnd.coerceAtMost(totalSize - 1L)
                }
                start..end
            }
        }
    }
}

package dev.microsandbox.mobile

import android.content.res.AssetManager
import android.os.Handler
import android.os.Looper
import android.util.Base64
import android.webkit.JavascriptInterface
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.File
import java.io.RandomAccessFile
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

/**
 * Minimal Android `WebView` `@JavascriptInterface` host for
 * `@microsandbox/unkernel-runtime`'s `NativeBridgeClient`.
 *
 * Register on your WebView:
 * ```kotlin
 * val bridge = MsbWebViewBridge(webView, File(context.filesDir, "msb-workspace"))
 * webView.addJavascriptInterface(bridge, "MsbBridge")
 * ```
 */
class MsbWebViewBridge(
    private val webView: WebView,
    shareRootDir: File,
) {
    private val shareRoot: File = shareRootDir.apply { mkdirs() }.canonicalFile
    private val mainHandler = Handler(Looper.getMainLooper())
    private val ioPool = Executors.newCachedThreadPool()
    private val nextId = AtomicInteger(1)
    private val sockets = ConcurrentHashMap<Int, Socket>()
    private val files = ConcurrentHashMap<Int, RandomAccessFile>()

    @JavascriptInterface
    fun postMessage(rawJson: String) {
        ioPool.execute {
            val req = JSONObject(rawJson)
            val id = req.getInt("id")
            val method = req.getString("method")
            val params = req.optJSONObject("params") ?: JSONObject()
            try {
                handle(id, method, params)
            } catch (e: Exception) {
                replyError(id, e.message ?: e.javaClass.simpleName)
            }
        }
    }

    private fun handle(id: Int, method: String, params: JSONObject) {
        when (method) {
            "net.lookup" -> {
                val host = params.getString("host")
                val addrs = InetAddress.getAllByName(host)
                    .filterIsInstance<Inet4Address>()
                    .mapNotNull { it.hostAddress }
                reply(id, JSONObject().put("addresses", JSONArray(addrs)))
            }

            "net.connect" -> {
                val host = params.getString("host")
                val port = params.getInt("port")
                val connId = nextId.getAndIncrement()
                val sock = Socket()
                sock.connect(InetSocketAddress(host, port), 15_000)
                sockets[connId] = sock
                reply(id, JSONObject().put("connId", connId))

                ioPool.execute {
                    val buf = ByteArray(65536)
                    try {
                        val input = sock.getInputStream()
                        while (true) {
                            val n = input.read(buf)
                            if (n < 0) break
                            val b64 = Base64.encodeToString(buf, 0, n, Base64.NO_WRAP)
                            emit("net.data", JSONObject().put("connId", connId).put("data", b64))
                        }
                        emit("net.end", JSONObject().put("connId", connId))
                    } catch (e: Exception) {
                        emit(
                            "net.close",
                            JSONObject().put("connId", connId).put("error", e.message ?: "socket error"),
                        )
                    } finally {
                        sockets.remove(connId)?.let { runCatching { it.close() } }
                        emit("net.close", JSONObject().put("connId", connId))
                    }
                }
            }

            "net.write" -> {
                val connId = params.getInt("connId")
                val data = Base64.decode(params.getString("data"), Base64.DEFAULT)
                val sock = sockets[connId] ?: error("unknown connection $connId")
                sock.getOutputStream().write(data)
                reply(id, JSONObject())
                emit("net.drain", JSONObject().put("connId", connId))
            }

            "net.end", "net.destroy" -> {
                val connId = params.getInt("connId")
                sockets.remove(connId)?.let { runCatching { it.close() } }
                reply(id, JSONObject())
            }

            "fs.stat" -> {
                val target = containedFile(params.optJSONArray("parts"))
                if (!target.exists()) error("ENOENT: ${target.name}")
                reply(id, statJson(target))
            }

            "fs.readdir" -> {
                val target = containedFile(params.optJSONArray("parts"))
                val entries = JSONArray()
                target.listFiles()?.forEach { child ->
                    entries.put(JSONObject().put("name", child.name).put("stat", statJson(child)))
                }
                reply(id, JSONObject().put("entries", entries))
            }

            "fs.open" -> {
                val target = containedFile(params.optJSONArray("parts"))
                val opts = params.optJSONObject("opts") ?: JSONObject()
                val write = opts.optBoolean("write", false)
                val create = opts.optBoolean("create", false)
                val truncate = opts.optBoolean("truncate", false)
                if (create && !target.exists()) target.createNewFile()
                val raf = RandomAccessFile(target, if (write) "rw" else "r")
                if (truncate && write) raf.setLength(0)
                val handleId = nextId.getAndIncrement()
                files[handleId] = raf
                reply(id, JSONObject().put("handleId", handleId))
            }

            "fs.read" -> {
                val raf = files[params.getInt("handleId")] ?: error("unknown handle")
                val offset = params.optLong("offset", 0L)
                val len = params.optInt("length", 0)
                val buf = ByteArray(len)
                raf.seek(offset)
                val n = raf.read(buf).coerceAtLeast(0)
                val b64 = Base64.encodeToString(buf, 0, n, Base64.NO_WRAP)
                reply(id, JSONObject().put("data", b64))
            }

            "fs.write" -> {
                val raf = files[params.getInt("handleId")] ?: error("unknown handle")
                val offset = params.optLong("offset", 0L)
                val data = Base64.decode(params.getString("data"), Base64.DEFAULT)
                raf.seek(offset)
                raf.write(data)
                reply(id, JSONObject().put("written", data.size))
            }

            "fs.close" -> {
                files.remove(params.getInt("handleId"))?.let { runCatching { it.close() } }
                reply(id, JSONObject())
            }

            "fs.mkdir" -> {
                val target = containedFile(params.optJSONArray("parts"))
                if (!target.mkdir()) error("mkdir failed")
                reply(id, JSONObject())
            }

            "fs.unlink" -> {
                val target = containedFile(params.optJSONArray("parts"))
                if (!target.delete()) error("unlink failed")
                reply(id, JSONObject())
            }

            "fs.rename" -> {
                val from = containedFile(params.optJSONArray("from"))
                val to = containedFile(params.optJSONArray("to"))
                if (!from.renameTo(to)) error("rename failed")
                reply(id, JSONObject())
            }

            else -> replyError(id, "unsupported bridge method: $method")
        }
    }

    private fun containedFile(parts: JSONArray?): File {
        var cur = shareRoot
        if (parts != null) {
            for (i in 0 until parts.length()) {
                val part = parts.getString(i)
                require(part.isNotEmpty() && part != "." && part != ".." && !part.contains('/') && !part.contains('\u0000')) {
                    "invalid path component: $part"
                }
                cur = File(cur, part)
            }
        }
        val parentCanonical = cur.parentFile?.canonicalFile ?: shareRoot
        val rootPath = shareRoot.path
        require(
            cur.canonicalPath == rootPath ||
                parentCanonical.path == rootPath ||
                parentCanonical.path.startsWith("$rootPath${File.separator}"),
        ) {
            "path escapes share root"
        }
        return cur
    }

    private fun statJson(file: File): JSONObject =
        JSONObject()
            .put("kind", if (file.isDirectory) "dir" else "file")
            .put("mode", if (file.isDirectory) 493 else 420) // 0755 / 0644
            .put("size", if (file.isFile) file.length() else 0L)
            .put("mtimeMs", file.lastModified())
            .put("ino", file.canonicalPath.hashCode().toLong() and 0x7fff_ffffL)

    private fun reply(id: Int, result: JSONObject) =
        sendToWeb(JSONObject().put("id", id).put("result", result))

    private fun replyError(id: Int, message: String) =
        sendToWeb(JSONObject().put("id", id).put("error", JSONObject().put("message", message)))

    private fun emit(event: String, params: JSONObject) =
        sendToWeb(JSONObject().put("event", event).put("params", params))

    private fun sendToWeb(payload: JSONObject) {
        val json = payload.toString()
        mainHandler.post {
            webView.evaluateJavascript("window.__msbNativeReceive($json);", null)
        }
    }
}

/**
 * `WebViewClient` serving APK assets over `https://appassets.androidplatform.net/...`
 * with COOP/COEP/CORP isolation headers so Chromium WebView enables
 * `crossOriginIsolated`, `SharedArrayBuffer`, and multi-vCPU (`cpus > 1`)
 * `unkernel` SMP worker threads.
 *
 * Wire up on your `WebView`:
 * ```kotlin
 * webView.webViewClient = MsbIsolatedWebViewClient(context.assets)
 * webView.loadUrl("https://appassets.androidplatform.net/index.html")
 * ```
 */
class MsbIsolatedWebViewClient(
    private val assets: AssetManager,
    private val assetPrefix: String = "msb-web",
    private val originHost: String = "appassets.androidplatform.net",
) : WebViewClient() {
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
        if (segments.any { it == "." || it == ".." || it.contains('\u0000') }) {
            return isolatedError(400, "Bad Request")
        }

        val assetPath = if (assetPrefix.isEmpty()) {
            segments.joinToString("/")
        } else {
            "$assetPrefix/${segments.joinToString("/")}"
        }
        val stream = runCatching { assets.open(assetPath) }.getOrNull()
            ?: return isolatedError(404, "Not Found")

        val mime = mimeType(assetPath.substringAfterLast('.', "").lowercase())
        val headers = mapOf(
            "Cross-Origin-Opener-Policy" to "same-origin",
            "Cross-Origin-Embedder-Policy" to "require-corp",
            "Cross-Origin-Resource-Policy" to "same-origin",
            "Cache-Control" to "no-cache",
        )
        return WebResourceResponse(mime, "UTF-8", 200, "OK", headers, stream)
    }

    private fun isolatedError(status: Int, reason: String): WebResourceResponse =
        WebResourceResponse(
            "text/plain",
            "UTF-8",
            status,
            reason,
            mapOf(
                "Cross-Origin-Opener-Policy" to "same-origin",
                "Cross-Origin-Embedder-Policy" to "require-corp",
                "Cross-Origin-Resource-Policy" to "same-origin",
            ),
            ByteArrayInputStream(ByteArray(0)),
        )

    private fun mimeType(ext: String): String =
        when (ext) {
            "html", "htm" -> "text/html"
            "js", "mjs" -> "application/javascript"
            "wasm" -> "application/wasm"
            "json" -> "application/json"
            "css" -> "text/css"
            else -> "application/octet-stream"
        }
}

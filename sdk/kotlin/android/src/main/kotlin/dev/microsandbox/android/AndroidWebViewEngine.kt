package dev.microsandbox.android

import android.annotation.SuppressLint
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.webkit.JavascriptInterface
import android.webkit.WebView
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import dev.microsandbox.Base64Codec
import dev.microsandbox.BuiltExecOptions
import dev.microsandbox.DiskSnapshotStore
import dev.microsandbox.ExecEvent
import dev.microsandbox.ExecFailedException
import dev.microsandbox.ExecOutput
import dev.microsandbox.ExecStreamSession
import dev.microsandbox.FsEntry
import dev.microsandbox.FsMetadata
import dev.microsandbox.HostCapabilities
import dev.microsandbox.HostFsBridge
import dev.microsandbox.HostFsErrnoException
import dev.microsandbox.JobExit
import dev.microsandbox.JobInfo
import dev.microsandbox.JobLogEntry
import dev.microsandbox.JobLogOptions
import dev.microsandbox.JobPage
import dev.microsandbox.JsonCodec
import dev.microsandbox.JsonNull
import dev.microsandbox.JsonObject
import dev.microsandbox.JsonString
import dev.microsandbox.JsonValue
import dev.microsandbox.LogEntry
import dev.microsandbox.LogReadOptions
import dev.microsandbox.LogStreamOptions
import dev.microsandbox.RustBackedSandboxEngine
import dev.microsandbox.RustBridgeClient
import dev.microsandbox.MicrosandboxException
import dev.microsandbox.ModifyOptions
import dev.microsandbox.ProtocolException
import dev.microsandbox.RestoreOverrides
import dev.microsandbox.SandboxConfig
import dev.microsandbox.SandboxCreateResult
import dev.microsandbox.SandboxEngine
import dev.microsandbox.SandboxInfo
import dev.microsandbox.SandboxMetrics
import dev.microsandbox.SandboxModificationPlan
import dev.microsandbox.SandboxPage
import dev.microsandbox.SandboxPingResult
import dev.microsandbox.SandboxRuntimeException
import dev.microsandbox.SandboxRuntimeName
import dev.microsandbox.SandboxStatus
import dev.microsandbox.SandboxTouchResult
import dev.microsandbox.SnapshotCaptureOptions
import dev.microsandbox.SnapshotMetadata
import dev.microsandbox.UnsupportedException
import dev.microsandbox.VolumeCreateSpec
import dev.microsandbox.VolumeInfo
import dev.microsandbox.jsonObject
import uniffi.microsandbox_uniffi.NativeNetworkFrameSink
import uniffi.microsandbox_uniffi.NativeNetworkSession
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/** Configuration options for [AndroidWebViewEngine]. */
data class AndroidWebViewEngineConfig(
    /** Asset subfolder inside `src/main/assets/` containing `index.html`, `webview-host.js`, `unkernel.wasm`, and `agentd-aarch64`. */
    val assetPrefix: String = "msb-runtime",
    /** Optional directory on local storage containing `.erofs` images served under `https://msb.local/images/`. */
    val imagesDir: File? = null,
    /** Root directory for host 9P2000.L shares (defaults to `<filesDir>/msb-shares`). */
    val shareRootDir: File? = null,
    /** Root directory for native disk snapshots (defaults to `<filesDir>/msb-snapshots`). */
    val snapshotDir: File? = null,
    /** Entry URL loaded inside the headless `WebView`. */
    val entryUrl: String = "${MsbAssetRequestHandler.DEFAULT_ORIGIN_URL}index.html",
    /** Origin host intercepted by [MsbAssetRequestHandler]. */
    val originHost: String = MsbAssetRequestHandler.DEFAULT_ORIGIN_HOST,
    /** Timeout waiting for `msb.host.ready` after loading the WebView bundle. */
    val readyTimeoutMs: Long = 15_000L,
    /** Automatically suspend active sandboxes when the app enters background via [ProcessLifecycleOwner]. */
    val autoSuspendOnBackground: Boolean = true,
    /** Optional callback invoked after a sandbox is auto-suspended on background. */
    val onAutoSuspended: ((sandboxId: String, snapshotId: String, bytes: Long) -> Unit)? = null,
    /** Optional listener for guest console output chunks. */
    val onConsoleOutput: ((sandboxName: String, data: ByteArray) -> Unit)? = null,
    /** Optional listener for boot progress events. */
    val onBootProgress: ((sandboxName: String, progress: JsonObject) -> Unit)? = null,
)

/**
 * Production headless Android `WebView` [SandboxEngine] speaking `msb.v1` over
 * `@JavascriptInterface("MsbBridge")` and `evaluateJavascript("window.__msbReceive(...)")`.
 *
 * Host services bridged natively outside the WebView:
 * - `net.*`: native `Socket` + `InetAddress` TCP/DNS networking
 * - `fs.*`: strictly contained [HostFsBridge] 9P2000.L shares
 * - `store.*`: native [DiskSnapshotStore] snapshot persistence (immune to WebView/OPFS eviction)
 * - [ProcessLifecycleOwner] `DefaultLifecycleObserver` auto-suspend when the app backgrounds.
 */
class AndroidWebViewEngine(
    context: Context,
    private val config: AndroidWebViewEngineConfig = AndroidWebViewEngineConfig(),
) : SandboxEngine {
    private val appContext: Context = context.applicationContext
    private val mainHandler = Handler(Looper.getMainLooper())
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val ioPool = Executors.newCachedThreadPool()

    private val closed = AtomicBoolean(false)
    private val nextRpcId = AtomicInteger(1)
    private val nextConnId = AtomicInteger(1)
    private val nextNetworkSessionId = AtomicInteger(1)

    private val readyDeferred = CompletableDeferred<HostCapabilities>()
    private val pendingRpcs = ConcurrentHashMap<Int, CompletableDeferred<JsonValue>>()
    private val activeStreams = ConcurrentHashMap<String, WebViewExecStreamSession>()
    private val activeLogStreams = ConcurrentHashMap<String, Channel<LogEntry>>()
    private val activeMetricsStreams = ConcurrentHashMap<String, Channel<SandboxMetrics>>()
    private val activeSandboxes = ConcurrentHashMap<String, String>() // sandboxId -> name
    private val sockets = ConcurrentHashMap<Int, ManagedSocket>()
    private val networkSessions = ConcurrentHashMap<Int, NativeNetworkSession>()

    val hostFsBridge: HostFsBridge = HostFsBridge(
        defaultRootDir = config.shareRootDir ?: File(appContext.filesDir, "msb-shares"),
    )

    val snapshotStore: DiskSnapshotStore = DiskSnapshotStore(
        rootDir = config.snapshotDir ?: File(appContext.filesDir, "msb-snapshots"),
    )

    @Volatile
    private var webView: WebView? = null

    @Volatile
    private var rawEventListener: ((event: String, paramsJson: String) -> Unit)? = null

    private val lastAutoSnapshots = ConcurrentHashMap<String, String>()

    private val lifecycleObserver = object : DefaultLifecycleObserver {
        override fun onStop(owner: LifecycleOwner) {
            if (!config.autoSuspendOnBackground || closed.get()) return
            val snapshotTargets = activeSandboxes.entries.map { it.key to it.value }
            if (snapshotTargets.isEmpty()) return
            scope.launch {
                for ((sandboxId, sandboxName) in snapshotTargets) {
                    runCatching {
                        val group = "auto-$sandboxName"
                        val uniqueName = "$sandboxName-${System.currentTimeMillis()}-${java.util.UUID.randomUUID().toString().take(8)}"
                        val meta = sandboxSnapshot(sandboxId, group, SnapshotCaptureOptions(name = uniqueName))
                        val prevId = lastAutoSnapshots.put(sandboxName, meta.id)
                        if (prevId != null && prevId != meta.id) {
                            runCatching { removeSnapshot(prevId) }
                        }
                        sandboxStop(sandboxId, 2_000L)
                        config.onAutoSuspended?.invoke(sandboxId, meta.id, meta.sizeBytes)
                    }
                }
            }
        }
    }

    init {
        mainHandler.post {
            if (!closed.get()) {
                initializeWebViewOnMain()
                if (config.autoSuspendOnBackground) {
                    ProcessLifecycleOwner.get().lifecycle.addObserver(lifecycleObserver)
                }
            }
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun initializeWebViewOnMain() {
        val entryUri = android.net.Uri.parse(config.entryUrl)
        require(entryUri.scheme == "https" && entryUri.host == config.originHost) {
            "AndroidWebViewEngine entryUrl must stay on https://${config.originHost}/ (got ${config.entryUrl})"
        }
        val wv = WebView(appContext)
        wv.settings.javaScriptEnabled = true
        wv.settings.domStorageEnabled = true
        wv.settings.allowFileAccess = false
        wv.settings.allowContentAccess = false
        val assetHandler = MsbAssetRequestHandler(
            assets = appContext.assets,
            assetPrefix = config.assetPrefix,
            imagesDir = config.imagesDir,
            originHost = config.originHost,
        )
        wv.webViewClient = object : android.webkit.WebViewClient() {
            override fun shouldInterceptRequest(
                view: WebView,
                request: android.webkit.WebResourceRequest,
            ): android.webkit.WebResourceResponse? = assetHandler.shouldInterceptRequest(view, request)

            override fun shouldOverrideUrlLoading(
                view: WebView,
                request: android.webkit.WebResourceRequest,
            ): Boolean {
                val uri = request.url
                return !(uri.scheme == "https" && uri.host == config.originHost)
            }
        }
        wv.addJavascriptInterface(JsBridge(), "MsbBridge")
        webView = wv
        wv.loadUrl(config.entryUrl)
    }

    /** Wait until the embedded `WebViewRuntimeHost` signals `msb.host.ready`. */
    suspend fun awaitReady(): HostCapabilities {
        if (closed.get()) throw SandboxRuntimeException("AndroidWebViewEngine is closed")
        return withTimeout(config.readyTimeoutMs) { readyDeferred.await() }
    }

    // -- SandboxEngine RPC methods (`msb.v1`) --------------------------------

    override suspend fun hostCapabilities(): HostCapabilities {
        val res = callRpcObject("msb.host.capabilities")
        return HostCapabilities.fromJson(res)
    }

    override suspend fun createSandbox(config: SandboxConfig): SandboxCreateResult {
        if (config.runtime == SandboxRuntimeName.VM) {
            throw UnsupportedException(
                "runtime(\"vm\") requires desktop NativeRuntimeEngine.local(); AndroidWebViewEngine runs \"wasm\"",
            )
        }
        hostFsBridge.registerBindMounts(config.volumes)
        val res = callRpcObject(
            "msb.sandbox.create",
            jsonObject {
                put("config", config.toJson())
                put("useNativeNet", config.network.enabled)
            },
        )
        val created = parseCreateResult(res)
        activeSandboxes[created.sandboxId] = created.name
        return created
    }

    override suspend fun sandboxInfo(sandboxId: String): SandboxInfo {
        val res = callRpcObject("msb.sandbox.info", jsonObject { put("sandboxId", sandboxId) })
        return SandboxInfo.fromJson(res)
    }

    override suspend fun sandboxStatus(sandboxId: String): SandboxStatus {
        val res = callRpcObject("msb.sandbox.status", jsonObject { put("sandboxId", sandboxId) })
        return SandboxStatus.fromWire(res.string("status"))
    }

    override suspend fun sandboxConfig(sandboxId: String): JsonObject =
        callRpcObject("msb.sandbox.config", jsonObject { put("sandboxId", sandboxId) })

    override suspend fun sandboxMetrics(sandboxId: String): SandboxMetrics {
        val res = callRpcObject("msb.sandbox.metrics", jsonObject { put("sandboxId", sandboxId) })
        return SandboxMetrics.fromJson(res)
    }

    override fun sandboxMetricsStream(sandboxId: String, intervalMs: Long): Flow<SandboxMetrics> = kotlinx.coroutines.flow.flow {
        val res = callRpcObject(
            "msb.sandbox.metricsStreamStart",
            jsonObject {
                put("sandboxId", sandboxId)
                put("intervalMs", intervalMs.coerceAtLeast(10L))
            },
        )
        val streamId = res.requireString("streamId")
        val channel = activeMetricsStreams.computeIfAbsent(streamId) { Channel(Channel.UNLIMITED) }
        try {
            for (sample in channel) {
                emit(sample)
            }
        } finally {
            activeMetricsStreams.remove(streamId)
            channel.close()
            scope.launch {
                runCatching {
                    callRpc("msb.sandbox.metricsStreamCancel", jsonObject { put("streamId", streamId) })
                }
            }
        }
    }

    override suspend fun sandboxLogs(sandboxId: String, options: LogReadOptions): List<LogEntry> {
        val res = callRpcObject(
            "msb.sandbox.logs",
            jsonObject {
                put("sandboxId", sandboxId)
                putIfNotNull("tail", options.tail)
                putIfNotNull("since", options.since)
                putIfNotNull("until", options.until)
                options.sources?.let { srcs -> putStringList("sources", srcs.map { it.wireValue }) }
            },
        )
        return res.array("entries")?.elements.orEmpty()
            .mapNotNull { it as? JsonObject }
            .map { LogEntry.fromJson(it) }
    }

    override fun sandboxLogStream(sandboxId: String, options: LogStreamOptions): Flow<LogEntry> = kotlinx.coroutines.flow.flow {
        val res = callRpcObject(
            "msb.sandbox.logStreamStart",
            jsonObject {
                put("sandboxId", sandboxId)
                options.sources?.let { srcs -> putStringList("sources", srcs.map { it.wireValue }) }
                putIfNotNull("since", options.since)
                putIfNotNull("fromCursor", options.fromCursor)
                putIfNotNull("until", options.until)
                put("follow", options.follow)
            },
        )
        val streamId = res.requireString("streamId")
        val channel = activeLogStreams.computeIfAbsent(streamId) { Channel(Channel.UNLIMITED) }
        try {
            for (entry in channel) {
                emit(entry)
            }
        } finally {
            activeLogStreams.remove(streamId)
            channel.close()
            scope.launch {
                runCatching {
                    callRpc("msb.sandbox.logStreamCancel", jsonObject { put("streamId", streamId) })
                }
            }
        }
    }

    override suspend fun sandboxPing(sandboxId: String): SandboxPingResult {
        val res = callRpcObject("msb.sandbox.ping", jsonObject { put("sandboxId", sandboxId) })
        return SandboxPingResult.fromJson(res)
    }

    override suspend fun sandboxTouch(sandboxId: String): SandboxTouchResult {
        val res = callRpcObject("msb.sandbox.touch", jsonObject { put("sandboxId", sandboxId) })
        return SandboxTouchResult.fromJson(res)
    }

    override suspend fun sandboxModify(sandboxId: String, options: ModifyOptions): SandboxModificationPlan {
        val res = callRpcObject(
            "msb.sandbox.modify",
            jsonObject {
                put("sandboxId", sandboxId)
                putIfNotNull("cpus", options.cpus)
                putIfNotNull("memoryMib", options.memory?.value)
            },
        )
        return SandboxModificationPlan.fromJson(res)
    }

    override suspend fun sandboxSnapshot(
        sandboxId: String,
        group: String,
        options: SnapshotCaptureOptions,
    ): SnapshotMetadata {
        val res = callRpcObject(
            "msb.sandbox.snapshot",
            jsonObject {
                put("sandboxId", sandboxId)
                put("group", group)
                put("options", options.toJson())
            },
        )
        val metaObj = res.obj("metadata") ?: res
        return SnapshotMetadata.fromJson(metaObj)
    }

    override suspend fun sandboxFork(sandboxId: String, newName: String): SandboxCreateResult {
        val res = callRpcObject(
            "msb.sandbox.fork",
            jsonObject {
                put("sandboxId", sandboxId)
                put("newName", newName)
            },
        )
        val forked = parseCreateResult(res)
        activeSandboxes[forked.sandboxId] = forked.name
        return forked
    }

    override suspend fun sandboxPause(sandboxId: String) {
        callRpc("msb.sandbox.pause", jsonObject { put("sandboxId", sandboxId) })
    }

    override suspend fun sandboxResume(sandboxId: String) {
        callRpc("msb.sandbox.resume", jsonObject { put("sandboxId", sandboxId) })
    }

    override suspend fun sandboxRestart(sandboxId: String): SandboxCreateResult {
        val res = callRpcObject("msb.sandbox.restart", jsonObject { put("sandboxId", sandboxId) })
        activeSandboxes.remove(sandboxId)
        val restarted = parseCreateResult(res)
        activeSandboxes[restarted.sandboxId] = restarted.name
        return restarted
    }

    override suspend fun sandboxStop(sandboxId: String, timeoutMs: Long?) {
        callRpc(
            "msb.sandbox.stop",
            jsonObject {
                put("sandboxId", sandboxId)
                putIfNotNull("timeoutMs", timeoutMs)
            },
        )
        activeSandboxes.remove(sandboxId)
    }

    override suspend fun sandboxKill(sandboxId: String) {
        callRpc("msb.sandbox.kill", jsonObject { put("sandboxId", sandboxId) })
        activeSandboxes.remove(sandboxId)
    }

    override suspend fun sandboxDestroy(sandboxId: String) {
        callRpc("msb.sandbox.destroy", jsonObject { put("sandboxId", sandboxId) })
        activeSandboxes.remove(sandboxId)
    }

    override suspend fun listSandboxes(): SandboxPage {
        val res = callRpcObject("msb.sandbox.list")
        val items = res.array("items")?.elements.orEmpty()
            .mapNotNull { it as? JsonObject }
            .map { SandboxInfo.fromJson(it) }
        return SandboxPage(items = items, nextCursor = res.string("nextCursor"))
    }

    override suspend fun removeSandbox(name: String) {
        callRpc("msb.sandbox.remove", jsonObject { put("name", name) })
    }

    override suspend fun execRun(
        sandboxId: String,
        cmd: String,
        args: List<String>,
        options: BuiltExecOptions?,
    ): ExecOutput {
        val res = callRpcObject(
            "msb.exec.run",
            jsonObject {
                put("sandboxId", sandboxId)
                put("cmd", cmd)
                if (args.isNotEmpty()) putStringList("args", args)
                putIfNotNull("options", options?.toWireJson())
            },
        )
        return parseExecOutput(res)
    }

    override suspend fun execDefault(sandboxId: String, options: BuiltExecOptions?): ExecOutput {
        val res = callRpcObject(
            "msb.exec.default",
            jsonObject {
                put("sandboxId", sandboxId)
                putIfNotNull("options", options?.toWireJson())
            },
        )
        return parseExecOutput(res)
    }

    override suspend fun execStreamStart(
        sandboxId: String,
        cmd: String,
        args: List<String>,
        options: BuiltExecOptions?,
    ): ExecStreamSession {
        val res = callRpcObject(
            "msb.exec.streamStart",
            jsonObject {
                put("sandboxId", sandboxId)
                put("cmd", cmd)
                if (args.isNotEmpty()) putStringList("args", args)
                putIfNotNull("options", options?.toWireJson())
            },
        )
        val streamId = res.requireString("streamId")
        val session = activeStreams.computeIfAbsent(streamId) { WebViewExecStreamSession(streamId) }
        return session
    }

    override suspend fun startJob(
        sandboxId: String,
        cmd: String,
        args: List<String>,
        options: BuiltExecOptions?,
    ): JobInfo {
        val res = callRpcObject(
            "msb.job.start",
            jsonObject {
                put("sandboxId", sandboxId)
                put("cmd", cmd)
                if (args.isNotEmpty()) putStringList("args", args)
                putIfNotNull("options", options?.toWireJson())
            },
        )
        val infoObj = res.obj("info") ?: return JobInfo(id = res.requireString("jobId"))
        return JobInfo.fromJson(infoObj)
    }

    override suspend fun listJobs(
        sandboxId: String,
        includeAll: Boolean,
        limit: Int,
        cursor: String?,
    ): JobPage {
        val res = callRpcObject(
            "msb.job.list",
            jsonObject {
                put("sandboxId", sandboxId)
                put("all", includeAll)
                put("limit", limit)
                putIfNotNull("cursor", cursor)
            },
        )
        val items = res.array("items")?.elements.orEmpty()
            .mapNotNull { it as? JsonObject }
            .map { JobInfo.fromJson(it) }
        return JobPage(items = items, nextCursor = res.string("nextCursor"))
    }

    override suspend fun inspectJob(jobId: String): JobInfo {
        val res = callRpcObject("msb.job.inspect", jsonObject { put("jobId", jobId) })
        return JobInfo.fromJson(res)
    }

    override suspend fun waitJob(jobId: String): JobExit {
        val res = callRpcObject("msb.job.wait", jsonObject { put("jobId", jobId) })
        return JobExit.fromJson(res)
    }

    override suspend fun signalJob(jobId: String, signal: Int) {
        callRpc("msb.job.signal", jsonObject { put("jobId", jobId); put("signal", signal) })
    }

    override suspend fun killJob(jobId: String) {
        callRpc("msb.job.kill", jsonObject { put("jobId", jobId) })
    }

    override suspend fun jobLogs(jobId: String, options: JobLogOptions): List<JobLogEntry> {
        val res = callRpcObject(
            "msb.job.logs",
            jsonObject {
                put("jobId", jobId)
                putIfNotNull("tail", options.tail)
            },
        )
        return res.array("entries")?.elements.orEmpty()
            .mapNotNull { it as? JsonObject }
            .map { JobLogEntry.fromJson(it) }
    }

    override suspend fun fsRead(sandboxId: String, path: String): ByteArray {
        val res = callRpcObject("msb.fs.read", jsonObject { put("sandboxId", sandboxId); put("path", path) })
        return Base64Codec.decode(res.requireString("dataBase64"))
    }

    override suspend fun fsWrite(sandboxId: String, path: String, data: ByteArray) {
        callRpc(
            "msb.fs.write",
            jsonObject {
                put("sandboxId", sandboxId)
                put("path", path)
                put("dataBase64", Base64Codec.encode(data))
            },
        )
    }

    override suspend fun fsList(sandboxId: String, path: String): List<FsEntry> {
        val res = callRpcObject("msb.fs.list", jsonObject { put("sandboxId", sandboxId); put("path", path) })
        return res.array("entries")?.elements.orEmpty()
            .mapNotNull { it as? JsonObject }
            .map { FsEntry.fromJson(it) }
    }

    override suspend fun fsMkdir(sandboxId: String, path: String) {
        callRpc("msb.fs.mkdir", jsonObject { put("sandboxId", sandboxId); put("path", path) })
    }

    override suspend fun fsRemove(sandboxId: String, path: String) {
        callRpc("msb.fs.remove", jsonObject { put("sandboxId", sandboxId); put("path", path) })
    }

    override suspend fun fsRemoveDir(sandboxId: String, path: String) {
        callRpc("msb.fs.removeDir", jsonObject { put("sandboxId", sandboxId); put("path", path) })
    }

    override suspend fun fsCopy(sandboxId: String, from: String, to: String) {
        callRpc("msb.fs.copy", jsonObject { put("sandboxId", sandboxId); put("from", from); put("to", to) })
    }

    override suspend fun fsRename(sandboxId: String, from: String, to: String) {
        callRpc("msb.fs.rename", jsonObject { put("sandboxId", sandboxId); put("from", from); put("to", to) })
    }

    override suspend fun fsStat(sandboxId: String, path: String): FsMetadata {
        val res = callRpcObject("msb.fs.stat", jsonObject { put("sandboxId", sandboxId); put("path", path) })
        return FsMetadata.fromJson(res)
    }

    override suspend fun fsExists(sandboxId: String, path: String): Boolean {
        val res = callRpcObject("msb.fs.exists", jsonObject { put("sandboxId", sandboxId); put("path", path) })
        return res.bool("exists") ?: false
    }

    override suspend fun createVolume(spec: VolumeCreateSpec): VolumeInfo {
        val res = callRpcObject("msb.volume.create", spec.toJson())
        return VolumeInfo.fromJson(res)
    }

    override suspend fun listVolumes(): List<VolumeInfo> {
        val res = callRpcObject("msb.volume.list")
        return res.array("items")?.elements.orEmpty()
            .mapNotNull { it as? JsonObject }
            .map { VolumeInfo.fromJson(it) }
    }

    override suspend fun getVolume(name: String): VolumeInfo {
        val res = callRpcObject("msb.volume.get", jsonObject { put("name", name) })
        return VolumeInfo.fromJson(res)
    }

    override suspend fun removeVolume(name: String) {
        callRpc("msb.volume.remove", jsonObject { put("name", name) })
    }

    override suspend fun listSnapshots(): List<SnapshotMetadata> {
        val res = callRpcObject("msb.snapshot.list")
        return res.array("items")?.elements.orEmpty()
            .mapNotNull { it as? JsonObject }
            .map { SnapshotMetadata.fromJson(it) }
    }

    override suspend fun getSnapshot(nameOrGroup: String): SnapshotMetadata {
        val res = callRpcObject("msb.snapshot.get", jsonObject { put("name", nameOrGroup) })
        return SnapshotMetadata.fromJson(res)
    }

    override suspend fun removeSnapshot(nameOrGroup: String) {
        callRpc("msb.snapshot.remove", jsonObject { put("name", nameOrGroup) })
    }

    override suspend fun restoreSnapshot(snapshotNameOrId: String, overrides: RestoreOverrides): SandboxCreateResult {
        if (overrides.runtime == SandboxRuntimeName.VM) {
            throw UnsupportedException(
                "runtime(\"vm\") requires desktop NativeRuntimeEngine.local(); AndroidWebViewEngine runs \"wasm\"",
            )
        }
        val res = callRpcObject("msb.snapshot.restore", overrides.toJson(snapshotNameOrId))
        val restored = parseCreateResult(res)
        activeSandboxes[restored.sandboxId] = restored.name
        return restored
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        val err = SandboxRuntimeException("AndroidWebViewEngine closed")
        readyDeferred.completeExceptionally(err)
        for ((_, pending) in pendingRpcs) pending.completeExceptionally(err)
        pendingRpcs.clear()

        for ((_, stream) in activeStreams) stream.channel.close(err)
        activeStreams.clear()
        for ((_, ch) in activeLogStreams) ch.close(err)
        activeLogStreams.clear()
        for ((_, ch) in activeMetricsStreams) ch.close(err)
        activeMetricsStreams.clear()
        activeSandboxes.clear()

        for ((_, sock) in sockets) sock.closeQuietly()
        sockets.clear()

        for ((_, session) in networkSessions) {
            runCatching { session.shutdown() }
            runCatching { session.close() }
        }
        networkSessions.clear()

        hostFsBridge.close()
        scope.cancel()
        ioPool.shutdownNow()

        mainHandler.post {
            if (config.autoSuspendOnBackground) {
                runCatching { ProcessLifecycleOwner.get().lifecycle.removeObserver(lifecycleObserver) }
            }
            webView?.let { wv ->
                wv.removeJavascriptInterface("MsbBridge")
                wv.stopLoading()
                wv.destroy()
            }
            webView = null
        }
    }

    // -- Low-level JSON-RPC transport ----------------------------------------

    private suspend fun callRpcObject(method: String, params: JsonObject = JsonObject.EMPTY): JsonObject {
        val result = callRpc(method, params)
        return result as? JsonObject
            ?: throw ProtocolException("expected JSON object reply for $method")
    }

    /**
     * Register an optional raw `msb.v1` SDK event listener (used by the
     * Flutter Android plugin to stream `msb.exec.event` payloads to Dart).
     */
    fun setRawEventListener(listener: ((event: String, paramsJson: String) -> Unit)?) {
        rawEventListener = listener
    }

    /**
     * Send a raw `msb.v1` JSON-RPC call with pre-encoded JSON params and return
     * the raw JSON result string. Used by [RustBridgeClient] when `sdk/rust`'s
     * `BridgeContext` drives this [AndroidWebViewEngine].
     */
    suspend fun callRawRpc(method: String, paramsJson: String): String {
        val params = if (paramsJson.isBlank()) JsonObject.EMPTY else JsonCodec.parseObject(paramsJson)
        val result = callRpc(method, params)
        trackSandboxLifecycleFromRawRpc(method, params, result)
        return result.toJsonString()
    }

    private fun trackSandboxLifecycleFromRawRpc(method: String, params: JsonObject, result: JsonValue) {
        val obj = result as? JsonObject
        when (method) {
            "msb.sandbox.create", "msb.sandbox.start", "msb.sandbox.fork", "msb.snapshot.restore" -> {
                val id = obj?.string("sandboxId") ?: obj?.string("name") ?: params.string("name")
                val name = obj?.string("name") ?: params.string("name") ?: id
                if (id != null && name != null) {
                    activeSandboxes[id] = name
                }
            }
            "msb.sandbox.restart" -> {
                untrackSandboxByIdOrName(params.string("sandboxId"), params.string("name"))
                val id = obj?.string("sandboxId") ?: obj?.string("name") ?: params.string("name")
                val name = obj?.string("name") ?: params.string("name") ?: id
                if (id != null && name != null) {
                    activeSandboxes[id] = name
                }
            }
            "msb.sandbox.stop", "msb.sandbox.kill", "msb.sandbox.destroy", "msb.sandbox.remove" -> {
                untrackSandboxByIdOrName(params.string("sandboxId"), params.string("name"))
            }
        }
    }

    private fun untrackSandboxByIdOrName(sandboxId: String?, name: String?) {
        if (sandboxId != null) {
            activeSandboxes.remove(sandboxId)
        }
        if (name != null) {
            activeSandboxes.entries.removeIf { it.key == name || it.value == name }
        }
    }

    /**
     * Create a [RustBridgeClient] whose `sdk/rust` `BridgeContext` calls
     * directly into this [AndroidWebViewEngine] over `NativeBridgeTransport`.
     */
    fun makeRustBridgeClient(): RustBridgeClient = RustBridgeClient { method, paramsJson ->
        kotlinx.coroutines.runBlocking { callRawRpc(method, paramsJson) }
    }

    /**
     * Wrap this [AndroidWebViewEngine] in a [RustBackedSandboxEngine] so
     * sandbox and volume lifecycle calls run through `sdk/rust`'s `BridgeContext`.
     */
    fun makeRustBackedEngine(): RustBackedSandboxEngine = RustBackedSandboxEngine(this)

    private suspend fun callRpc(method: String, params: JsonObject = JsonObject.EMPTY): JsonValue {
        awaitReady()
        val id = nextRpcId.getAndIncrement()
        val deferred = CompletableDeferred<JsonValue>()
        pendingRpcs[id] = deferred
        sendToWeb(
            jsonObject {
                put("id", id)
                put("method", method)
                put("params", params)
            },
        )
        return deferred.await()
    }

    private fun sendToWeb(payload: JsonObject) {
        val json = payload.toJsonString()
        mainHandler.post {
            val wv = webView ?: return@post
            // Pass JSON string literal safely escaped as a JS string argument to `window.__msbReceive`.
            val jsStringLiteral = JsonCodec.encode(JsonString(json))
            wv.evaluateJavascript("window.__msbReceive($jsStringLiteral);", null)
        }
    }

    private fun sendHostReply(id: Int, result: JsonValue) {
        sendToWeb(
            jsonObject {
                put("dir", "host-reply")
                put("id", id)
                put("result", result)
            },
        )
    }

    private fun sendHostError(id: Int, message: String, errno: Int? = null) {
        sendToWeb(
            jsonObject {
                put("dir", "host-reply")
                put("id", id)
                put(
                    "error",
                    jsonObject {
                        putIfNotNull("code", errno)
                        put("message", message)
                    },
                )
            },
        )
    }

    private fun sendHostEvent(event: String, params: JsonObject) {
        sendToWeb(
            jsonObject {
                put("dir", "host-event")
                put("event", event)
                put("params", params)
            },
        )
    }

    // -- Inbound WebView messages (`@JavascriptInterface`) -------------------

    internal inner class JsBridge {
        @JavascriptInterface
        fun postMessage(rawJson: String) {
            if (closed.get()) return
            ioPool.execute {
                val msg = try {
                    JsonCodec.parseObject(rawJson)
                } catch (_: Throwable) {
                    return@execute
                }
                when (msg.string("dir")) {
                    "sdk-reply" -> handleSdkReply(msg)
                    "sdk-event" -> handleSdkEvent(msg)
                    "host" -> handleHostServiceRequest(msg)
                }
            }
        }
    }

    private fun handleSdkReply(msg: JsonObject) {
        val id = msg.int("id") ?: return
        val deferred = pendingRpcs.remove(id) ?: return
        val errorObj = msg.obj("error")
        if (errorObj != null) {
            val code = errorObj.string("code")
            val message = errorObj.string("message") ?: "unknown error"
            deferred.completeExceptionally(MicrosandboxException.fromWire(code, message))
        } else {
            deferred.complete(msg.fields["result"] ?: JsonNull)
        }
    }

    private fun handleSdkEvent(msg: JsonObject) {
        val event = msg.string("event") ?: return
        val params = msg.obj("params") ?: JsonObject.EMPTY
        rawEventListener?.invoke(event, params.toJsonString())
        when (event) {
            "msb.host.ready" -> {
                readyDeferred.complete(HostCapabilities.fromJson(params))
            }

            "msb.exec.event" -> {
                val streamId = params.string("streamId") ?: return
                val session = activeStreams.computeIfAbsent(streamId) { WebViewExecStreamSession(streamId) }
                when (params.string("kind")) {
                    "started" -> session.channel.trySend(ExecEvent.Started(params.int("pid") ?: 0))
                    "stdout" -> {
                        val data = params.string("dataBase64")?.let { Base64Codec.decode(it) } ?: ByteArray(0)
                        session.channel.trySend(ExecEvent.Stdout(data))
                    }
                    "stderr" -> {
                        val data = params.string("dataBase64")?.let { Base64Codec.decode(it) } ?: ByteArray(0)
                        session.channel.trySend(ExecEvent.Stderr(data))
                    }
                    "exited" -> {
                        session.channel.trySend(ExecEvent.Exited(params.int("code") ?: -1))
                        session.channel.close()
                    }
                    "error" -> {
                        val errMsg = params.string("message") ?: "exec stream error"
                        session.channel.close(ExecFailedException(errMsg))
                    }
                }
            }

            "msb.log.event" -> {
                val streamId = params.string("streamId") ?: return
                val ch = activeLogStreams.computeIfAbsent(streamId) { Channel(Channel.UNLIMITED) }
                when (params.string("kind")) {
                    "entry" -> params.obj("entry")?.let { ch.trySend(LogEntry.fromJson(it)) }
                    "end" -> ch.close()
                    "error" -> ch.close(SandboxRuntimeException(params.string("message") ?: "log stream error"))
                }
            }

            "msb.metrics.event" -> {
                val streamId = params.string("streamId") ?: return
                val ch = activeMetricsStreams.computeIfAbsent(streamId) { Channel(Channel.UNLIMITED) }
                when (params.string("kind")) {
                    "sample" -> params.obj("metrics")?.let { ch.trySend(SandboxMetrics.fromJson(it)) }
                    "end" -> ch.close()
                    "error" -> ch.close(SandboxRuntimeException(params.string("message") ?: "metrics stream error"))
                }
            }

            "msb.console.output" -> {
                val name = params.string("sandboxName") ?: return
                val data = params.string("dataBase64")?.let { Base64Codec.decode(it) } ?: return
                config.onConsoleOutput?.invoke(name, data)
            }

            "msb.boot.progress" -> {
                val name = params.string("sandboxName") ?: return
                val progress = params.obj("progress") ?: JsonObject.EMPTY
                config.onBootProgress?.invoke(name, progress)
            }
        }
    }

    // -- Native host services (`net.*`, `fs.*`, `store.*`) -------------------

    private fun handleHostServiceRequest(msg: JsonObject) {
        val id = msg.int("id") ?: return
        val method = msg.string("method") ?: return
        val params = msg.obj("params") ?: JsonObject.EMPTY

        try {
            when {
                method.startsWith("net.") -> handleNetCall(id, method, params)
                method.startsWith("fs.") -> {
                    val result = hostFsBridge.handleBridgeCall(method, params)
                    sendHostReply(id, result)
                }
                method.startsWith("store.") -> {
                    val result = snapshotStore.handleBridgeCall(method, params)
                    sendHostReply(id, result)
                }
                else -> sendHostError(id, "unsupported host bridge method: $method")
            }
        } catch (e: HostFsErrnoException) {
            sendHostError(id, e.message, e.errno)
        } catch (e: Throwable) {
            sendHostError(id, e.message ?: e.javaClass.simpleName)
        }
    }

    private fun handleNetCall(id: Int, method: String, params: JsonObject) {
        when (method) {
            "net.openSession" -> {
                val configJson = (params.obj("config") ?: JsonObject.EMPTY).toJsonString()
                val sessionId = nextNetworkSessionId.getAndIncrement()
                val sink = object : NativeNetworkFrameSink {
                    override fun onRxFrames(frames: List<ByteArray>) {
                        if (closed.get() || frames.isEmpty()) return
                        sendHostEvent(
                            "net.rxFrames",
                            jsonObject {
                                put("sessionId", sessionId)
                                putStringList("frames", frames.map { Base64Codec.encode(it) })
                            },
                        )
                    }
                }
                val session = NativeNetworkSession(configJson, sink)
                networkSessions[sessionId] = session
                val bootstrapObj = JsonCodec.parseObject(session.guestBootstrapJson())
                sendHostReply(
                    id,
                    jsonObject {
                        put("sessionId", sessionId)
                        put("bootstrap", bootstrapObj)
                    },
                )
            }

            "net.txFrames" -> {
                val sessionId = params.int("sessionId") ?: throw ProtocolException("net.txFrames missing sessionId")
                val rawFrames = params.array("frames")?.elements.orEmpty()
                val decoded = rawFrames.mapNotNull { (it as? JsonString)?.value?.let(Base64Codec::decode) }
                if (decoded.isNotEmpty()) {
                    networkSessions[sessionId]?.pushTxFrames(decoded)
                }
                sendHostReply(id, JsonObject.EMPTY)
            }

            "net.closeSession" -> {
                val sessionId = params.int("sessionId")
                if (sessionId != null) {
                    networkSessions.remove(sessionId)?.let { session ->
                        runCatching { session.shutdown() }
                        runCatching { session.close() }
                    }
                }
                sendHostReply(id, JsonObject.EMPTY)
            }

            "net.rotateSecret" -> {
                val sessionId = params.int("sessionId") ?: throw ProtocolException("net.rotateSecret missing sessionId")
                val name = params.requireString("name")
                val value = params.requireString("value")
                val session = networkSessions[sessionId]
                    ?: throw SandboxRuntimeException("unknown network session $sessionId")
                session.rotateSecret(name, value)
                sendHostReply(id, JsonObject.EMPTY)
            }

            "net.removeSecret" -> {
                val sessionId = params.int("sessionId") ?: throw ProtocolException("net.removeSecret missing sessionId")
                val name = params.requireString("name")
                networkSessions[sessionId]?.removeSecret(name)
                sendHostReply(id, JsonObject.EMPTY)
            }

            "net.setSecretAllowedHosts" -> {
                val sessionId = params.int("sessionId") ?: throw ProtocolException("net.setSecretAllowedHosts missing sessionId")
                val name = params.requireString("name")
                val hosts = params.array("hosts")?.elements.orEmpty()
                    .mapNotNull { (it as? JsonString)?.value }
                val session = networkSessions[sessionId]
                    ?: throw SandboxRuntimeException("unknown network session $sessionId")
                session.setSecretAllowedHosts(name, hosts)
                sendHostReply(id, JsonObject.EMPTY)
            }

            "net.lookup" -> {
                val host = params.string("name") ?: params.requireString("host")
                val addresses = InetAddress.getAllByName(host)
                    .filterIsInstance<Inet4Address>()
                    .mapNotNull { it.hostAddress }
                sendHostReply(id, jsonObject { putStringList("addresses", addresses) })
            }

            "net.connect" -> {
                val host = params.requireString("host")
                val port = params.int("port") ?: throw ProtocolException("net.connect missing port")
                val connId = nextConnId.getAndIncrement()
                val socket = Socket()
                socket.connect(InetSocketAddress(host, port), 15_000)
                val managed = ManagedSocket(socket)
                sockets[connId] = managed
                sendHostReply(id, jsonObject { put("connId", connId) })

                ioPool.execute {
                    val buf = ByteArray(65_536)
                    var closeError: String? = null
                    try {
                        val input = socket.getInputStream()
                        while (!closed.get() && !managed.isClosed()) {
                            managed.awaitUnpaused()
                            val n = input.read(buf)
                            if (n < 0) break
                            if (n > 0) {
                                sendHostEvent(
                                    "net.data",
                                    jsonObject {
                                        put("connId", connId)
                                        put("data", Base64Codec.encode(buf, 0, n))
                                    },
                                )
                            }
                        }
                        if (!managed.isClosed()) {
                            sendHostEvent("net.end", jsonObject { put("connId", connId) })
                        }
                    } catch (e: Exception) {
                        if (!managed.isClosed()) {
                            closeError = e.message ?: "socket read error"
                        }
                    } finally {
                        sockets.remove(connId)?.closeQuietly()
                        sendHostEvent(
                            "net.close",
                            jsonObject {
                                put("connId", connId)
                                putIfNotNull("error", closeError)
                            },
                        )
                    }
                }
            }

            "net.write" -> {
                val connId = params.int("connId") ?: throw ProtocolException("net.write missing connId")
                val data = Base64Codec.decode(params.requireString("data"))
                val managed = sockets[connId] ?: throw SandboxRuntimeException("unknown connection $connId")
                managed.write(data)
                sendHostReply(id, JsonObject.EMPTY)
                sendHostEvent("net.drain", jsonObject { put("connId", connId) })
            }

            "net.pause" -> {
                val connId = params.int("connId")
                if (connId != null) sockets[connId]?.pause()
                sendHostReply(id, JsonObject.EMPTY)
            }

            "net.resume" -> {
                val connId = params.int("connId")
                if (connId != null) sockets[connId]?.resume()
                sendHostReply(id, JsonObject.EMPTY)
            }

            "net.end" -> {
                val connId = params.int("connId")
                if (connId != null) {
                    sockets[connId]?.shutdownOutputQuietly()
                }
                sendHostReply(id, JsonObject.EMPTY)
            }

            "net.destroy" -> {
                val connId = params.int("connId")
                if (connId != null) {
                    sockets.remove(connId)?.closeQuietly()
                }
                sendHostReply(id, JsonObject.EMPTY)
            }

            else -> sendHostError(id, "unsupported net bridge method: $method")
        }
    }

    // -- Stream session & Socket helpers -------------------------------------

    private inner class WebViewExecStreamSession(
        override val streamId: String,
    ) : ExecStreamSession {
        override val channel: Channel<ExecEvent> = Channel(Channel.UNLIMITED)

        override suspend fun writeStdin(data: ByteArray) {
            callRpc(
                "msb.exec.stdin",
                jsonObject {
                    put("streamId", streamId)
                    put("dataBase64", Base64Codec.encode(data))
                },
            )
        }

        override suspend fun closeStdin() {
            callRpc("msb.exec.stdinClose", jsonObject { put("streamId", streamId) })
        }

        override suspend fun resize(rows: Int, cols: Int) {
            callRpc(
                "msb.exec.resize",
                jsonObject {
                    put("streamId", streamId)
                    put("rows", rows)
                    put("cols", cols)
                },
            )
        }

        override suspend fun signal(signal: Int) {
            callRpc(
                "msb.exec.signal",
                jsonObject {
                    put("streamId", streamId)
                    put("signal", signal)
                },
            )
        }

        override suspend fun kill() {
            callRpc("msb.exec.kill", jsonObject { put("streamId", streamId) })
        }

        override fun closeLocal() {
            activeStreams.remove(streamId)
            channel.close()
        }
    }

    private class ManagedSocket(private val socket: Socket) {
        private val pauseLock = ReentrantLock()
        private val unpausedCondition = pauseLock.newCondition()
        private val closedFlag = AtomicBoolean(false)
        @Volatile
        private var paused: Boolean = false

        fun isClosed(): Boolean = closedFlag.get()

        fun write(data: ByteArray) {
            synchronized(socket) {
                val out = socket.getOutputStream()
                out.write(data)
                out.flush()
            }
        }

        fun pause() {
            pauseLock.withLock { paused = true }
        }

        fun resume() {
            pauseLock.withLock {
                paused = false
                unpausedCondition.signalAll()
            }
        }

        fun awaitUnpaused() {
            pauseLock.withLock {
                while (paused && !closedFlag.get()) {
                    unpausedCondition.await()
                }
            }
        }

        fun shutdownOutputQuietly() {
            runCatching { socket.shutdownOutput() }
        }

        fun closeQuietly() {
            if (closedFlag.compareAndSet(false, true)) {
                resume()
                runCatching { socket.close() }
            }
        }
    }

    private fun parseCreateResult(obj: JsonObject): SandboxCreateResult = SandboxCreateResult(
        sandboxId = obj.requireString("sandboxId"),
        name = obj.string("name") ?: "sandbox",
        agentVersion = obj.string("agentVersion"),
        inWorker = obj.bool("inWorker") ?: false,
    )

    private fun parseExecOutput(obj: JsonObject): ExecOutput = ExecOutput(
        code = obj.int("code") ?: -1,
        stdout = obj.string("stdoutBase64")?.let { Base64Codec.decode(it) } ?: ByteArray(0),
        stderr = obj.string("stderrBase64")?.let { Base64Codec.decode(it) } ?: ByteArray(0),
    )
}

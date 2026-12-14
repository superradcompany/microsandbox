package dev.microsandbox.flutter

import android.content.Context
import android.os.Handler
import android.os.Looper
import dev.microsandbox.MicrosandboxException
import dev.microsandbox.android.AndroidWebViewEngine
import dev.microsandbox.android.AndroidWebViewEngineConfig
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.MethodChannel.MethodCallHandler
import io.flutter.plugin.common.MethodChannel.Result
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.io.File

/**
 * Flutter Android plugin wrapping [AndroidWebViewEngine] so Flutter apps run
 * on-device Wasm sandboxes with zero manual `webview_flutter` setup.
 */
class MicrosandboxFlutterPlugin : FlutterPlugin, MethodCallHandler, EventChannel.StreamHandler {
    private lateinit var appContext: Context
    private lateinit var rpcChannel: MethodChannel
    private lateinit var eventChannel: EventChannel

    private val mainHandler = Handler(Looper.getMainLooper())
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val engineLock = Any()

    private var engine: AndroidWebViewEngine? = null
    private var config: AndroidWebViewEngineConfig = AndroidWebViewEngineConfig()

    @Volatile
    private var eventSink: EventChannel.EventSink? = null

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        appContext = binding.applicationContext
        rpcChannel = MethodChannel(binding.binaryMessenger, RPC_CHANNEL_NAME)
        rpcChannel.setMethodCallHandler(this)
        eventChannel = EventChannel(binding.binaryMessenger, EVENTS_CHANNEL_NAME)
        eventChannel.setStreamHandler(this)
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        rpcChannel.setMethodCallHandler(null)
        eventChannel.setStreamHandler(null)
        synchronized(engineLock) {
            engine?.close()
            engine = null
        }
        scope.cancel()
    }

    override fun onMethodCall(call: MethodCall, result: Result) {
        when (call.method) {
            "configure" -> {
                synchronized(engineLock) {
                    val assetPrefix = call.argument<String>("assetPrefix") ?: config.assetPrefix
                    val imagesDir = call.argument<String>("imagesDirectory")?.let(::File) ?: config.imagesDir
                    val shareRoot = call.argument<String>("shareRootDirectory")?.let(::File) ?: config.shareRootDir
                    val snapshotDir = call.argument<String>("snapshotDirectory")?.let(::File) ?: config.snapshotDir
                    val autoSuspend = call.argument<Boolean>("autoSuspendOnBackground") ?: config.autoSuspendOnBackground
                    config = config.copy(
                        assetPrefix = assetPrefix,
                        imagesDir = imagesDir,
                        shareRootDir = shareRoot,
                        snapshotDir = snapshotDir,
                        autoSuspendOnBackground = autoSuspend,
                    )
                }
                result.success(null)
            }

            "call" -> {
                val method = call.argument<String>("method")
                if (method.isNullOrBlank()) {
                    result.error("INVALID_CONFIG", "Missing RPC method", null)
                    return
                }
                val paramsJson = call.argument<String>("paramsJson") ?: "{}"
                val activeEngine = getOrCreateEngine()
                scope.launch {
                    try {
                        val reply = activeEngine.callRawRpc(method, paramsJson)
                        mainHandler.post { result.success(reply) }
                    } catch (e: MicrosandboxException) {
                        mainHandler.post { result.error(e.code.wireCode, e.message, null) }
                    } catch (e: Throwable) {
                        mainHandler.post {
                            result.error("runtime", e.message ?: e.javaClass.simpleName, null)
                        }
                    }
                }
            }

            "shutdown" -> {
                synchronized(engineLock) {
                    engine?.close()
                    engine = null
                }
                result.success(null)
            }

            else -> result.notImplemented()
        }
    }

    override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
        eventSink = events
    }

    override fun onCancel(arguments: Any?) {
        eventSink = null
    }

    private fun getOrCreateEngine(): AndroidWebViewEngine {
        return synchronized(engineLock) {
            engine ?: AndroidWebViewEngine(appContext, config).also { created ->
                created.setRawEventListener { event, paramsJson ->
                    val sink = eventSink ?: return@setRawEventListener
                    mainHandler.post {
                        sink.success(
                            mapOf(
                                "event" to event,
                                "paramsJson" to paramsJson,
                            ),
                        )
                    }
                }
                engine = created
            }
        }
    }

    companion object {
        private const val RPC_CHANNEL_NAME = "dev.microsandbox/rpc"
        private const val EVENTS_CHANNEL_NAME = "dev.microsandbox/events"
    }
}

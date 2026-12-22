package dev.microsandbox

import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import uniffi.microsandbox_uniffi.NativeNetworkFrameSink
import uniffi.microsandbox_uniffi.NativeNetworkSession

class RustCoreBridgeTest {
    private fun isNativeLibraryLoaded(): Boolean {
        return try {
            RustCore.version().isNotEmpty()
        } catch (_: UnsatisfiedLinkError) {
            false
        }
    }

    @Test
    fun validatesSandboxNamesPoliciesAndConfigThroughRustCore() {
        assumeTrue(isNativeLibraryLoaded(), "libmicrosandbox_uniffi not present on java.library.path")

        RustCore.validateSandboxName("android-sandbox-1")
        assertThrows(InvalidConfigException::class.java) {
            RustCore.validateSandboxName("")
        }

        val validPolicy = NetworkPolicy.builder()
            .defaultDeny()
            .egress { tcp().port(443).allowDomain("api.android.com") }
            .build()
        val canonicalPolicy = RustCore.validateNetworkPolicy(validPolicy)
        assertTrue(canonicalPolicy.contains("api.android.com"))

        val invalidPolicy = NetworkPolicy.builder()
            .defaultDeny()
            .egress { tcp().port(443).allowDomain("bad..domain!") }
            .build()
        assertThrows(NetworkBuilderException::class.java) {
            RustCore.validateNetworkPolicy(invalidPolicy)
        }

        val cfg = Sandbox.builder("kotlin-rust-core")
            .image("alpine")
            .cpus(2)
            .memory(256.MiB)
            .network { policy(NetworkPolicy(validPolicy)) }
            .build()
        val canonicalCfg = RustCore.buildSandboxConfig(cfg)
        assertTrue(canonicalCfg.contains("kotlin-rust-core"))
    }

    @Test
    fun rustBridgeClientDrivesBridgeContextOverKotlinCallback() {
        assumeTrue(isNativeLibraryLoaded(), "libmicrosandbox_uniffi not present on java.library.path")

        val methods = mutableListOf<String>()
        RustBridgeClient { method, paramsJson ->
            methods.add(method)
            when (method) {
                "msb.sandbox.create" ->
                    """{"sandboxId":"sbx-kt-1","name":"kt-demo","createdAt":"2026-12-10T20:00:00Z"}"""
                "msb.sandbox.info" -> {
                    if (paramsJson.contains("missing")) {
                        throw SandboxNotFoundException("missing")
                    }
                    """{"id":"sbx-kt-1","name":"kt-demo","status":"running","createdAt":"2026-12-10T20:00:00Z"}"""
                }
                "msb.sandbox.list" ->
                    """{"items":[{"id":"sbx-kt-1","name":"kt-demo","status":"running"}],"nextCursor":null}"""
                "msb.sandbox.metrics" ->
                    """{"cpuPercent":5.0,"memoryBytes":10000000,"memoryLimitBytes":134217728,"uptimeMs":600}"""
                else -> "{}"
            }
        }.use { client ->
            val cfg = Sandbox.builder("kt-demo")
                .image("alpine")
                .cpus(1)
                .memory(128.MiB)
                .disableNetwork()
                .build()
            val created = client.createSandbox(cfg)
            assertTrue(created.contains("kt-demo"))

            val metrics = client.sandboxMetrics("kt-demo")
            assertTrue(metrics.contains("134217728"))

            assertThrows(SandboxNotFoundException::class.java) {
                client.getSandbox("missing")
            }
            assertEquals(true, methods.contains("msb.sandbox.create"))
        }
    }

    @Test
    fun jvmSliceExposesLocalContextAndRemoteContext() {
        assumeTrue(isNativeLibraryLoaded(), "libmicrosandbox_uniffi not present on java.library.path")

        assertTrue(RustCore.hasLocalRuntime())
        assertTrue(RustCore.hasCloudRuntime())
        // Ensure isRuntimeInstalled() links cleanly on JVM desktop.
        val installed = isRuntimeInstalled()
        assertTrue(installed || !installed)

        LocalContext().use { local ->
            val sandboxes = kotlinx.coroutines.runBlocking { local.engine.listSandboxes() }
            assertTrue(sandboxes.items.size >= 0)
        }

        RemoteContext(
            RemoteContextOptions(
                apiKey = "msb_test_key_123",
                url = "https://api.microsandbox.invalid",
            ),
        ).use { cloud ->
            val caps = kotlinx.coroutines.runBlocking { cloud.engine.hostCapabilities() }
            assertEquals("native-cloud", caps.protocol)
        }
    }

    @Test
    fun nativeNetworkSessionRunsInProcessSmoltcpNetworkOverJna() {
        assumeTrue(isNativeLibraryLoaded(), "libmicrosandbox_uniffi not present on java.library.path")

        val configJson = """
            {
              "enabled": true,
              "policy": {
                "defaultEgress": "deny",
                "defaultIngress": "deny",
                "rules": [{
                  "direction": "egress",
                  "action": "allow",
                  "protocols": ["tcp"],
                  "ports": [{ "start": 443, "end": 443 }],
                  "destination": { "kind": "domain", "domain": "api.github.com" }
                }]
              },
              "proxy": {
                "kind": "socks5",
                "address": "127.0.0.1:1080"
              },
              "secrets": [{
                "envVar": "GITHUB_TOKEN",
                "value": "ghp_kotlin_secret_real_value",
                "allowedHosts": ["api.github.com"]
              }]
            }
        """.trimIndent()

        val sink = object : NativeNetworkFrameSink {
            override fun onRxFrames(frames: List<ByteArray>) {}
        }

        NativeNetworkSession(configJson, sink).use { session ->
            val bootstrap = JsonCodec.parseObject(session.guestBootstrapJson())
            assertEquals(6, bootstrap.array("macBytes")?.elements?.size)
            val caCertPem = bootstrap.string("caCertPem") ?: ""
            assertTrue(caCertPem.contains("BEGIN CERTIFICATE"))

            val secretEnv = bootstrap.array("secretEnv")?.elements.orEmpty()
            assertEquals(1, secretEnv.size)
            val entry = secretEnv[0] as JsonObject
            assertEquals("GITHUB_TOKEN", entry.string("key"))
            assertNotEquals("ghp_kotlin_secret_real_value", entry.string("value"))

            session.pushTxFrames(listOf(ByteArray(64)))
            session.shutdown()
        }
    }

    @Test
    fun rustBridgeClientReleaseSandboxHandleAndRustBackedEngineDoesNotLeakOuterHandles() {
        assumeTrue(isNativeLibraryLoaded(), "libmicrosandbox_uniffi not present on java.library.path")

        val cfg = Sandbox.builder("kt-leak-check")
            .image("alpine")
            .cpus(1)
            .memory(128.MiB)
            .disableNetwork()
            .build()

        // 1. Direct RustBridgeClient.releaseSandboxHandle invalidates retained handle tokens.
        var activeDirectId = "sbx-direct-1"
        RustBridgeClient { method, _ ->
            when (method) {
                "msb.sandbox.create" -> {
                    activeDirectId = "sbx-direct-1"
                    """{"sandboxId":"sbx-direct-1","name":"kt-leak-check","createdAt":"2026-12-10T20:00:00Z"}"""
                }
                "msb.sandbox.start" -> {
                    activeDirectId = "sbx-direct-2"
                    """{"sandboxId":"sbx-direct-2","name":"kt-leak-check","createdAt":"2026-12-10T20:00:00Z"}"""
                }
                "msb.sandbox.info" ->
                    """{"id":"$activeDirectId","name":"kt-leak-check","status":"running","createdAt":"2026-12-10T20:00:00Z"}"""
                "msb.sandbox.metrics" ->
                    """{"cpuPercent":2.5,"memoryBytes":1000000,"memoryLimitBytes":134217728,"uptimeMs":100}"""
                else -> "{}"
            }
        }.use { client ->
            val createdHandle = JsonCodec.parseObject(client.createSandbox(cfg)).requireString("sandboxId")
            assertTrue(createdHandle.startsWith("__msb_handle:"), "expected handle token, got: $createdHandle")
            assertTrue(client.sandboxMetrics(createdHandle).contains("134217728"))

            client.releaseSandboxHandle(createdHandle)
            assertThrows(SandboxNotFoundException::class.java) {
                client.sandboxMetrics(createdHandle)
            }

            val startedHandle = JsonCodec.parseObject(client.startSandbox("kt-leak-check")).requireString("sandboxId")
            assertTrue(startedHandle.startsWith("__msb_handle:"), "expected handle token, got: $startedHandle")
            assertNotEquals(createdHandle, startedHandle)
            assertTrue(client.sandboxMetrics(startedHandle).contains("134217728"))

            client.releaseSandboxHandle(startedHandle)
            assertThrows(SandboxNotFoundException::class.java) {
                client.sandboxMetrics(startedHandle)
            }
        }

        // 2. RustBackedSandboxEngine.createSandbox / startSandbox release discarded outer rustClient tokens.
        val underlying = object : SandboxEngine {
            override suspend fun hostCapabilities(): HostCapabilities = error("unused")
            override suspend fun createSandbox(config: SandboxConfig): SandboxCreateResult =
                SandboxCreateResult(sandboxId = "underlying-create-1", name = config.name)
            override suspend fun startSandbox(name: String): SandboxCreateResult =
                SandboxCreateResult(sandboxId = "underlying-start-2", name = name)
            override suspend fun resumeSandbox(config: SandboxConfig, snapshotId: String): SandboxCreateResult = error("unused")
            override suspend fun sandboxInfo(sandboxId: String): SandboxInfo = error("unused")
            override suspend fun sandboxStatus(sandboxId: String): SandboxStatus = SandboxStatus.RUNNING
            override suspend fun sandboxConfig(sandboxId: String): JsonObject = JsonObject.EMPTY
            override suspend fun sandboxMetrics(sandboxId: String): SandboxMetrics =
                SandboxMetrics(cpuPercent = 3.0, memoryLimitBytes = 268435456L)
            override suspend fun sandboxLogs(sandboxId: String, options: LogReadOptions): List<LogEntry> = emptyList()
            override suspend fun sandboxPing(sandboxId: String): SandboxPingResult = error("unused")
            override suspend fun sandboxTouch(sandboxId: String): SandboxTouchResult = error("unused")
            override suspend fun sandboxModify(sandboxId: String, options: ModifyOptions): SandboxModificationPlan = error("unused")
            override suspend fun sandboxSnapshot(sandboxId: String, group: String, options: SnapshotCaptureOptions): SnapshotMetadata = error("unused")
            override suspend fun sandboxFork(sandboxId: String, newName: String): SandboxCreateResult = error("unused")
            override suspend fun sandboxSuspend(sandboxId: String, snapshotId: String): SuspendResult = error("unused")
            override suspend fun sandboxRestart(sandboxId: String): SandboxCreateResult = error("unused")
            override suspend fun sandboxStop(sandboxId: String, timeoutMs: Long?) {}
            override suspend fun sandboxDestroy(sandboxId: String) {}
            override suspend fun listSandboxes(): SandboxPage = SandboxPage(
                items = listOf(
                    SandboxInfo(
                        id = "underlying-start-2",
                        name = "kt-leak-check",
                        status = SandboxStatus.RUNNING,
                    ),
                ),
            )
            override suspend fun removeSandbox(name: String) {}
            override suspend fun execRun(sandboxId: String, cmd: String, args: List<String>, options: BuiltExecOptions?): ExecOutput = error("unused")
            override suspend fun execDefault(sandboxId: String, options: BuiltExecOptions?): ExecOutput = error("unused")
            override suspend fun execStreamStart(sandboxId: String, cmd: String, args: List<String>, options: BuiltExecOptions?): ExecStreamSession = error("unused")
            override suspend fun startJob(sandboxId: String, cmd: String, args: List<String>, options: BuiltExecOptions?): JobInfo = error("unused")
            override suspend fun listJobs(sandboxId: String, includeAll: Boolean, limit: Int, cursor: String?): JobPage = error("unused")
            override suspend fun inspectJob(jobId: String): JobInfo = error("unused")
            override suspend fun waitJob(jobId: String): JobExit = error("unused")
            override suspend fun signalJob(jobId: String, signal: Int) = error("unused")
            override suspend fun killJob(jobId: String) = error("unused")
            override suspend fun jobLogs(jobId: String, options: JobLogOptions): List<JobLogEntry> = error("unused")
            override suspend fun fsRead(sandboxId: String, path: String): ByteArray = error("unused")
            override suspend fun fsWrite(sandboxId: String, path: String, data: ByteArray) = error("unused")
            override suspend fun fsList(sandboxId: String, path: String): List<FsEntry> = error("unused")
            override suspend fun fsMkdir(sandboxId: String, path: String) = error("unused")
            override suspend fun fsRemove(sandboxId: String, path: String) = error("unused")
            override suspend fun fsRemoveDir(sandboxId: String, path: String) = error("unused")
            override suspend fun fsCopy(sandboxId: String, from: String, to: String) = error("unused")
            override suspend fun fsRename(sandboxId: String, from: String, to: String) = error("unused")
            override suspend fun fsStat(sandboxId: String, path: String): FsMetadata = error("unused")
            override suspend fun fsExists(sandboxId: String, path: String): Boolean = error("unused")
            override suspend fun createVolume(spec: VolumeCreateSpec): VolumeInfo = error("unused")
            override suspend fun listVolumes(): List<VolumeInfo> = error("unused")
            override suspend fun getVolume(name: String): VolumeInfo = error("unused")
            override suspend fun removeVolume(name: String) = error("unused")
            override suspend fun listSnapshots(): List<SnapshotMetadata> = emptyList()
            override suspend fun getSnapshot(nameOrGroup: String): SnapshotMetadata = error("unused")
            override suspend fun removeSnapshot(nameOrGroup: String) = error("unused")
            override suspend fun restoreSnapshot(snapshotNameOrId: String, overrides: RestoreOverrides): SandboxCreateResult = error("unused")
            override fun close() {}
        }

        RustBackedSandboxEngine(underlying).use { wrapped ->
            runBlocking {
                val created = wrapped.createSandbox(cfg)
                assertEquals("underlying-create-1", created.sandboxId)
                assertThrows(SandboxNotFoundException::class.java) {
                    wrapped.rustClient.sandboxMetrics("__msb_handle:1")
                }

                val started = wrapped.startSandbox("kt-leak-check")
                assertEquals("underlying-start-2", started.sandboxId)
                assertThrows(SandboxNotFoundException::class.java) {
                    wrapped.rustClient.sandboxMetrics("__msb_handle:2")
                }

                // Confirm handle sequence really was 1 & 2 and that an unreleased token still resolves.
                val probeHandle = JsonCodec.parseObject(wrapped.rustClient.getSandbox("kt-leak-check"))
                    .requireString("sandboxId")
                assertEquals("__msb_handle:3", probeHandle)
                assertTrue(wrapped.rustClient.sandboxMetrics(probeHandle).contains("268435456"))
                wrapped.rustClient.releaseSandboxHandle(probeHandle)
                assertThrows(SandboxNotFoundException::class.java) {
                    wrapped.rustClient.sandboxMetrics(probeHandle)
                }
            }
        }
    }
}

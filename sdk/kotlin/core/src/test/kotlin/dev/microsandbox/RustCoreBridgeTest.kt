package dev.microsandbox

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
}

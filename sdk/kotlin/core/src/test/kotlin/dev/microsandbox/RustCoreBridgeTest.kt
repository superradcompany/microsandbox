package dev.microsandbox

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test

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
}

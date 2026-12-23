package dev.microsandbox

import java.io.File
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class BuildersAndJsonTest {
    @Test
    fun portableDefaults() {
        val fixture = JsonCodec.parseObject(File("../../../packages/protocol-fixtures/portable-v1.json").readText())
        val defaults = fixture.array("policies")!!.elements.first() as JsonObject
        val job = JobInfo.fromJson(fixture.obj("job")!!)
        assertEquals("job-1", job.id)
        assertEquals(JobState.RUNNING, job.state)
        val policy = NetworkPolicyBuilder().build()
        assertEquals(defaults.string("defaultIngress"), policy.defaultIngress.wireValue)
        assertEquals(defaults.string("defaultEgress"), policy.defaultEgress.wireValue)
    }

    @Test
    fun nativeExecutionRejectsUnsupportedOptionsAndStreamControls() = runBlocking {
        assertFailsWith<UnsupportedOperationMicrosandboxException> { validateStopTimeout(10) }
        for (options in listOf(
            BuiltExecOptions(tty = true), BuiltExecOptions(rows = 12), BuiltExecOptions(cols = 90),
            BuiltExecOptions(rlimits = listOf(ExecRlimit("nofile", 64, 128))),
        )) {
            assertFailsWith<UnsupportedOperationMicrosandboxException> { encodeExecOptions(emptyList(), options) }
        }
        val stream = bufferedExecStream(ExecOutput(0, byteArrayOf(1), byteArrayOf(2)))
        assertTrue(stream.channel.receive() is ExecEvent.Stdout)
        assertTrue(stream.channel.receive() is ExecEvent.Stderr)
        assertTrue(stream.channel.receive() is ExecEvent.Exited)
        assertFailsWith<UnsupportedOperationMicrosandboxException> { stream.writeStdin(byteArrayOf(1)) }
        assertFailsWith<UnsupportedOperationMicrosandboxException> { stream.closeStdin() }
        assertFailsWith<UnsupportedOperationMicrosandboxException> { stream.resize(24, 80) }
        assertFailsWith<UnsupportedOperationMicrosandboxException> { stream.signal(2) }
        assertFailsWith<UnsupportedOperationMicrosandboxException> { stream.kill() }
        stream.closeLocal()
    }


    @Test
    fun sizeHelpersConvertAccurately() {
        assertEquals(Mebibytes(2), 2048.KiB)
        assertEquals(Mebibytes(2), KiB(2048))
        assertEquals(Mebibytes(256), 256.MiB)
        assertEquals(Mebibytes(256), MiB(256))
        assertEquals(Mebibytes(2048), 2.GiB)
        assertEquals(Mebibytes(2048), GiB(2))
        assertEquals(Mebibytes(1024 * 1024), 1.TiB)
        assertEquals(Mebibytes(1024 * 1024), TiB(1))
        assertEquals(256L * 1024L * 1024L, 256.MiB.bytes)
        assertEquals(Mebibytes(384), 256.MiB + 128.MiB)
        assertEquals(Mebibytes(128), 256.MiB - 128.MiB)
        assertFailsWith<IllegalArgumentException> { MiB(-1) }
        assertFailsWith<IllegalArgumentException> { 64.MiB - 128.MiB }
    }

    @Test
    fun jsonCodecAndBase64RoundTrip() {
        val obj = jsonObject {
            put("str", "hello\n\"world\"\\\t\u0007")
            put("int", 42)
            put("neg", -1234567890123L)
            put("float", 3.14)
            put("boolT", true)
            put("boolF", false)
            putNull("nil")
            put("arr", jsonArray(JsonNumber(1), JsonString("two"), JsonBool(true), JsonNull))
        }
        val encoded = obj.toJsonString()
        val parsed = JsonCodec.parseObject(encoded)
        assertEquals("hello\n\"world\"\\\t\u0007", parsed.string("str"))
        assertEquals(42, parsed.int("int"))
        assertEquals(-1234567890123L, parsed.long("neg"))
        assertEquals(3.14, parsed.double("float"))
        assertEquals(true, parsed.bool("boolT"))
        assertEquals(false, parsed.bool("boolF"))
        assertEquals(JsonNull, parsed.fields["nil"])
        assertEquals(4, parsed.array("arr")?.size)

        for (raw in listOf("", "a", "ab", "abc", "hello world!", "\u0000\u0001\u007f")) {
            val bytes = raw.toByteArray()
            assertContentEquals(bytes, Base64Codec.decode(Base64Codec.encode(bytes)))
        }
    }

    @Test
    fun sandboxBuilderSerializesEveryMsbV1FieldAndSubBuilder() {
        val cfg = Sandbox.builder("full-spec")
            .imageWith {
                oci("alpine")
                rootDisk {
                    tmpfs()
                    size(128.MiB)
                    format(DiskFormat.RAW)
                    fstype("ext4")
                    cloneStrategy(CloneStrategy.REFLINK)
                }
            }
            .cpus(2)
            .maxCpus(4)
            .memory(256.MiB)
            .maxMemory(512.MiB)
            .memory64(true)
            .runtime("wasm")
            .hostname("custom-host")
            .workdir("/app")
            .shell("/bin/sh")
            .user("root")
            .env("A", "1")
            .envs(mapOf("B" to "2"))
            .label("tier", "mobile")
            .labels(mapOf("team" to "core"))
            .rlimit("NOFILE", 4096)
            .rlimitRange("NPROC", 64, 128)
            .entrypoint("/bin/sh")
            .cmd("-c", "echo default-ok")
            .initWith("/sbin/init") {
                arg("--fast")
                args("--quiet")
                env("INIT_MODE", "1")
                envs(mapOf("INIT_STAGE" to "boot"))
            }
            .script("greet.sh", "#!/bin/sh\necho hi-script\n")
            .scripts(mapOf("helper.sh" to "#!/bin/sh\ntrue\n"))
            .patch {
                mkdir("/app", mode = 0b111_101_101)
                text("/app/hello.txt", "patched-content\n", replace = true)
                file("/app/bin.dat", byteArrayOf(1, 2, 3, 4))
                append("/app/hello.txt", "line2\n")
                copyFile("/etc/hosts", "/app/hosts")
                copyDir("/etc/ssl", "/app/ssl")
                symlink("/app/hello.txt", "/app/link.txt", replace = true)
                remove("/tmp/obsolete")
            }
            .volume("/data") {
                named("shared-vol")
                noexec()
                nosuid()
                nodev()
                owner(1000, 1000)
                statVirtualization("auto")
                hostPermissions("preserve")
                captured()
            }
            .volume("/scratch") {
                owned(kind = VolumeKind.DIR, sizeMib = 32, quotaMib = 64)
            }
            .volume("/host") {
                bind("/local/workspace")
                readonly()
            }
            .port(8080, 80)
            .portBind("127.0.0.1", 8443, 443)
            .portUdp(5353, 53)
            .portUdpBind("0.0.0.0", 9000, 9000)
            .secret {
                env("API_KEY")
                value("sk-live")
                allow("api.example.com")
                allow("*.internal.example.com")
                allowPlaceholderFor("debug.local")
                requireTlsIdentity(true)
                substituteInHeaders(true)
                substituteInHeaderFields(listOf("Authorization"))
                substituteInQuery(false)
                substituteInBody(true)
                violationAction(ViolationAction.BLOCK_AND_LOG)
            }
            .secretEnv("OTHER_TOKEN", "tok-secret", "other.example.com")
            .network {
                policy(
                    NetworkPolicy.builder()
                        .defaultDeny()
                        .egress {
                            tcp()
                            port(443)
                            portRange(8000, 8080)
                            allowDomain("api.example.com")
                            allowDomainSuffix("example.org")
                            denyPrivate()
                            allow { cidr("203.0.113.0/24") }
                        }
                        .ingress {
                            udp()
                            port(53)
                            deny { ip("10.0.0.1") }
                        },
                )
                dns {
                    rebindProtection(true)
                    nameservers("1.1.1.1", "8.8.8.8")
                    queryTimeoutMs(2000)
                }
                tls {
                    bypass("internal.local")
                    verifyUpstream(true)
                    verifyUpstreamFor("staging.local", false)
                    interceptedPorts(listOf(443, 8443))
                    blockQuic(true)
                    upstreamCaCert("/etc/ca.pem")
                    upstreamCaCertFor("corp.local", "/etc/corp.pem")
                    interceptCaCert("/etc/mitm.crt")
                    interceptCaKey("/etc/mitm.key")
                }
                http {
                    denyResponse(true)
                    denyResponseFormat(DenyResponseFormat.JSON)
                    networkDenyMessage("blocked-net")
                    secretDenyMessage("blocked-secret")
                }
                `interface` {
                    mac("02:00:00:00:00:01")
                    mtu(1500)
                    ipv4("10.0.2.15/24")
                    ipv6("fd00::15/64")
                }
                secretViolationAction(ViolationAction.BLOCK_AND_TERMINATE)
                maxTcpConnections(64)
                maxUdpConnections(32)
                tcpAcceptQueueSize(128)
                maxInboundTcpConnections(16)
                strict(true)
                ipv4Pool("10.10.0.0/16")
                ipv6Pool("fd10::/48")
                nat64Prefix("64:ff9b::/96")
                trustHostCAs(true)
                rateLimiter {
                    egress {
                        bandwidth(1024 * 1024, 1000)
                        bandwidthBurst(2 * 1024 * 1024)
                        ops(500, 1000)
                        opsBurst(1000)
                    }
                    ingress {
                        bandwidth(512 * 1024, 1000)
                    }
                }
            }
            .proxy {
                httpConnect("http://proxy:8080").credentials("alice", ProxyPasswordEnv.env("PROXY_PASS"))
            }
            .registry {
                auth(RegistryAuth.Bearer("tok-123"))
                insecure()
                caCerts("-----BEGIN CERTIFICATE-----\n")
                caCertsPath("/etc/ssl/certs/ca.crt")
            }
            .pullPolicy(PullPolicy.IF_MISSING)
            .security(SecurityProfile.RESTRICTED)
            .logLevel(LogLevel.INFO)
            .quietLogs()
            .ephemeral(true)
            .metricsSampleIntervalMs(500)
            .replaceWithTimeout(10_000)
            .maxDurationSeconds(300)
            .idleTimeoutSeconds(60)
            .build()

        // Verify exact wire JSON structure after full serialize + parse round-trip.
        val wire = JsonCodec.parseObject(cfg.toJsonString())
        assertEquals("full-spec", wire.string("name"))
        assertEquals("alpine", wire.string("image"))
        assertEquals("wasm", wire.string("runtime"))
        assertEquals(2, wire.int("cpus"))
        assertEquals(4, wire.int("maxCpus"))
        assertEquals(256, wire.int("memoryMib"))
        assertEquals(512, wire.int("maxMemoryMib"))
        assertEquals(true, wire.bool("memory64"))
        assertEquals("custom-host", wire.string("hostname"))
        assertEquals("/app", wire.string("workdir"))
        assertEquals("/bin/sh", wire.string("shell"))
        assertEquals("root", wire.string("user"))
        assertEquals("restricted", wire.string("security"))
        assertEquals("info", wire.string("logLevel"))
        assertEquals("if-missing", wire.string("pullPolicy"))
        assertEquals(true, wire.bool("quietLogs"))
        assertEquals(true, wire.bool("ephemeral"))
        assertEquals(500L, wire.long("metricsSampleIntervalMs"))
        assertEquals(true, wire.bool("replace"))
        assertEquals(10_000L, wire.long("replaceTimeoutMs"))
        assertEquals(300L, wire.long("maxDurationSeconds"))
        assertEquals(60L, wire.long("idleTimeoutSeconds"))

        // Env must include both explicit vars AND auto-injected secret placeholders.
        val env = wire.stringMap("env")
        assertEquals("1", env["A"])
        assertEquals("2", env["B"])
        assertEquals("__MSB_SECRET_API_KEY__", env["API_KEY"])
        assertEquals("__MSB_SECRET_OTHER_TOKEN__", env["OTHER_TOKEN"])

        // Labels, rlimits, entrypoint, cmd, init, scripts, patches, volumes.
        assertEquals(mapOf("tier" to "mobile", "team" to "core"), wire.stringMap("labels"))
        val rlimits = wire.array("rlimits")!!
        assertEquals(2, rlimits.size)
        assertEquals("nofile", (rlimits[0] as JsonObject).string("resource"))
        assertEquals(4096L, (rlimits[0] as JsonObject).long("soft"))
        assertEquals(listOf("/bin/sh"), wire.stringList("entrypoint"))
        assertEquals(listOf("-c", "echo default-ok"), wire.stringList("cmd"))
        assertEquals("/sbin/init", wire.obj("init")?.string("cmd"))
        assertEquals(listOf("--fast", "--quiet"), wire.obj("init")?.stringList("args"))
        assertEquals(2, wire.stringMap("scripts").size)
        assertEquals(8, wire.array("patches")?.size)
        assertEquals(3, wire.array("volumes")?.size)

        // Check rootDisk + imageConfig keys.
        assertEquals("tmpfs", wire.obj("rootDisk")?.string("kind"))
        assertEquals(128, wire.obj("rootDisk")?.int("sizeMib"))
        assertEquals("oci", wire.obj("imageConfig")?.string("kind"))

        // Check network sub-objects.
        val net = wire.obj("network")!!
        assertEquals(true, net.bool("enabled"))
        assertEquals(4, net.array("ports")?.size)
        assertEquals(2, net.array("secrets")?.size)
        assertEquals("deny", net.obj("policy")?.string("defaultEgress"))
        assertEquals(5, net.obj("policy")?.array("rules")?.size)
        assertEquals(listOf("1.1.1.1", "8.8.8.8"), net.obj("dns")?.stringList("nameservers"))
        assertEquals(true, net.obj("tls")?.bool("enabled"))
        assertEquals("/etc/mitm.crt", net.obj("tls")?.string("interceptCaCertPath"))
        assertEquals("json", net.obj("http")?.string("denyResponseFormat"))
        assertEquals("02:00:00:00:00:01", net.obj("interfaceOverrides")?.string("mac"))
        assertEquals("block-and-terminate", net.string("secretViolationAction"))
        assertEquals(64, net.int("maxTcpConnections"))
        assertEquals(32, net.int("maxUdpConnections"))
        assertEquals(true, net.bool("strict"))
        assertEquals(true, net.bool("trustHostCAs"))
        assertEquals(1024L * 1024L, net.obj("rateLimiter")?.obj("egress")?.long("bandwidthBytes"))
        assertEquals("httpConnect", net.obj("proxy")?.string("kind"))
        assertEquals("PROXY_PASS", net.obj("proxy")?.string("passwordEnvVar"))

        // Registry auth.
        assertEquals("bearer", wire.obj("registry")?.obj("auth")?.string("kind"))
        assertEquals("tok-123", wire.obj("registry")?.obj("auth")?.string("token"))
    }

    @Test
    fun specialBuilderModesAndSocksProxiesSerializeProperly() {
        val disabled = Sandbox.builder("offline")
            .disableNetwork()
            .disableMetricsSample()
            .proxy { socks4("socks4://proxy:1080").userId("u1") }
            .build()
        val wire1 = JsonCodec.parseObject(disabled.toJsonString())
        assertEquals(false, wire1.obj("network")?.bool("enabled"))
        assertEquals(JsonNull, wire1.fields["metricsSampleIntervalMs"])
        assertEquals("socks4", wire1.obj("network")?.obj("proxy")?.string("kind"))
        assertEquals("u1", wire1.obj("network")?.obj("proxy")?.string("userId"))

        val tls = Sandbox.builder("tls-on")
            .interceptTls()
            .proxy { socks5("socks5://proxy:1080").credentials("bob", "S5_PASS") }
            .build()
        val wire2 = JsonCodec.parseObject(tls.toJsonString())
        assertFalse(wire2.containsKey("metricsSampleIntervalMs"))
        assertEquals(true, wire2.obj("network")?.obj("tls")?.bool("enabled"))
        assertEquals(JsonNull, wire2.obj("network")?.obj("tls")?.fields?.get("interceptCaCertPath"))
        assertEquals("socks5", wire2.obj("network")?.obj("proxy")?.string("kind"))
        assertEquals("S5_PASS", wire2.obj("network")?.obj("proxy")?.string("passwordEnvVar"))

        val vmCfg = Sandbox.builder("vm-rt").runtime("vm").build()
        assertEquals(SandboxRuntimeName.VM, vmCfg.runtime)
        assertEquals("vm", vmCfg.toJson().string("runtime"))
        assertFailsWith<InvalidConfigException> {
            Sandbox.builder("bad-rt").runtime("unknown-runtime")
        }
    }

    @Test
    fun networkPolicyPresetsAndExecOptionsSerialize() {
        val pub = NetworkPolicy.publicOnly().toJson()
        assertEquals("deny", pub.string("defaultEgress"))
        assertEquals(5, pub.array("rules")?.size)
        assertEquals("allow", NetworkPolicy.allowAll().toJson().string("defaultEgress"))
        assertEquals("deny", NetworkPolicy.none().toJson().string("defaultEgress"))

        val execOpts = ExecOptionsBuilder()
            .arg("-c")
            .args("echo", "hi")
            .cwd("/work")
            .user("nobody")
            .env("K", "V")
            .timeoutMilliseconds(2500)
            .stdinBytes("input-data")
            .tty(true)
            .ttySize(40, 120)
            .rlimit("nofile", 1024)
            .build()
            .toWireJson()

        assertEquals(listOf("-c", "echo", "hi"), execOpts.stringList("args"))
        assertEquals("/work", execOpts.string("cwd"))
        assertEquals("nobody", execOpts.string("user"))
        assertEquals("V", execOpts.stringMap("env")["K"])
        assertEquals(2500L, execOpts.long("timeoutMs"))
        assertEquals(
            "input-data",
            String(Base64Codec.decode(execOpts.requireString("stdinBase64"))),
        )
        assertEquals(true, execOpts.bool("tty"))
        assertEquals(40, execOpts.int("rows"))
        assertEquals(120, execOpts.int("cols"))
        assertNotNull(execOpts.array("rlimits"))
        assertNull(ExecOptionsBuilder().build().toWireJson().string("cwd"))
    }
}

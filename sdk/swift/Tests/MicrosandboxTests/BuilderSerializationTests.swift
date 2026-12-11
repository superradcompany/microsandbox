import Foundation
import Testing
@testable import Microsandbox

@Suite("Builder & Wire JSON Serialization")
struct BuilderSerializationTests {
    @Test("Size helpers convert KiB, MiB, GiB, TiB to Mebibytes")
    func sizeHelpers() {
        #expect(Size.kib(2048) == Mebibytes(2))
        #expect(Size.kib(512) == Mebibytes(0))
        #expect(Size.mib(256).mib == 256)
        #expect(Size.gib(2) == Mebibytes(2048))
        #expect(Size.tib(1) == Mebibytes(1024 * 1024))
        #expect(Size.mib(1).bytes == 1_048_576)
        #expect(Size.mib(128) < Size.gib(1))
    }

    @Test("Full SandboxBuilder serializes exact msb.v1 wire JSON keys")
    func fullSandboxBuilderWireJSON() throws {
        let binaryPatch = Data([0xDE, 0xAD, 0xBE, 0xEF])

        let cfg = Sandbox.builder("full-spec")
            .imageWith {
                $0.oci("alpine")
                    .rootDisk { $0.tmpfs().size(Size.mib(128)).format(.raw).fstype("ext4").cloneStrategy(.reflink) }
            }
            .cpus(2)
            .maxCpus(4)
            .memory(Size.mib(256))
            .maxMemory(Size.mib(512))
            .memory64(true)
            .runtime(.unkernel)
            .hostname("custom-host")
            .workdir("/app")
            .shell("/bin/sh")
            .user("root")
            .env("A", "1")
            .envs(["B": "2"])
            .label("tier", "mobile")
            .labels(["team": "core"])
            .rlimit("NOFILE", 4096)
            .rlimitRange("NPROC", soft: 64, hard: 128)
            .entrypoint(["/bin/sh"])
            .cmd(["-c", "echo default-ok"])
            .initWith("/sbin/init") { $0.arg("--fast").args(["--quiet"]).env("INIT_MODE", "1").envs(["K": "V"]) }
            .script("greet.sh", "#!/bin/sh\necho hi-script\n")
            .scripts(["helper.sh": "echo helper\n"])
            .patch {
                $0.mkdir("/app", mode: 0o755)
                    .text("/app/hello.txt", "patched-content\n", mode: 0o644, replace: true)
                    .file("/app/blob.bin", binaryPatch, mode: 0o600)
                    .copyFile(src: "/etc/hosts", dst: "/app/hosts")
                    .copyDir(src: "/etc/ssl", dst: "/app/ssl", replace: true)
                    .append("/app/hello.txt", "line2\n")
                    .symlink(target: "/app/hello.txt", link: "/app/link.txt", replace: true)
                    .remove("/app/tmp")
            }
            .volume("/data") { $0.named("shared-vol").noexec().readonly().nosuid().nodev().captured() }
            .volume("/scratch") { $0.owned(OwnedVolumeOptions(kind: .dir, sizeMib: 32, quotaMib: 64)) }
            .volume("/bind") {
                $0.bind("/host/dir")
                    .statVirtualization("virtual")
                    .hostPermissions("preserve")
                    .owner(uid: 1000, gid: 1000)
            }
            .volume("/named-custom") {
                $0.namedWith("disk-vol", mode: .create, kind: .disk, sizeMib: 100, quotaMib: 200)
                    .format("qcow2")
                    .fstype("ext4")
            }
            .port(8080, 80)
            .portBind("127.0.0.1", 8443, 443)
            .portUdp(5353, 53)
            .portUdpBind("0.0.0.0", 9000, 9000)
            .network {
                $0.policy(
                    NetworkPolicy.builder()
                        .defaultDeny()
                        .egress { $0.tcp().port(443).allowDomain("api.example.com").allowDomainSuffix(".openai.com") }
                        .ingress { $0.udp().portRange(8000, 8100).denyPrivate() }
                        .any { $0.icmpv4().allow { $0.cidr("1.1.1.0/24") } }
                )
                .dns { $0.rebindProtection(true).nameservers(["1.1.1.1", "8.8.8.8"]).queryTimeoutMs(2000) }
                .tls {
                    $0.bypass("internal.local")
                        .verifyUpstream(true)
                        .verifyUpstreamFor("dev.local", false)
                        .interceptedPorts([443, 8443])
                        .blockQuic(true)
                        .upstreamCaCert("/certs/root.pem")
                        .upstreamCaCertFor("corp.internal", "/certs/corp.pem")
                        .interceptCaCert("/certs/mitm.pem")
                        .interceptCaKey("/certs/mitm.key")
                }
                .http {
                    $0.denyResponse(true)
                        .denyResponseFormat(.json)
                        .networkDenyMessage("blocked by net policy")
                        .secretDenyMessage("blocked secret leak")
                }
                .secret {
                    $0.env("API_KEY")
                        .value("sk-live")
                        .allow("api.example.com")
                        .allow("*.trusted.io")
                        .allowPlaceholderFor("debug.local")
                        .requireTlsIdentity(true)
                        .substituteInHeaders(true)
                        .substituteInHeaderFields(["Authorization"])
                        .substituteInQuery(false)
                        .substituteInBody(true)
                        .violationAction(.blockAndLog)
                }
                .interface { $0.mac("02:00:00:00:00:01").mtu(1500).ipv4("10.0.0.2/24").ipv6("fd00::2/64") }
                .secretViolationAction(.blockAndTerminate)
                .maxTcpConnections(64)
                .maxUdpConnections(32)
                .tcpAcceptQueueSize(128)
                .maxInboundTcpConnections(16)
                .strict(true)
                .ipv4Pool("10.200.0.0/16")
                .ipv6Pool("fd00:200::/48")
                .nat64Prefix("64:ff9b::/96")
                .trustHostCAs(true)
                .rateLimiter {
                    $0.egress { $0.bandwidth(1_048_576, 1000).bandwidthBurst(2_097_152).ops(100, 1000).opsBurst(200) }
                        .ingress { $0.bandwidth(524_288, 1000) }
                }
            }
            .secretEnv("SIMPLE_TOKEN", value: "tok-123", allowedHost: "hooks.example.com")
            .proxy { $0.httpConnect("http://proxy:8080").credentials("alice", password: .env("PROXY_PASS")) }
            .registry {
                $0.auth(.bearer(token: "tok"))
                    .insecure()
                    .caCerts("-----BEGIN CERTIFICATE-----\n")
                    .caCertsPath("/etc/ssl/certs/ca.pem")
            }
            .pullPolicy(.ifMissing)
            .security(.restricted)
            .logLevel(.info)
            .quietLogs()
            .ephemeral(true)
            .metricsSampleIntervalMs(500)
            .replaceWithTimeout(3000)
            .maxDurationSeconds(300)
            .idleTimeoutSeconds(60)
            .build()

        // Encode to wire JSON and verify exact `msb.v1` JSON keys match `builders.ts` verbatim.
        let data = try JSONEncoder().encode(cfg)
        let json = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])

        #expect(json["name"] as? String == "full-spec")
        #expect(json["image"] as? String == "alpine")
        #expect(json["runtime"] as? String == "unkernel")
        #expect(json["cpus"] as? Int == 2)
        #expect(json["maxCpus"] as? Int == 4)
        #expect(json["memoryMib"] as? Int == 256)
        #expect(json["maxMemoryMib"] as? Int == 512)
        #expect(json["memory64"] as? Bool == true)
        #expect(json["hostname"] as? String == "custom-host")
        #expect(json["workdir"] as? String == "/app")
        #expect(json["shell"] as? String == "/bin/sh")
        #expect(json["user"] as? String == "root")
        #expect(json["pullPolicy"] as? String == "if-missing")
        #expect(json["security"] as? String == "restricted")
        #expect(json["logLevel"] as? String == "info")
        #expect(json["quietLogs"] as? Bool == true)
        #expect(json["ephemeral"] as? Bool == true)
        #expect(json["metricsSampleIntervalMs"] as? Int == 500)
        #expect(json["replace"] as? Bool == true)
        #expect(json["replaceTimeoutMs"] as? Int == 3000)
        #expect(json["maxDurationSeconds"] as? Int == 300)
        #expect(json["idleTimeoutSeconds"] as? Int == 60)

        // Secret placeholders automatically populate env map.
        let env = try #require(json["env"] as? [String: String])
        #expect(env["A"] == "1")
        #expect(env["B"] == "2")
        #expect(env["API_KEY"] == "__MSB_SECRET_API_KEY__")
        #expect(env["SIMPLE_TOKEN"] == "__MSB_SECRET_SIMPLE_TOKEN__")

        // ImageConfig & RootDisk wire keys
        let imageConfig = try #require(json["imageConfig"] as? [String: Any])
        #expect(imageConfig["kind"] as? String == "oci")
        #expect(imageConfig["reference"] as? String == "alpine")
        let rootDisk = try #require(json["rootDisk"] as? [String: Any])
        #expect(rootDisk["kind"] as? String == "tmpfs")
        #expect(rootDisk["sizeMib"] as? Int == 128)
        #expect(rootDisk["cloneStrategy"] as? String == "reflink")

        // Init wire keys
        let initObj = try #require(json["init"] as? [String: Any])
        #expect(initObj["cmd"] as? String == "/sbin/init")
        #expect(initObj["args"] as? [String] == ["--fast", "--quiet"])

        // Patches wire keys
        let patches = try #require(json["patches"] as? [[String: Any]])
        #expect(patches.count == 8)
        #expect(patches[2]["kind"] as? String == "file")
        #expect(patches[2]["contentBase64"] as? String == binaryPatch.base64EncodedString())

        // Volumes wire keys
        let volumes = try #require(json["volumes"] as? [[String: Any]])
        #expect(volumes.count == 4)
        #expect(volumes[0]["namedMode"] as? String == "ensure-exists")
        #expect(volumes[0]["captured"] as? Bool == true)
        #expect(volumes[1]["ownedKind"] as? String == "dir")
        #expect(volumes[2]["overrideUid"] as? Int == 1000)
        #expect(volumes[3]["namedMode"] as? String == "create")
        #expect(volumes[3]["namedKind"] as? String == "disk")

        // Network wire keys
        let network = try #require(json["network"] as? [String: Any])
        #expect(network["enabled"] as? Bool == true)
        #expect(network["secretViolationAction"] as? String == "block-and-terminate")
        #expect(network["strict"] as? Bool == true)
        #expect(network["trustHostCAs"] as? Bool == true)
        let ports = try #require(network["ports"] as? [[String: Any]])
        #expect(ports.count == 4)
        #expect(ports[0]["protocol"] as? String == "tcp")
        #expect(ports[1]["bind"] as? String == "127.0.0.1")
        #expect(ports[2]["protocol"] as? String == "udp")

        let proxy = try #require(network["proxy"] as? [String: Any])
        #expect(proxy["kind"] as? String == "httpConnect")
        #expect(proxy["username"] as? String == "alice")
        #expect(proxy["passwordEnvVar"] as? String == "PROXY_PASS")

        let secrets = try #require(network["secrets"] as? [[String: Any]])
        #expect(secrets.count == 2)
        #expect(secrets[0]["allowedHosts"] as? [String] == ["api.example.com"])
        #expect(secrets[0]["allowedHostPatterns"] as? [String] == ["*.trusted.io"])
        #expect(secrets[0]["violationAction"] as? String == "block-and-log")

        let registry = try #require(json["registry"] as? [String: Any])
        let auth = try #require(registry["auth"] as? [String: Any])
        #expect(auth["kind"] as? String == "bearer")
        #expect(auth["token"] as? String == "tok")

        // Codable round-trip must preserve equality completely.
        let decoded = try JSONDecoder().decode(SandboxConfig.self, from: data)
        #expect(decoded == cfg)
    }

    @Test("disableMetricsSample encodes explicit null and proxy/policy variants round-trip")
    func disableMetricsSampleAndVariants() throws {
        let cfg = Sandbox.builder("null-metrics")
            .image("alpine")
            .disableNetwork()
            .interceptTls()
            .disableMetricsSample()
            .proxy { $0.socks4("127.0.0.1:1080").userId("u1") }
            .build()

        let data = try JSONEncoder().encode(cfg)
        let json = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])

        #expect(json.keys.contains("metricsSampleIntervalMs"))
        #expect(json["metricsSampleIntervalMs"] is NSNull)

        let network = try #require(json["network"] as? [String: Any])
        #expect(network["enabled"] as? Bool == false)
        let tls = try #require(network["tls"] as? [String: Any])
        #expect(tls["enabled"] as? Bool == true)
        #expect(tls["interceptCaCertPath"] is NSNull)
        let proxy = try #require(network["proxy"] as? [String: Any])
        #expect(proxy["kind"] as? String == "socks4")
        #expect(proxy["userId"] as? String == "u1")

        let decoded = try JSONDecoder().decode(SandboxConfig.self, from: data)
        #expect(decoded == cfg)
        #expect(decoded.metricsSampleDisabled)
        #expect(decoded.metricsSampleIntervalMs == nil)

        let socks5Cfg = Sandbox.builder("s5")
            .proxy { $0.socks5("127.0.0.1:1081").credentials("bob", password: .env("S5_PASS")) }
            .network { $0.policy(NetworkPolicy.publicOnly()) }
            .registry { $0.auth(.basic(username: "u", password: "p")) }
            .`init`("/sbin/custom-init", args: ["--arg"])
            .build()
        #expect(socks5Cfg.network.proxy?.kind == .socks5)
        #expect(socks5Cfg.network.proxy?.passwordEnvVar == "S5_PASS")
        #expect(socks5Cfg.network.policy?.rules.count == 5)
        #expect(socks5Cfg.registry?.auth == .basic(username: "u", password: "p"))
        #expect(socks5Cfg.`init`?.cmd == "/sbin/custom-init")
    }

    @Test("ExecOptionsBuilder serializes exact wire keys")
    func execOptionsBuilderWireSerialization() throws {
        let opts = ExecOptionsBuilder()
            .arg("-c")
            .args(["echo hi"])
            .cwd("/work")
            .user("1000:1000")
            .env("FOO", "bar")
            .envs(["BAZ": "qux"])
            .timeoutMilliseconds(5000)
            .stdinBytes("hello stdin")
            .tty(true)
            .ttySize(rows: 40, cols: 120)
            .rlimit("NOFILE", 1024)
            .rlimitRange("AS", soft: 100, hard: 200)
            .build()

        let data = try JSONEncoder().encode(opts)
        let json = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(json["args"] as? [String] == ["-c", "echo hi"])
        #expect(json["cwd"] as? String == "/work")
        #expect(json["user"] as? String == "1000:1000")
        #expect(json["timeoutMs"] as? Int == 5000)
        #expect(json["stdinBase64"] as? String == Data("hello stdin".utf8).base64EncodedString())
        #expect(json["tty"] as? Bool == true)
        #expect(json["rows"] as? Int == 40)
        #expect(json["cols"] as? Int == 120)
        let rlimits = try #require(json["rlimits"] as? [[String: Any]])
        #expect(rlimits.count == 2)
        #expect(rlimits[0]["resource"] as? String == "nofile")
    }
}

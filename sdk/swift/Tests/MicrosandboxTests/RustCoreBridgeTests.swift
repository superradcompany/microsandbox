import Foundation
import Testing
@testable import Microsandbox

@Suite("RustCore UniFFI Bridge")
struct RustCoreBridgeTests {
    @Test("Links sdk/uniffi and validates sandbox names, RFC 2181 network policies, and full SandboxConfig")
    func validatesNamesPoliciesAndConfigViaRust() throws {
        #expect(!RustCore.sdkVersion.isEmpty)

        try RustCore.validateSandboxName("ios-sandbox-1")

        do {
            try RustCore.validateSandboxName("")
            Issue.record("Expected empty sandbox name to fail")
        } catch let err as MicrosandboxError {
            #expect(err.code == .invalidConfig)
        }

        let validPolicyBuilder = NetworkPolicy.builder()
            .defaultDeny()
            .egress { $0.tcp().port(443).allowDomain("api.apple.com") }
        let validPolicy = validPolicyBuilder.build()
        let canonicalPolicy = try RustCore.validateNetworkPolicy(validPolicy)
        #expect(canonicalPolicy.contains("api.apple.com"))

        let invalidPolicy = NetworkPolicy.builder()
            .defaultDeny()
            .egress { $0.tcp().port(443).allowDomain("bad..domain!") }
            .build()
        do {
            _ = try RustCore.validateNetworkPolicy(invalidPolicy)
            Issue.record("Expected invalid domain to fail")
        } catch let err as MicrosandboxError {
            #expect(err.code == .networkBuilder)
        }

        let cfg = Sandbox.builder("swift-rust-core")
            .image("alpine")
            .cpus(2)
            .memory(Size.mib(256))
            .network { $0.policy(validPolicyBuilder) }
            .build()
        let canonicalConfig = try RustCore.buildSandboxConfig(cfg)
        #expect(canonicalConfig.contains("swift-rust-core"))
    }

    @Test("RustBridgeClient drives sdk/rust BridgeContext over a Swift transport callback")
    func drivesBridgeContextFromSwift() throws {
        final class RecordedCalls: @unchecked Sendable {
            private let lock = NSLock()
            private var methods: [String] = []
            func append(_ m: String) {
                lock.lock()
                defer { lock.unlock() }
                methods.append(m)
            }
            func snapshot() -> [String] {
                lock.lock()
                defer { lock.unlock() }
                return methods
            }
        }

        let recorded = RecordedCalls()
        let client = try RustBridgeClient { method, paramsJSON in
            recorded.append(method)
            switch method {
            case "msb.sandbox.create":
                return #"{"sandboxId":"sbx-swift-1","name":"swift-demo","createdAt":"2026-12-10T20:00:00Z"}"#
            case "msb.sandbox.info":
                if paramsJSON.contains("missing") {
                    throw MicrosandboxError(code: .sandboxNotFound, message: "missing")
                }
                return #"{"id":"sbx-swift-1","name":"swift-demo","status":"running","createdAt":"2026-12-10T20:00:00Z"}"#
            case "msb.sandbox.list":
                return #"{"items":[{"id":"sbx-swift-1","name":"swift-demo","status":"running"}],"nextCursor":null}"#
            case "msb.sandbox.metrics":
                return #"{"cpuPercent":3.5,"memoryBytes":8000000,"memoryLimitBytes":134217728,"uptimeMs":900}"#
            case "msb.volume.create":
                return #"{"id":"vol-swift-1","name":"appdata","kind":"dir","quotaMib":64}"#
            default:
                return "{}"
            }
        }

        let cfg = Sandbox.builder("swift-demo")
            .image("alpine")
            .cpus(1)
            .memory(Size.mib(128))
            .disableNetwork()
            .build()
        let created = try client.createSandbox(cfg)
        #expect(created.contains("swift-demo"))

        let listed = try client.listSandboxes()
        #expect(listed.contains("swift-demo"))

        let metrics = try client.sandboxMetrics(name: "swift-demo")
        #expect(metrics.contains("134217728"))

        let vol = try client.createVolume(specJSON: #"{"name":"appdata","kind":"dir","quotaMib":64}"#)
        #expect(vol.contains("appdata"))

        do {
            _ = try client.getSandbox(name: "missing")
            Issue.record("Expected missing sandbox to throw sandboxNotFound")
        } catch let err as MicrosandboxError {
            #expect(err.code == .sandboxNotFound)
        }

        let seen = recorded.snapshot()
        #expect(seen.contains("msb.sandbox.create"))
        #expect(seen.contains("msb.sandbox.metrics"))
        #expect(seen.contains("msb.volume.create"))
    }

    @Test("Sandbox.builder and RustBackedSandboxEngine run single-path through sdk/rust BridgeContext")
    func singlePathSandboxThroughRustBackedEngine() async throws {
        let mock = MockSandboxEngine()
        let rustEngine = try RustBackedSandboxEngine(wrapping: mock)

        // Invalid name is rejected by sdk/rust before touching the underlying engine.
        do {
            _ = try await Sandbox.builder("bad/slash")
                .image("alpine")
                .engine(rustEngine)
                .create()
            Issue.record("Expected invalid sandbox name to be rejected by sdk/rust")
        } catch let err as MicrosandboxError {
            #expect(err.code == .invalidConfig)
        }

        // Invalid RFC 2181 domain is rejected by microsandbox-network before touching the engine.
        do {
            _ = try await Sandbox.builder("bad-net")
                .image("alpine")
                .network {
                    $0.policy(
                        NetworkPolicy.builder()
                            .defaultDeny()
                            .egress { $0.tcp().port(443).allowDomain("bad..domain!") }
                    )
                }
                .engine(rustEngine)
                .create()
            Issue.record("Expected invalid domain to be rejected by microsandbox-network")
        } catch let err as MicrosandboxError {
            #expect(err.code == .networkBuilder)
        }

        // Empty volume name is rejected by sdk/rust.
        do {
            _ = try await Volume.builder("").engine(rustEngine).create()
            Issue.record("Expected empty volume name to be rejected by sdk/rust")
        } catch let err as MicrosandboxError {
            #expect(err.code == .invalidConfig)
        }

        // Valid Sandbox + Volume flow end-to-end through sdk/rust BridgeContext -> MockSandboxEngine.
        let sb = try await Sandbox.builder("single-path-ios")
            .image("alpine")
            .cpus(2)
            .memory(Size.mib(256))
            .disableNetwork()
            .engine(rustEngine)
            .create()
        #expect(sb.name == "single-path-ios")

        let page = try await Sandbox.list(engine: rustEngine)
        #expect(page.items.contains(where: { $0.name == "single-path-ios" }))

        let metrics = try await sb.metrics()
        #expect(metrics.memoryLimitBytes > 0)

        let vol = try await Volume.builder("single-path-vol")
            .quota(Size.mib(64))
            .engine(rustEngine)
            .create()
        #expect(vol.name == "single-path-vol")
        #expect(try await Volume.list(engine: rustEngine).contains(where: { $0.name == "single-path-vol" }))

        try await sb.stop()
        try await Sandbox.remove("single-path-ios", engine: rustEngine)
        try await Volume.remove("single-path-vol", engine: rustEngine)
    }

    @Test("Desktop macOS slice exposes LocalContext and RemoteContext through NativeRuntimeEngine")
    func nativeLocalAndCloudRuntimeEnginesInitialize() async throws {
        #expect(RustCore.hasLocalRuntime)
        #expect(RustCore.hasCloudRuntime)
        _ = isRuntimeInstalled()

        let local = try LocalContext()
        let page = try await Sandbox.list(engine: local.engine)
        #expect(page.items.count >= 0)

        let cloud = try RemoteContext(
            RemoteContextOptions(
                apiKey: "msb_test_key_123",
                url: "https://api.microsandbox.invalid"
            )
        )
        #expect(cloud.sandbox("cloud-demo").image("alpine").build().name == "cloud-demo")
    }

    @Test("NativeFrameNetworkManager runs in-process Rust SmoltcpNetwork with policy, SOCKS5 proxy, TLS MITM, and secret placeholders")
    func nativeFrameNetworkManagerBootsSmoltcpNetwork() throws {
        let manager = NativeFrameNetworkManager { _, _ in }
        let configJSON = """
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
            "value": "ghp_swift_secret_real_value",
            "allowedHosts": ["api.github.com"]
          }]
        }
        """

        let opened = try manager.openSession(configJSON: configJSON)
        defer { manager.closeSession(sessionId: opened.sessionId) }

        let data = try #require(opened.bootstrapJSON.data(using: .utf8))
        let obj = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let macBytes = try #require(obj["macBytes"] as? [Int])
        #expect(macBytes.count == 6)

        let caCertPem = try #require(obj["caCertPem"] as? String)
        #expect(caCertPem.contains("BEGIN CERTIFICATE"))

        let secretEnv = try #require(obj["secretEnv"] as? [[String: String]])
        #expect(secretEnv.count == 1)
        #expect(secretEnv[0]["key"] == "GITHUB_TOKEN")
        #expect(secretEnv[0]["value"] != "ghp_swift_secret_real_value")

        manager.pushTxFrames(sessionId: opened.sessionId, frames: [Data(repeating: 0, count: 64)])
    }
}

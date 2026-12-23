import Foundation
import Testing
@testable import Microsandbox

@Suite("RustCore UniFFI Bridge")
struct RustCoreBridgeTests {
    private func portableFixture() throws -> [String: Any] {
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<5 { root.deleteLastPathComponent() }
        let data = try Data(contentsOf: root.appendingPathComponent("packages/protocol-fixtures/portable-v1.json"))
        return try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    @Test("WebView snapshot secrets decode with a redacted value")
    func portableSnapshotSecret() throws {
        let fixture = try portableFixture()
        let snapshot = try #require(fixture["snapshot"] as? [String: Any])
        var secret = try #require(snapshot["secret"] as? [String: Any])
        #expect(secret["value"] == nil)
        secret["value"] = snapshot["webViewSecretValue"]
        let data = try JSONSerialization.data(withJSONObject: secret)
        let entry = try JSONDecoder().decode(SecretEntry.self, from: data)
        #expect(entry.value.isEmpty)
        #expect(entry.placeholder == "placeholder-token")
    }

    @Test("Network policy matches portable defaults")
    func portableDefaults() throws {
        let fixture = try portableFixture()
        let cases = try #require(fixture["policies"] as? [[String: Any]])
        let policy = NetworkPolicy.builder().build()
        #expect(policy.defaultIngress.rawValue == cases[0]["defaultIngress"] as? String)
        #expect(policy.defaultEgress.rawValue == cases[0]["defaultEgress"] as? String)
    }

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

    @Test("RustBridgeClient.releaseSandboxHandle releases retained handle tokens cleanly")
    func releaseSandboxHandleReleasesRetainedToken() throws {
        let client = try RustBridgeClient { method, _ in
            switch method {
            case "msb.sandbox.create", "msb.sandbox.start":
                return #"{"sandboxId":"sbx-release-1","name":"release-demo","createdAt":"2026-12-10T20:00:00Z"}"#
            case "msb.sandbox.info":
                return #"{"id":"sbx-release-1","name":"release-demo","status":"running","createdAt":"2026-12-10T20:00:00Z"}"#
            case "msb.sandbox.metrics":
                return #"{"cpuPercent":1.0,"memoryBytes":4096,"memoryLimitBytes":134217728,"uptimeMs":100}"#
            default:
                return "{}"
            }
        }

        let cfg = Sandbox.builder("release-demo")
            .image("alpine")
            .cpus(1)
            .memory(Size.mib(128))
            .disableNetwork()
            .build()

        func extractSandboxId(_ json: String) throws -> String {
            let data = try #require(json.data(using: .utf8))
            let obj = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
            return try #require(obj["sandboxId"] as? String)
        }

        let operations: [() throws -> String] = [
            { try client.createSandbox(cfg) },
            { try client.startSandbox(name: "release-demo") },
            { try client.getSandbox(name: "release-demo") },
        ]

        for op in operations {
            let handle = try extractSandboxId(try op())
            #expect(handle.hasPrefix("__msb_handle:"))
            let metrics = try client.sandboxMetrics(name: handle)
            #expect(metrics.contains("134217728"))

            client.releaseSandboxHandle(handle)
            // Releasing an already-released token or a plain name is a safe no-op.
            client.releaseSandboxHandle(handle)
            client.releaseSandboxHandle("release-demo")

            do {
                _ = try client.sandboxMetrics(name: handle)
                Issue.record("Expected released handle \(handle) to be rejected with sandboxNotFound")
            } catch let err as MicrosandboxError {
                #expect(err.code == .sandboxNotFound)
            }
        }
    }

    @Test("RustBackedSandboxEngine releases discarded outer rustClient handles on createSandbox and startSandbox")
    func rustBackedEngineDoesNotLeakOuterHandlesOnCreateAndStart() async throws {
        let mock = MockSandboxEngine()
        let rustEngine = try RustBackedSandboxEngine(wrapping: mock)

        let iterations = 3
        for idx in 0..<iterations {
            let name = "outer-handle-check-\(idx)"
            let cfg = Sandbox.builder(name)
                .image("alpine")
                .cpus(1)
                .memory(Size.mib(128))
                .disableNetwork()
                .build()

            let created = try await rustEngine.createSandbox(config: cfg)
            #expect(created.name == name)

            try await rustEngine.sandboxStop(sandboxId: created.sandboxId, timeoutMs: nil)

            let started = try await rustEngine.startSandbox(name: name)
            #expect(started.name == name)

            let metrics = try await rustEngine.sandboxMetrics(sandboxId: started.sandboxId)
            #expect(metrics.memoryLimitBytes == 128 * 1024 * 1024)
        }

        // Probe the next outer handle sequence number from rustClient to confirm handles
        // 1...(iterations * 2) were allocated by createSandbox/startSandbox and then released.
        let probeJSON = try await Task.detached(priority: .userInitiated) {
            try rustEngine.rustClient.getSandbox(name: "outer-handle-check-0")
        }.value
        let probeData = try #require(probeJSON.data(using: .utf8))
        let probeObj = try #require(JSONSerialization.jsonObject(with: probeData) as? [String: Any])
        let probeHandle = try #require(probeObj["sandboxId"] as? String)
        let expectedProbeSeq = iterations * 2 + 1
        #expect(probeHandle == "__msb_handle:\(expectedProbeSeq)")

        rustEngine.rustClient.releaseSandboxHandle(probeHandle)

        for seq in 1...expectedProbeSeq {
            let handle = "__msb_handle:\(seq)"
            do {
                _ = try await Task.detached(priority: .userInitiated) {
                    try rustEngine.rustClient.sandboxMetrics(name: handle)
                }.value
                Issue.record("Expected outer handle \(handle) to have been released")
            } catch let err as MicrosandboxError {
                #expect(err.code == .sandboxNotFound)
            }
        }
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

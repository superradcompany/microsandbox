import CryptoKit
import Foundation
import Network
import Testing
@testable import Microsandbox

@Suite("Cloud Services & Snapshots")
struct CloudServiceAndSnapshotTests {
    // MARK: - Unit Tests: Codable, Validation & Default Engine Guards

    @Test("ServiceInfo, ServiceStatus, ServiceTarget, and ServiceInfoPage decode enabled, disabled, detached, and unknown payloads")
    func serviceInfoDecodingAndEncoding() throws {
        let enabledJson = """
        {
          "slug": "shop",
          "url": "https://shop.example.microsandbox.dev",
          "status": "enabled",
          "target": { "sandbox": "web-1", "port": 8080 },
          "createdAt": "2026-10-26T10:00:00Z",
          "updatedAt": "2026-10-26T10:05:00Z"
        }
        """
        let enabled = try JSONDecoder().decode(ServiceInfo.self, from: Data(enabledJson.utf8))
        #expect(enabled.slug == "shop")
        #expect(enabled.url == "https://shop.example.microsandbox.dev")
        #expect(enabled.status == .enabled)
        #expect(enabled.target == ServiceTarget(sandbox: "web-1", port: 8080))
        #expect(enabled.createdAt == "2026-10-26T10:00:00Z")
        #expect(enabled.updatedAt == "2026-10-26T10:05:00Z")

        let detachedJson = """
        {
          "slug": "orphan",
          "url": "https://orphan.example.microsandbox.dev",
          "status": "detached",
          "target": null,
          "createdAt": "2026-10-26T10:00:00Z",
          "updatedAt": "2026-10-26T10:09:00Z"
        }
        """
        let detached = try JSONDecoder().decode(ServiceInfo.self, from: Data(detachedJson.utf8))
        #expect(detached.status == .detached)
        #expect(detached.target == nil)

        let unknownJson = """
        {
          "slug": "future",
          "url": "https://future.example.microsandbox.dev",
          "status": "migrating",
          "target": { "sandbox": "web-2", "port": 9000 },
          "createdAt": "2026-10-26T10:00:00Z",
          "updatedAt": "2026-10-26T10:10:00Z"
        }
        """
        let unknown = try JSONDecoder().decode(ServiceInfo.self, from: Data(unknownJson.utf8))
        #expect(unknown.status == .unknown)

        let pageJson = """
        {
          "services": [\(enabledJson), \(detachedJson)],
          "nextCursor": "cursor-page-2"
        }
        """
        let page = try JSONDecoder().decode(ServiceInfoPage.self, from: Data(pageJson.utf8))
        #expect(page.services.count == 2)
        #expect(page.services[0] == enabled)
        #expect(page.services[1] == detached)
        #expect(page.nextCursor == "cursor-page-2")
    }

    @Test("ServiceBuilder and Service.update validate missing targets and out-of-range ports before hitting the engine")
    func serviceBuilderAndPortValidation() async throws {
        let engine = MockSandboxEngine()

        // Missing target -> invalidConfig
        do {
            _ = try await Service.builder("no-target").engine(engine).create()
            Issue.record("Expected invalidConfig when ServiceBuilder has no target")
        } catch let err as MicrosandboxError {
            #expect(err.code == .invalidConfig)
            #expect(err.changed == .unchanged)
        }

        // Invalid ports -> invalidConfig
        for badPort in [0, -1, 65536, 100_000] {
            do {
                _ = try await Service.builder("bad-port")
                    .engine(engine)
                    .target("web-1", badPort)
                    .create()
                Issue.record("Expected invalidConfig for port \(badPort)")
            } catch let err as MicrosandboxError {
                #expect(err.code == .invalidConfig)
            }
        }

        // Service.update validates port bounds too
        let handle = Service(
            info: ServiceInfo(
                slug: "svc",
                url: "https://svc.example.com",
                status: .enabled,
                target: ServiceTarget(sandbox: "web-1", port: 8080),
                createdAt: "2026-10-26T10:00:00Z",
                updatedAt: "2026-10-26T10:00:00Z"
            ),
            engine: engine
        )
        for badPort in [0, -5, 70000] {
            do {
                _ = try await handle.update(sandbox: "web-2", port: badPort)
                Issue.record("Expected invalidConfig for update port \(badPort)")
            } catch let err as MicrosandboxError {
                #expect(err.code == .invalidConfig)
            }
        }
    }

    @Test("Non-cloud engines inherit default SandboxEngine Cloud Service unsupportedOperation implementations")
    func defaultEngineThrowsUnsupportedOperation() async throws {
        let mock = MockSandboxEngine()

        do {
            _ = try await Service.builder("shop").engine(mock).target("web-1", 8080).create()
            Issue.record("Expected unsupportedOperation on MockSandboxEngine")
        } catch let err as MicrosandboxError {
            #expect(err.code == .unsupportedOperation)
            #expect(err.message == "Cloud Services require a Cloud runtime.")
            #expect(err.changed == .unchanged)
        }

        do {
            _ = try await Service.get("shop", engine: mock)
            Issue.record("Expected unsupportedOperation on get")
        } catch let err as MicrosandboxError {
            #expect(err.code == .unsupportedOperation)
        }

        do {
            _ = try await Service.list(engine: mock)
            Issue.record("Expected unsupportedOperation on list")
        } catch let err as MicrosandboxError {
            #expect(err.code == .unsupportedOperation)
        }

        do {
            try await Service.remove("shop", engine: mock)
            Issue.record("Expected unsupportedOperation on remove")
        } catch let err as MicrosandboxError {
            #expect(err.code == .unsupportedOperation)
        }
    }

    // MARK: - Integration Tests: RemoteContext <-> Mock Cloud HTTP Server

    @Test("RemoteContext round-trips Service CRUD and Cloud Snapshot list/get/remove over HTTP")
    func remoteContextServicesAndSnapshotsRoundTrip() async throws {
        let server = try await MockCloudServer.start()
        defer { server.stop() }

        let remote = try RemoteContext(apiKey: "test-cloud-key", url: server.baseURL)

        // Convenience builders on RemoteContext bind to remote.engine.
        let volReq = remote.volume("assets").kind(.dir).label("env", "test").build()
        #expect(volReq.name == "assets")
        #expect(volReq.labels["env"] == "test")

        // 1. Create service via RemoteContext.service(_:)
        let created = try await remote.service("shop")
            .target("web-1", 8080)
            .create()
        #expect(created.slug == "shop")
        #expect(created.url == "https://shop.mock.microsandbox.dev")
        #expect(created.status == .enabled)
        #expect(created.target == ServiceTarget(sandbox: "web-1", port: 8080))
        #expect(created.createdAt.hasPrefix("2026-10-26T10:00:00"))
        #expect(created.cachedInfo.slug == "shop")

        // Duplicate create maps 409 service_already_exists -> .serviceAlreadyExists
        do {
            _ = try await remote.service("shop").target("web-1", 8080).create()
            Issue.record("Expected serviceAlreadyExists when creating duplicate slug")
        } catch let err as MicrosandboxError {
            #expect(err.code == .serviceAlreadyExists)
            #expect(err.changed == .unchanged)
        }

        // Create a second service so filtering & pagination are exercised.
        let api = try await Service.builder("api")
            .engine(remote.engine)
            .target("api-1", 3000)
            .create()
        #expect(api.slug == "api")
        #expect(api.target == ServiceTarget(sandbox: "api-1", port: 3000))

        // 2. Get service
        let fetched = try await Service.get("shop", engine: remote.engine)
        #expect(fetched.slug == "shop")
        #expect(fetched.target == ServiceTarget(sandbox: "web-1", port: 8080))
        #expect(fetched.status == .enabled)

        // 3. List services (filtered + paginated)
        let page1 = try await Service.list(
            options: ServiceListOptions(limit: 1),
            engine: remote.engine
        )
        #expect(page1.services.count == 1)
        #expect(page1.services[0].slug == "api")
        #expect(page1.nextCursor == "api")

        let page2 = try await Service.list(
            options: ServiceListOptions(limit: 1, cursor: page1.nextCursor),
            engine: remote.engine
        )
        #expect(page2.services.count == 1)
        #expect(page2.services[0].slug == "shop")
        #expect(page2.nextCursor == nil)

        let filtered = try await Service.list(
            options: ServiceListOptions(sandbox: "web-1"),
            engine: remote.engine
        )
        #expect(filtered.services.map(\.slug) == ["shop"])

        // 4. Update service target
        let updated = try await created.update(sandbox: "web-2", port: 9090)
        #expect(updated.slug == "shop")
        #expect(updated.status == .enabled)
        #expect(updated.target == ServiceTarget(sandbox: "web-2", port: 9090))

        // 5. Disable service (retains target)
        let disabled = try await updated.disable()
        #expect(disabled.status == .disabled)
        #expect(disabled.target == ServiceTarget(sandbox: "web-2", port: 9090))

        // 6. Refresh reflects server state without mutating prior handle
        let refreshed = try await created.refresh()
        #expect(created.status == .enabled)
        #expect(refreshed.status == .disabled)
        #expect(refreshed.target == ServiceTarget(sandbox: "web-2", port: 9090))

        // 7. Enable service
        let reenabled = try await disabled.enable()
        #expect(reenabled.status == .enabled)
        #expect(reenabled.target == ServiceTarget(sandbox: "web-2", port: 9090))

        // 8. Destroy & static remove
        try await reenabled.destroy()
        try await Service.remove("api", engine: remote.engine)
        let emptyAfterRemove = try await Service.list(engine: remote.engine)
        #expect(emptyAfterRemove.services.isEmpty)

        // 9. Structured Service error mapping (404, 422 + Retry-After, 503 service_changes_paused, 503 unknown)
        do {
            _ = try await remote.engine.getService(slug: "missing")
            Issue.record("Expected serviceNotFound for missing service")
        } catch let err as MicrosandboxError {
            #expect(err.code == .serviceNotFound)
            #expect(err.changed == .unchanged)
        }

        do {
            _ = try await remote.engine.enableService(slug: "unreachable-app")
            Issue.record("Expected serviceError for unreachable-app")
        } catch let err as MicrosandboxError {
            #expect(err.code == .serviceError)
            #expect(err.changed == .unchanged)
            let details = try #require(err.serviceError)
            #expect(details.slug == "unreachable-app")
            #expect(details.reason == "target_unreachable")
            #expect(details.changeState == "unchanged")
            #expect(details.retryAfterMs == 5000)
            #expect(details.rawCode == nil)
            #expect(details.httpStatus == nil)
        }

        do {
            _ = try await remote.engine.enableService(slug: "paused-app")
            Issue.record("Expected serviceError for paused-app")
        } catch let err as MicrosandboxError {
            #expect(err.code == .serviceError)
            #expect(err.changed == .unchanged)
            let details = try #require(err.serviceError)
            #expect(details.slug == "paused-app")
            #expect(details.reason == "service_changes_paused")
            #expect(details.changeState == "unchanged")
            #expect(details.retryAfterMs == 12_000)
            #expect(details.rawCode == nil)
            #expect(details.httpStatus == nil)
        }

        do {
            _ = try await remote.engine.enableService(slug: "unknown-app")
            Issue.record("Expected serviceError for unknown-app")
        } catch let err as MicrosandboxError {
            #expect(err.code == .serviceError)
            #expect(err.changed == .unknown)
            let details = try #require(err.serviceError)
            #expect(details.slug == "unknown-app")
            #expect(details.reason == "outcome_unknown")
            #expect(details.changeState == "unknown")
            #expect(details.retryAfterMs == nil)
            #expect(details.rawCode == nil)
            #expect(details.httpStatus == nil)
        }

        // Fail-closed ChangeState for generic runtime/io errors.
        #expect(MicrosandboxError.runtime("boom").changed == .unknown)
        #expect(MicrosandboxError.io("connection reset").changed == .unknown)

        // 10. Cloud Snapshots: list, get (by name and by ID), invalid path guard, and remove
        let snaps = try await Snapshot.list(engine: remote.engine)
        #expect(snaps.count == 1)
        let listedSnap = try #require(snaps.first)
        #expect(listedSnap.id == "11111111-2222-3333-4444-555555555555")
        #expect(listedSnap.name == "cloud-base")
        #expect(listedSnap.metadata.sourceSandbox == "build-1")
        #expect(listedSnap.metadata.scope == .disk)
        #expect(listedSnap.metadata.sizeBytes == 4096)
        #expect(listedSnap.metadata.labels == ["owner": "alice", "tier": "gold"])
        #expect(listedSnap.metadata.createdAt == "2026-05-01T12:00:00Z")
        #expect(listedSnap.metadata.config.image == "docker.io/library/python:3.12")

        let byName = try await Snapshot.get("cloud-base", engine: remote.engine)
        #expect(byName.id == listedSnap.id)
        #expect(byName.name == "cloud-base")
        #expect(byName.metadata.sourceSandbox == "build-1")
        #expect(byName.metadata.scope == .disk)
        #expect(byName.metadata.sizeBytes == 4096)
        #expect(byName.metadata.labels["owner"] == "alice")

        let byId = try await Snapshot.get(listedSnap.id, engine: remote.engine)
        #expect(byId.id == listedSnap.id)
        #expect(byId.name == "cloud-base")
        #expect(byId.metadata.sourceSandbox == "build-1")

        do {
            try await remote.engine.removeSnapshot(name: "data/subdir")
            Issue.record("Expected invalidConfig when removing snapshot with volume path")
        } catch let err as MicrosandboxError {
            #expect(err.code == .invalidConfig)
            #expect(err.changed == .unchanged)
        }

        try await Snapshot.remove("cloud-base", engine: remote.engine)
        let snapsAfterRemove = try await Snapshot.list(engine: remote.engine)
        #expect(snapsAfterRemove.isEmpty)

        // 11. Stale Snapshot handle destroy() must delete by ID only and never fall back to /by-name/
        let decoyId = "22222222-3333-4444-5555-666666666666"
        server.seedSnapshot(id: decoyId, name: listedSnap.id)

        let beforeStaleDestroyCount = server.recordedRequests().count
        do {
            try await listedSnap.destroy()
            Issue.record("Expected snapshotNotFound when destroying stale snapshot handle")
        } catch let err as MicrosandboxError {
            #expect(err.code == .snapshotNotFound)
        }

        let staleDestroyRequests = Array(server.recordedRequests().dropFirst(beforeStaleDestroyCount))
        #expect(staleDestroyRequests.count == 1)
        #expect(staleDestroyRequests[0].method == "DELETE")
        #expect(staleDestroyRequests[0].target == "/v1/snapshots/\(listedSnap.id)")
        #expect(!staleDestroyRequests.contains { $0.target.contains("/by-name/") })

        // Decoy snapshot named after the stale ID must remain intact on the server.
        let remainingSnaps = try await Snapshot.list(engine: remote.engine)
        #expect(remainingSnaps.count == 1)
        let decoySnap = try #require(remainingSnaps.first)
        #expect(decoySnap.id == decoyId)
        #expect(decoySnap.name == listedSnap.id)

        // Live handle destroy() removes by ID directly and succeeds.
        let beforeLiveDestroyCount = server.recordedRequests().count
        try await decoySnap.destroy()
        let liveDestroyRequests = Array(server.recordedRequests().dropFirst(beforeLiveDestroyCount))
        #expect(liveDestroyRequests.count == 1)
        #expect(liveDestroyRequests[0].method == "DELETE")
        #expect(liveDestroyRequests[0].target == "/v1/snapshots/\(decoyId)")
        #expect(try await Snapshot.list(engine: remote.engine).isEmpty)

        // Verify authorization header was sent on every request
        let recorded = server.recordedRequests()
        #expect(!recorded.isEmpty)
        for req in recorded {
            #expect(req.auth == "Bearer test-cloud-key")
        }
    }

    @Test("Cloud Service enable against a closed localhost port throws connectFailed with unchanged ChangeState")
    func serviceEnableConnectFailedReportsUnchanged() async throws {
        let closedPort = try allocateClosedLoopbackPort()
        let remote = try RemoteContext(
            apiKey: "test-cloud-key",
            url: "http://127.0.0.1:\(closedPort)"
        )

        do {
            _ = try await remote.engine.enableService(slug: "shop")
            Issue.record("Expected connectFailed from enableService against closed port")
        } catch let err as MicrosandboxError {
            #expect(err.code == .connectFailed)
            #expect(err.changed == .unchanged)
        }

        let handle = Service(
            info: ServiceInfo(
                slug: "shop",
                url: "https://shop.mock.microsandbox.dev",
                status: .disabled,
                target: ServiceTarget(sandbox: "web-1", port: 8080),
                createdAt: "2026-10-26T10:00:00Z",
                updatedAt: "2026-10-26T10:00:00Z"
            ),
            engine: remote.engine
        )
        do {
            _ = try await handle.enable()
            Issue.record("Expected connectFailed from Service.enable() against closed port")
        } catch let err as MicrosandboxError {
            #expect(err.code == .connectFailed)
            #expect(err.changed == .unchanged)
        }
    }

    @Test("Two-lookup replacement isolation keeps original sandbox handle bound and blocks stale snapshot")
    func twoLookupReplacementIsolation() async throws {
        let server = try await MockCloudServer.start()
        defer { server.stop() }

        server.seedSandbox(id: "sb-old", name: "two-lookup", status: "running")

        let remote = try RemoteContext(apiKey: "test-cloud-key", url: server.baseURL)

        let sb1 = try await Sandbox.get("two-lookup", engine: remote.engine)
        #expect(sb1.name == "two-lookup")

        try await sb1.stop()
        #expect(server.recordedRequests().contains {
            $0.method == "POST" && $0.target.hasPrefix("/v1/sandboxes/sb-old/stop")
        })

        // Replace "two-lookup" on the server with a distinct sandbox identity.
        server.replaceSandbox(name: "two-lookup", newId: "sb-new", status: "stopped")

        let sb2 = try await Sandbox.get("two-lookup", engine: remote.engine)
        #expect(sb2.name == "two-lookup")
        #expect(sb2.id != sb1.id)

        // Single-lookup findRunningSandbox uses `info.status` without a second status RPC.
        let beforeRunningCheck = server.recordedRequests().count
        let runningRec = try await remote.engine.findRunningSandbox(name: "two-lookup")
        #expect(runningRec == nil)
        let runningCheckRequests = Array(server.recordedRequests().dropFirst(beforeRunningCheck))
        #expect(runningCheckRequests.count == 1)
        #expect(runningCheckRequests[0].method == "GET")
        #expect(runningCheckRequests[0].target == "/v1/sandboxes/by-name/two-lookup")

        // Snapshotting the original handle MUST fail with replacement error and MUST NOT POST /v1/snapshots.
        do {
            _ = try await sb1.snapshot("should-fail")
            Issue.record("Expected replacement error when snapshotting replaced sandbox handle")
        } catch let err as MicrosandboxError {
            #expect(err.message.lowercased().contains("replaced"))
        }

        let snapshotPosts = server.recordedRequests().filter {
            $0.method == "POST" && $0.target.contains("/snapshots")
        }
        #expect(snapshotPosts.isEmpty)

        // Restarting the original handle MUST fail with replacement error and MUST NEVER mutate sb-new.
        do {
            _ = try await sb1.restart()
            Issue.record("Expected replacement error when restarting replaced sandbox handle")
        } catch let err as MicrosandboxError {
            #expect(err.message.lowercased().contains("replaced"))
        }

        let newSandboxMutations = server.recordedRequests().filter {
            $0.method == "POST" && (
                $0.target.hasPrefix("/v1/sandboxes/sb-new/start")
                    || $0.target.hasPrefix("/v1/sandboxes/sb-new/restart")
            )
        }
        #expect(newSandboxMutations.isEmpty)
    }

    @Test("Public Sandbox.getRunning uses a single lookup for stopped, missing, and running sandboxes")
    func publicGetRunningSingleLookup() async throws {
        let server = try await MockCloudServer.start()
        defer { server.stop() }

        server.seedSandbox(id: "sb-stopped", name: "stopped-sb", status: "stopped")
        server.seedSandbox(id: "sb-running", name: "running-sb", status: "running")

        let remote = try RemoteContext(apiKey: "test-cloud-key", url: server.baseURL)

        // Stopped sandbox -> .sandboxNotRunning with only 1 GET /v1/sandboxes/by-name/stopped-sb request.
        let beforeStopped = server.recordedRequests().count
        do {
            _ = try await Sandbox.getRunning("stopped-sb", engine: remote.engine)
            Issue.record("Expected sandboxNotRunning for stopped sandbox")
        } catch let err as MicrosandboxError {
            #expect(err.code == .sandboxNotRunning)
        }
        let stoppedRequests = Array(server.recordedRequests().dropFirst(beforeStopped))
        #expect(stoppedRequests.count == 1)
        #expect(stoppedRequests[0].method == "GET")
        #expect(stoppedRequests[0].target == "/v1/sandboxes/by-name/stopped-sb")

        // Missing sandbox -> .sandboxNotFound with only 1 GET /v1/sandboxes/by-name/missing-sb request.
        let beforeMissing = server.recordedRequests().count
        do {
            _ = try await Sandbox.getRunning("missing-sb", engine: remote.engine)
            Issue.record("Expected sandboxNotFound for missing sandbox")
        } catch let err as MicrosandboxError {
            #expect(err.code == .sandboxNotFound)
        }
        let missingRequests = Array(server.recordedRequests().dropFirst(beforeMissing))
        #expect(missingRequests.count == 1)
        #expect(missingRequests[0].method == "GET")
        #expect(missingRequests[0].target == "/v1/sandboxes/by-name/missing-sb")

        // Running sandbox -> succeeds with only 1 GET /v1/sandboxes/by-name/running-sb request.
        let beforeRunning = server.recordedRequests().count
        let running = try await Sandbox.getRunning("running-sb", engine: remote.engine)
        #expect(running.name == "running-sb")
        let runningRequests = Array(server.recordedRequests().dropFirst(beforeRunning))
        #expect(runningRequests.count == 1)
        #expect(runningRequests[0].method == "GET")
        #expect(runningRequests[0].target == "/v1/sandboxes/by-name/running-sb")

        // RustBackedSandboxEngine delegates HandleLifecycleEngine to the wrapped NativeRuntimeEngine.
        let wrapped = try RustBackedSandboxEngine(wrapping: remote.engine)
        let beforeWrapped = server.recordedRequests().count
        do {
            _ = try await Sandbox.getRunning("stopped-sb", engine: wrapped)
            Issue.record("Expected sandboxNotRunning through RustBackedSandboxEngine")
        } catch let err as MicrosandboxError {
            #expect(err.code == .sandboxNotRunning)
        }
        let wrappedRequests = Array(server.recordedRequests().dropFirst(beforeWrapped))
        #expect(wrappedRequests.count == 1)
        #expect(wrappedRequests[0].method == "GET")
        #expect(wrappedRequests[0].target == "/v1/sandboxes/by-name/stopped-sb")
    }

    @Test("Failed Sandbox.destroy preserves retained handle for status and retry")
    func destroy503PreservesHandleForStatusAndRetry() async throws {
        let server = try await MockCloudServer.start()
        defer { server.stop() }

        server.seedSandbox(id: "sb-flaky-1", name: "flaky-destroy", status: "stopped")
        server.failNextDestroyWith503(id: "sb-flaky-1")

        let remote = try RemoteContext(apiKey: "test-cloud-key", url: server.baseURL)
        let sb = try await Sandbox.get("flaky-destroy", engine: remote.engine)

        // First destroy fails with HTTP 503.
        do {
            try await sb.destroy()
            Issue.record("Expected error when destroy returns HTTP 503")
        } catch is MicrosandboxError {
            // Expected failure
        }

        // Handle remains valid so status() and a retry destroy() both succeed.
        let statusAfterFailure = try await sb.status()
        #expect(statusAfterFailure == .stopped)

        try await sb.destroy()

        // After destroy succeeds, the handle is released and status() fails locally with sandboxNotFound.
        let beforePostDestroyStatus = server.recordedRequests().count
        do {
            _ = try await sb.status()
            Issue.record("Expected sandboxNotFound after successful destroy")
        } catch let err as MicrosandboxError {
            #expect(err.code == .sandboxNotFound)
        }
        #expect(server.recordedRequests().count == beforePostDestroyStatus)
    }

    @Test("Releasing handles via releaseSandboxHandle, discarded getRunning, and Sandbox.deinit prevents leaks")
    func handleReleasePreventsLeaks() async throws {
        let server = try await MockCloudServer.start()
        defer { server.stop() }

        server.seedSandbox(id: "sb-stopped", name: "stopped-sb", status: "stopped")
        server.seedSandbox(id: "sb-running", name: "running-sb", status: "running")

        let remote = try RemoteContext(apiKey: "test-cloud-key", url: server.baseURL)

        // 1. Explicit releaseSandboxHandle removes the retained handle in both Swift and Rust.
        let rawRec = try #require(try await remote.engine.findSandbox(name: "running-sb"))
        remote.engine.releaseSandboxHandle(rawRec.sandboxId)
        let beforeReleasedCheck = server.recordedRequests().count
        do {
            _ = try await remote.engine.sandboxStatus(sandboxId: rawRec.sandboxId)
            Issue.record("Expected sandboxNotFound after releaseSandboxHandle")
        } catch let err as MicrosandboxError {
            #expect(err.code == .sandboxNotFound)
        }
        #expect(server.recordedRequests().count == beforeReleasedCheck)

        // 2. Discarded stopped getRunning lookup releases its intermediate handle immediately.
        let first = try await Sandbox.get("running-sb", engine: remote.engine)
        let prefix = "__msb_handle:"
        #expect(first.id.hasPrefix(prefix))
        let firstSeq = try #require(Int(first.id.dropFirst(prefix.count)))

        do {
            _ = try await Sandbox.getRunning("stopped-sb", engine: remote.engine)
            Issue.record("Expected sandboxNotRunning for stopped-sb")
        } catch let err as MicrosandboxError {
            #expect(err.code == .sandboxNotRunning)
        }

        let second = try await Sandbox.get("running-sb", engine: remote.engine)
        #expect(second.id == "\(prefix)\(firstSeq + 2)")

        let discardedHandleId = "\(prefix)\(firstSeq + 1)"
        let beforeDiscardedCheck = server.recordedRequests().count
        do {
            _ = try await remote.engine.sandboxStatus(sandboxId: discardedHandleId)
            Issue.record("Expected discarded stopped getRunning handle to be released")
        } catch let err as MicrosandboxError {
            #expect(err.code == .sandboxNotFound)
        }
        #expect(server.recordedRequests().count == beforeDiscardedCheck)

        // 3. Deallocating a Swift Sandbox automatically releases its retained handle via deinit.
        var transient: Sandbox? = try await Sandbox.get("running-sb", engine: remote.engine)
        let transientId = try #require(transient?.id)
        #expect(try await remote.engine.sandboxStatus(sandboxId: transientId) == .running)
        transient = nil

        let beforeDeinitCheck = server.recordedRequests().count
        do {
            _ = try await remote.engine.sandboxStatus(sandboxId: transientId)
            Issue.record("Expected deallocated Sandbox handle to be released by deinit")
        } catch let err as MicrosandboxError {
            #expect(err.code == .sandboxNotFound)
        }
        #expect(server.recordedRequests().count == beforeDeinitCheck)
    }

    @Test("Derived SandboxFsOps retains native sandbox handle across Sandbox deinit until fs deinits")
    func derivedFsOpsRetainsNativeHandleAcrossSandboxDeinit() async throws {
        let server = try await MockCloudServer.start()
        defer { server.stop() }

        server.seedSandbox(id: "sb-derived", name: "derived-sb", status: "running")

        let remote = try RemoteContext(apiKey: "test-cloud-key", url: server.baseURL)

        weak var weakSandbox: Sandbox?
        var handleId = ""
        var fs: SandboxFsOps?

        do {
            let sb = try await Sandbox.get("derived-sb", engine: remote.engine)
            weakSandbox = sb
            handleId = sb.id
            fs = sb.fs()
        }

        // Parent Sandbox has deallocated, while derived SandboxFsOps is still alive.
        #expect(weakSandbox == nil)
        #expect(fs != nil)

        // Native handle must STILL be retained in Rust while SandboxFsOps is held.
        #expect(try await remote.engine.sandboxStatus(sandboxId: handleId) == .running)

        // Dropping the last derived handle releases the shared SandboxHandleLease and native handle.
        fs = nil

        let beforePostReleaseCheck = server.recordedRequests().count
        do {
            _ = try await remote.engine.sandboxStatus(sandboxId: handleId)
            Issue.record("Expected sandboxNotFound after Sandbox and SandboxFsOps both deallocated")
        } catch let err as MicrosandboxError {
            #expect(err.code == .sandboxNotFound)
        }
        #expect(server.recordedRequests().count == beforePostReleaseCheck)
    }

    @Test("Derived Job, ExecHandle, and ExecSink retain SandboxHandleLease across Sandbox deinit")
    func derivedJobAndExecHandlesRetainLeaseAcrossSandboxDeinit() async throws {
        let mock = MockSandboxEngine()

        // Boot a sandbox in MockSandboxEngine with a default command so all exec/job factories work.
        let seed = try await Sandbox.builder("derived-ops")
            .engine(mock)
            .image("alpine")
            .cmd(["/bin/echo", "ok"])
            .create()
        _ = seed

        // 1. Job from execDetached / execDetachedWith / getJob
        let jobFactories: [@Sendable (Sandbox) async throws -> Job] = [
            { try await $0.execDetached("sleep", args: ["1"]) },
            { try await $0.execDetachedWith("sleep") { $0.arg("1") } },
            { sb in
                let started = try await sb.execDetached("sleep", args: ["1"])
                return try await sb.getJob(started.id)
            },
        ]

        for makeJob in jobFactories {
            weak var weakSandbox: Sandbox?
            weak var weakLease: SandboxHandleLease?
            var job: Job?

            do {
                let sb = try await Sandbox.get("derived-ops", engine: mock)
                weakSandbox = sb
                weakLease = sb.handleLease
                job = try await makeJob(sb)
            }

            #expect(weakSandbox == nil)
            #expect(weakLease != nil)
            #expect(job != nil)

            job = nil
            #expect(weakLease == nil)
        }

        // 2. ExecHandle from execStream / execStreamWith / execDefaultStream / execDefaultStreamWith / shellStream
        let execFactories: [@Sendable (Sandbox) async throws -> ExecHandle] = [
            { try await $0.execStream("echo", args: ["hi"]) },
            { try await $0.execStreamWith("echo") { $0.arg("hi") } },
            { try await $0.execDefaultStream() },
            { try await $0.execDefaultStreamWith { $0.env("K", "V") } },
            { try await $0.shellStream("echo hi") },
        ]

        for makeHandle in execFactories {
            weak var weakSandbox: Sandbox?
            weak var weakLease: SandboxHandleLease?
            var handle: ExecHandle?

            do {
                let sb = try await Sandbox.get("derived-ops", engine: mock)
                weakSandbox = sb
                weakLease = sb.handleLease
                handle = try await makeHandle(sb)
            }

            #expect(weakSandbox == nil)
            #expect(weakLease != nil)

            // Taking stdin transfers the shared lease to ExecSink so dropping ExecHandle still keeps it alive.
            var sink = await handle?.takeStdin()
            #expect(sink != nil)

            handle = nil
            #expect(weakLease != nil)

            sink = nil
            #expect(weakLease == nil)
        }
    }
}

/// Bind an ephemeral TCP socket on `127.0.0.1:0`, capture its port, and immediately close it
/// so subsequent connections fail immediately with `ECONNREFUSED`.
private func allocateClosedLoopbackPort() throws -> UInt16 {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else {
        throw MicrosandboxError.io("socket() failed with errno \(errno)")
    }
    defer { _ = close(fd) }

    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = 0
    addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

    let bindResult = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPtr in
            bind(fd, sockaddrPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard bindResult == 0 else {
        throw MicrosandboxError.io("bind() failed with errno \(errno)")
    }

    var boundAddr = sockaddr_in()
    var addrLen = socklen_t(MemoryLayout<sockaddr_in>.size)
    let nameResult = withUnsafeMutablePointer(to: &boundAddr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPtr in
            getsockname(fd, sockaddrPtr, &addrLen)
        }
    }
    guard nameResult == 0 else {
        throw MicrosandboxError.io("getsockname() failed with errno \(errno)")
    }

    return UInt16(bigEndian: boundAddr.sin_port)
}

// MARK: - Local Loopback Mock Cloud HTTP Server

private final class MockCloudServer: @unchecked Sendable {
    struct RecordedRequest: Sendable {
        let method: String
        let target: String
        let auth: String?
    }

    private struct StoredService {
        var slug: String
        var url: String
        var status: String
        var sandbox: String?
        var port: Int?
        var createdAt: String
        var updatedAt: String

        func toJSON() -> [String: Any] {
            var obj: [String: Any] = [
                "slug": slug,
                "url": url,
                "status": status,
                "created_at": createdAt,
                "updated_at": updatedAt,
            ]
            if let sandbox, let port {
                obj["target"] = ["sandbox": sandbox, "port": port]
            } else {
                obj["target"] = NSNull()
            }
            return obj
        }
    }

    private struct StoredSnapshot {
        let id: String
        let name: String
        let payload: Data
    }

    private struct StoredSandbox {
        let id: String
        let name: String
        var status: String

        func toJSON() -> [String: Any] {
            [
                "id": id,
                "org_id": "org-uuid-1",
                "name": name,
                "slug": name,
                "status": status,
                "ephemeral": false,
                "created_at": "2026-06-01T12:00:00Z",
            ]
        }
    }

    private let listener: NWListener
    private let queue = DispatchQueue(label: "test.msb.mock.cloud")
    private let lock = NSLock()
    private var connections: [NWConnection] = []
    private var services: [String: StoredService] = [:]
    private var snapshots: [StoredSnapshot] = []
    private var sandboxesById: [String: StoredSandbox] = [:]
    private var sandboxIdByName: [String: String] = [:]
    private var remaining503DestroyById: [String: Int] = [:]
    private var requests: [RecordedRequest] = []
    private var _port: UInt16 = 0

    var port: UInt16 { lock.withLock { _port } }
    var baseURL: String { "http://127.0.0.1:\(port)" }

    private init(listener: NWListener) {
        self.listener = listener
        self.snapshots = [Self.makeSeedCloudSnapshot()]
    }

    static func start() async throws -> MockCloudServer {
        let listener = try NWListener(using: .tcp, on: .any)
        let server = MockCloudServer(listener: listener)

        final class ResumeOnce: @unchecked Sendable {
            private let lock = NSLock()
            private var cont: CheckedContinuation<UInt16, any Error>?

            init(_ cont: CheckedContinuation<UInt16, any Error>) {
                self.cont = cont
            }

            func resume(returning port: UInt16) {
                let c = lock.withLock { () -> CheckedContinuation<UInt16, any Error>? in
                    let existing = cont
                    cont = nil
                    return existing
                }
                c?.resume(returning: port)
            }

            func resume(throwing error: any Error) {
                let c = lock.withLock { () -> CheckedContinuation<UInt16, any Error>? in
                    let existing = cont
                    cont = nil
                    return existing
                }
                c?.resume(throwing: error)
            }
        }

        let boundPort: UInt16 = try await withCheckedThrowingContinuation { cont in
            let once = ResumeOnce(cont)
            listener.newConnectionHandler = { [weak server] conn in
                server?.accept(conn)
            }
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if let p = listener.port?.rawValue {
                        once.resume(returning: p)
                    }
                case .failed(let err):
                    once.resume(throwing: err)
                default:
                    break
                }
            }
            listener.start(queue: server.queue)
        }

        server.lock.withLock { server._port = boundPort }
        return server
    }

    func stop() {
        listener.cancel()
        let active = lock.withLock { () -> [NWConnection] in
            let c = connections
            connections.removeAll()
            return c
        }
        for conn in active { conn.cancel() }
    }

    func recordedRequests() -> [RecordedRequest] {
        lock.withLock { requests }
    }

    func seedSnapshot(id: String, name: String) {
        lock.withLock {
            snapshots.append(Self.makeCloudSnapshot(id: id, name: name))
        }
    }

    func seedSandbox(id: String, name: String, status: String) {
        lock.withLock {
            sandboxesById[id] = StoredSandbox(id: id, name: name, status: status)
            sandboxIdByName[name] = id
        }
    }

    func replaceSandbox(name: String, newId: String, status: String) {
        lock.withLock {
            sandboxesById[newId] = StoredSandbox(id: newId, name: name, status: status)
            sandboxIdByName[name] = newId
        }
    }

    func failNextDestroyWith503(id: String, count: Int = 1) {
        lock.withLock {
            remaining503DestroyById[id] = count
        }
    }

    private func accept(_ conn: NWConnection) {
        lock.withLock { connections.append(conn) }
        conn.start(queue: queue)
        readHTTPRequest(on: conn, buffer: Data())
    }

    private func readHTTPRequest(on conn: NWConnection, buffer: Data) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, _ in
            guard let self else { return }
            var acc = buffer
            if let data { acc.append(data) }

            let headerSep = Data("\r\n\r\n".utf8)
            if let sepRange = acc.range(of: headerSep) {
                let headerData = acc[..<sepRange.lowerBound]
                let headerText = String(decoding: headerData, as: UTF8.self)
                let lines = headerText.components(separatedBy: "\r\n")
                var contentLength = 0
                for line in lines.dropFirst() {
                    if let colon = line.firstIndex(of: ":") {
                        let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                        let val = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                        if key == "content-length", let len = Int(val) {
                            contentLength = len
                        }
                    }
                }
                let bodyStart = sepRange.upperBound
                if acc.count - bodyStart >= contentLength {
                    let bodyData = Data(acc[bodyStart..<(bodyStart + contentLength)])
                    let response = self.handleHTTP(headerText: headerText, body: bodyData)
                    conn.send(content: response, completion: .contentProcessed { _ in
                        conn.cancel()
                    })
                    return
                }
            }

            if isComplete {
                conn.cancel()
            } else {
                self.readHTTPRequest(on: conn, buffer: acc)
            }
        }
    }

    private func handleHTTP(headerText: String, body: Data) -> Data {
        let lines = headerText.components(separatedBy: "\r\n")
        let reqLine = (lines.first ?? "").split(separator: " ")
        let method = reqLine.count > 0 ? String(reqLine[0]) : "GET"
        let rawTarget = reqLine.count > 1 ? String(reqLine[1]) : "/"

        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            if let colon = line.firstIndex(of: ":") {
                let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                let val = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                headers[key] = val
            }
        }

        let comps = URLComponents(string: "http://127.0.0.1\(rawTarget)")
        let path = comps?.path ?? rawTarget
        let queryItems = comps?.queryItems ?? []

        lock.withLock {
            requests.append(RecordedRequest(method: method, target: rawTarget, auth: headers["authorization"]))
        }

        return lock.withLock {
            route(method: method, path: path, queryItems: queryItems, body: body)
        }
    }

    private func route(method: String, path: String, queryItems: [URLQueryItem], body: Data) -> Data {
        // MARK: Services
        if path == "/v1/services" && method == "POST" {
            guard let json = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
                  let slug = json["slug"] as? String,
                  let target = json["target"] as? [String: Any],
                  let sandbox = target["sandbox"] as? String,
                  let port = (target["port"] as? NSNumber)?.intValue else {
                return httpError(400, code: "invalid_request", message: "invalid create service body")
            }
            if services[slug] != nil {
                return httpError(409, code: "service_already_exists", message: "slug already exists")
            }
            let stored = StoredService(
                slug: slug,
                url: "https://\(slug).mock.microsandbox.dev",
                status: "enabled",
                sandbox: sandbox,
                port: port,
                createdAt: "2026-10-26T10:00:00Z",
                updatedAt: "2026-10-26T10:00:00Z"
            )
            services[slug] = stored
            return httpJSON(201, object: stored.toJSON())
        }

        if path == "/v1/services" && method == "GET" {
            let sandboxFilter = queryItems.first { $0.name == "sandbox" }?.value
            let cursor = queryItems.first { $0.name == "cursor" }?.value
            let limit = queryItems.first { $0.name == "limit" }?.value.flatMap(Int.init) ?? 20

            var ordered = services.values.sorted { $0.slug < $1.slug }
            if let sandboxFilter {
                ordered = ordered.filter { $0.sandbox == sandboxFilter }
            }
            if let cursor {
                ordered = ordered.filter { $0.slug > cursor }
            }
            let slice = Array(ordered.prefix(limit))
            let hasMore = ordered.count > slice.count
            let nextCursor: Any = hasMore ? (slice.last?.slug ?? NSNull()) : NSNull()
            return httpJSON(200, object: [
                "data": slice.map { $0.toJSON() },
                "next_cursor": nextCursor,
                "has_more": hasMore,
            ])
        }

        if path.hasPrefix("/v1/services/") {
            let suffix = String(path.dropFirst("/v1/services/".count))
            let parts = suffix.split(separator: "/").map(String.init)
            if parts.count == 1 {
                let slug = parts[0]
                switch method {
                case "GET":
                    guard let svc = services[slug] else {
                        return httpError(404, code: "service_not_found", message: "not found")
                    }
                    return httpJSON(200, object: svc.toJSON())
                case "PATCH":
                    guard var svc = services[slug] else {
                        return httpError(404, code: "service_not_found", message: "not found")
                    }
                    if let json = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
                       let target = json["target"] as? [String: Any],
                       let sandbox = target["sandbox"] as? String,
                       let port = (target["port"] as? NSNumber)?.intValue {
                        svc.sandbox = sandbox
                        svc.port = port
                        svc.status = "enabled"
                        svc.updatedAt = "2026-10-26T10:05:00Z"
                        services[slug] = svc
                        return httpJSON(200, object: svc.toJSON())
                    }
                    return httpError(400, code: "invalid_request", message: "missing target")
                case "DELETE":
                    guard services.removeValue(forKey: slug) != nil else {
                        return httpError(404, code: "service_not_found", message: "not found")
                    }
                    return httpNoContent()
                default:
                    break
                }
            } else if parts.count == 2 && method == "POST" {
                let slug = parts[0]
                let action = parts[1]
                if action == "enable" && slug == "unreachable-app" {
                    return httpError(
                        422,
                        code: "target_unreachable",
                        message: "target unreachable",
                        extraHeaders: ["Retry-After": "5"]
                    )
                }
                if action == "enable" && slug == "paused-app" {
                    return httpError(
                        503,
                        code: "service_changes_paused",
                        message: "paused",
                        extraHeaders: ["Retry-After": "12"]
                    )
                }
                if action == "enable" && slug == "unknown-app" {
                    return httpError(
                        503,
                        code: "internal_error",
                        message: "upstream timeout"
                    )
                }
                guard var svc = services[slug] else {
                    return httpError(404, code: "service_not_found", message: "not found")
                }
                if action == "disable" {
                    svc.status = "disabled"
                    svc.updatedAt = "2026-10-26T10:06:00Z"
                    services[slug] = svc
                    return httpJSON(200, object: svc.toJSON())
                }
                if action == "enable" {
                    svc.status = "enabled"
                    svc.updatedAt = "2026-10-26T10:07:00Z"
                    services[slug] = svc
                    return httpJSON(200, object: svc.toJSON())
                }
            }
        }

        // MARK: Sandboxes
        if path.hasPrefix("/v1/sandboxes/by-name/") {
            let name = String(path.dropFirst("/v1/sandboxes/by-name/".count))
            if method == "GET" {
                guard let id = sandboxIdByName[name], let sb = sandboxesById[id] else {
                    return httpError(404, code: "sandbox_not_found", message: "sandbox not found")
                }
                return httpJSON(200, object: sb.toJSON())
            }
        }

        if path.hasPrefix("/v1/sandboxes/") {
            let suffix = String(path.dropFirst("/v1/sandboxes/".count))
            let parts = suffix.split(separator: "/").map(String.init)
            if parts.count == 1 && method == "GET" {
                let id = parts[0]
                guard let sb = sandboxesById[id] else {
                    return httpError(404, code: "sandbox_not_found", message: "sandbox not found")
                }
                return httpJSON(200, object: sb.toJSON())
            }
            if parts.count == 1 && method == "DELETE" {
                let id = parts[0]
                if let remaining = remaining503DestroyById[id], remaining > 0 {
                    remaining503DestroyById[id] = remaining - 1
                    return httpError(503, code: "unavailable", message: "temporary outage")
                }
                guard let removed = sandboxesById.removeValue(forKey: id) else {
                    return httpError(404, code: "sandbox_not_found", message: "sandbox not found")
                }
                if sandboxIdByName[removed.name] == id {
                    sandboxIdByName.removeValue(forKey: removed.name)
                }
                return httpJSON(200, object: ["message": "deleted"])
            }
            if parts.count == 2 && parts[1] == "stop" && method == "POST" {
                let id = parts[0]
                guard var sb = sandboxesById[id] else {
                    return httpError(404, code: "sandbox_not_found", message: "sandbox not found")
                }
                sb.status = "stopped"
                sandboxesById[id] = sb
                return httpJSON(200, object: sb.toJSON())
            }
            if parts.count == 2 && (parts[1] == "start" || parts[1] == "restart") && method == "POST" {
                let id = parts[0]
                guard var sb = sandboxesById[id] else {
                    return httpError(404, code: "sandbox_not_found", message: "sandbox not found")
                }
                sb.status = "running"
                sandboxesById[id] = sb
                return httpJSON(200, object: sb.toJSON())
            }
        }

        // MARK: Snapshots
        if path == "/v1/snapshots" && method == "GET" {
            let items = snapshots.compactMap { try? JSONSerialization.jsonObject(with: $0.payload) }
            return httpJSON(200, object: [
                "data": items,
                "next_cursor": NSNull(),
                "has_more": false,
            ])
        }

        if path.hasPrefix("/v1/snapshots/by-name/") {
            let name = String(path.dropFirst("/v1/snapshots/by-name/".count))
            if method == "GET" {
                guard let snap = snapshots.first(where: { $0.name == name }) else {
                    return httpError(404, code: "snapshot_not_found", message: "not found")
                }
                return httpRawJSON(200, body: snap.payload)
            }
            if method == "DELETE" {
                let before = snapshots.count
                snapshots.removeAll { $0.name == name }
                return snapshots.count < before
                    ? httpNoContent()
                    : httpError(404, code: "snapshot_not_found", message: "not found")
            }
        }

        if path.hasPrefix("/v1/snapshots/") {
            let id = String(path.dropFirst("/v1/snapshots/".count))
            if method == "GET" {
                guard let snap = snapshots.first(where: { $0.id == id }) else {
                    return httpError(404, code: "snapshot_not_found", message: "not found")
                }
                return httpRawJSON(200, body: snap.payload)
            }
            if method == "DELETE" {
                let before = snapshots.count
                snapshots.removeAll { $0.id == id }
                return snapshots.count < before
                    ? httpNoContent()
                    : httpError(404, code: "snapshot_not_found", message: "not found")
            }
        }

        return httpError(404, code: "not_found", message: "unhandled \(method) \(path)")
    }

    private func httpJSON(
        _ status: Int,
        object: Any,
        extraHeaders: [String: String] = [:]
    ) -> Data {
        let body = (try? JSONSerialization.data(withJSONObject: object)) ?? Data("{}".utf8)
        return httpRawJSON(status, body: body, extraHeaders: extraHeaders)
    }

    private func httpRawJSON(
        _ status: Int,
        body: Data,
        extraHeaders: [String: String] = [:]
    ) -> Data {
        let reason = statusReason(status)
        var header = "HTTP/1.1 \(status) \(reason)\r\nContent-Type: application/json\r\n"
        for (name, value) in extraHeaders.sorted(by: { $0.key < $1.key }) {
            header += "\(name): \(value)\r\n"
        }
        header += "Content-Length: \(body.count)\r\nConnection: close\r\n\r\n"
        var out = Data(header.utf8)
        out.append(body)
        return out
    }

    private func httpNoContent() -> Data {
        Data("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8)
    }

    private func httpError(
        _ status: Int,
        code: String,
        message: String,
        extraHeaders: [String: String] = [:]
    ) -> Data {
        httpJSON(status, object: [
            "error": [
                "code": code,
                "message": message,
                "details": NSNull(),
            ],
        ], extraHeaders: extraHeaders)
    }

    private func statusReason(_ status: Int) -> String {
        switch status {
        case 200: return "OK"
        case 201: return "Created"
        case 204: return "No Content"
        case 400: return "Bad Request"
        case 404: return "Not Found"
        case 409: return "Conflict"
        case 422: return "Unprocessable Entity"
        case 503: return "Service Unavailable"
        default: return "Error"
        }
    }

    private static func makeSeedCloudSnapshot() -> StoredSnapshot {
        makeCloudSnapshot(
            id: "11111111-2222-3333-4444-555555555555",
            name: "cloud-base"
        )
    }

    private static func makeCloudSnapshot(id snapId: String, name: String) -> StoredSnapshot {
        // Canonical schema-1 Cloud disk snapshot descriptor (fields in declaration order, keys sorted).
        let canonicalManifest = #"{"schema":1,"artifact":"snapshot","scope":"disk","created_at":"2026-05-01T12:00:00Z","parent":null,"image":{"ref":"docker.io/library/python:3.12","manifest_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"source_sandbox":"build-1","state":{"kind":"file","format":"raw","fstype":"ext4","upper":{"file":"upper.ext4","size_bytes":4096,"integrity":null}},"labels":{"owner":"alice","tier":"gold"},"extensions":{},"requires":[]}"#
        let hash = SHA256.hash(data: Data(canonicalManifest.utf8))
        let digest = "sha256:" + hash.map { String(format: "%02x", $0) }.joined()
        let payloadStr = """
        {
          "kind": "disk",
          "name": "\(name)",
          "location": { "type": "managed", "id": "\(snapId)" },
          "sandbox_id": "sbx-cloud-1",
          "digest": "\(digest)",
          "size_bytes": 4096,
          "labels": { "owner": "alice", "tier": "gold" },
          "created_at": "2026-05-01T12:00:00Z",
          "manifest": \(canonicalManifest)
        }
        """
        return StoredSnapshot(id: snapId, name: name, payload: Data(payloadStr.utf8))
    }
}

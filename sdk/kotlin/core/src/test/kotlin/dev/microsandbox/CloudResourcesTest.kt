package dev.microsandbox

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import java.lang.ref.Reference
import java.lang.ref.ReferenceQueue
import java.lang.ref.WeakReference
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertFailsWith

class CloudResourcesTest {
    private fun isNativeLibraryLoaded(): Boolean {
        return try {
            RustCore.version().isNotEmpty()
        } catch (_: UnsatisfiedLinkError) {
            false
        }
    }

    @Test
    fun decodesServiceInfoAndCloudDiskSnapshotMetadata() {
        val enabledJson = JsonCodec.parseObject(
            """
            {
              "slug": "shop",
              "url": "https://shop.example.microsandbox.dev",
              "status": "enabled",
              "target": { "sandbox": "web-1", "port": 8080 },
              "createdAt": "2026-10-26T10:00:00Z",
              "updatedAt": "2026-10-26T10:05:00Z"
            }
            """.trimIndent(),
        )
        val enabled = ServiceInfo.fromJson(enabledJson)
        assertEquals("shop", enabled.slug)
        assertEquals("https://shop.example.microsandbox.dev", enabled.url)
        assertEquals(ServiceStatus.ENABLED, enabled.status)
        assertEquals(ServiceTarget("web-1", 8080), enabled.target)
        assertEquals("2026-10-26T10:00:00Z", enabled.createdAtIso)
        assertEquals("2026-10-26T10:05:00Z", enabled.updatedAtIso)

        val detachedJson = JsonCodec.parseObject(
            """
            {
              "slug": "detached-svc",
              "url": "https://detached-svc.example.microsandbox.dev",
              "status": "detached",
              "target": null
            }
            """.trimIndent(),
        )
        val detached = ServiceInfo.fromJson(detachedJson)
        assertEquals(ServiceStatus.DETACHED, detached.status)
        assertNull(detached.target)
        assertNull(detached.createdAtIso)
        assertNull(detached.updatedAtIso)

        val unknownJson = JsonCodec.parseObject(
            """
            {
              "slug": "future-svc",
              "url": "https://future-svc.example.microsandbox.dev",
              "status": "draining"
            }
            """.trimIndent(),
        )
        assertEquals(ServiceStatus.UNKNOWN, ServiceInfo.fromJson(unknownJson).status)

        val cloudSnapshotJson = JsonCodec.parseObject(
            """
            {
              "id": "11111111-2222-3333-4444-555555555555",
              "checkpointId": "abc123",
              "reference": "11111111-2222-3333-4444-555555555555",
              "imageRef": "docker.io/library/python:3.12",
              "group": "base-snap",
              "name": "base-snap",
              "sourceSandbox": "",
              "sizeBytes": 4096,
              "scope": "disk",
              "labels": { "env": "prod", "owner": "alice" },
              "createdAt": "2026-05-01T12:00:00Z",
              "config": { "name": "base-snap", "image": "docker.io/library/python:3.12", "runtime": "cloud" }
            }
            """.trimIndent(),
        )
        val snapMeta = SnapshotMetadata.fromJson(cloudSnapshotJson)
        assertEquals("11111111-2222-3333-4444-555555555555", snapMeta.id)
        assertEquals("base-snap", snapMeta.name)
        assertEquals("disk", snapMeta.scope)
        assertEquals(4096L, snapMeta.sizeBytes)
        assertEquals(mapOf("env" to "prod", "owner" to "alice"), snapMeta.labels)
        assertEquals("2026-05-01T12:00:00Z", snapMeta.createdAtIso)
        assertEquals("cloud", snapMeta.configJson?.string("runtime"))

        // SnapshotCaptureOptions keeps its exact HEAD form: non-nullable Boolean `full = true`
        // and zero-arg `toJson()` emitting `full`.
        val defaultOpts = SnapshotCaptureOptions()
        val defaultFullValue: Boolean = defaultOpts.full
        assertTrue(defaultFullValue)
        assertEquals(true, defaultOpts.toJson().bool("full"))

        val labeledOpts = SnapshotCaptureOptions().label("env", "ci")
        assertTrue(labeledOpts.full)
        assertEquals(true, labeledOpts.toJson().bool("full"))

        val explicitFull = SnapshotCaptureOptions(full = false).full(true)
        assertTrue(explicitFull.full)
        assertEquals(true, explicitFull.toJson().bool("full"))

        val explicitDisk = SnapshotCaptureOptions().full(false)
        assertFalse(explicitDisk.full)
        assertEquals(false, explicitDisk.toJson().bool("full"))

        val copiedFull = SnapshotCaptureOptions(full = false).copy(full = true)
        assertTrue(copiedFull.full)
        assertEquals(true, copiedFull.toJson().bool("full"))
    }

    @Test
    fun validatesServiceBuilderTargetAndPortsAndDefaultEngineUnsupported() = runTest {
        val defaultEngine = object : SandboxEngine {
            override suspend fun hostCapabilities(): HostCapabilities = error("unused")
            override suspend fun createSandbox(config: SandboxConfig): SandboxCreateResult = error("unused")
            override suspend fun resumeSandbox(config: SandboxConfig, snapshotId: String): SandboxCreateResult = error("unused")
            override suspend fun sandboxInfo(sandboxId: String): SandboxInfo = error("unused")
            override suspend fun sandboxStatus(sandboxId: String): SandboxStatus = error("unused")
            override suspend fun sandboxConfig(sandboxId: String): JsonObject = error("unused")
            override suspend fun sandboxMetrics(sandboxId: String): SandboxMetrics = error("unused")
            override suspend fun sandboxLogs(sandboxId: String, options: LogReadOptions): List<LogEntry> = error("unused")
            override suspend fun sandboxPing(sandboxId: String): SandboxPingResult = error("unused")
            override suspend fun sandboxTouch(sandboxId: String): SandboxTouchResult = error("unused")
            override suspend fun sandboxModify(sandboxId: String, options: ModifyOptions): SandboxModificationPlan = error("unused")
            override suspend fun sandboxSnapshot(sandboxId: String, group: String, options: SnapshotCaptureOptions): SnapshotMetadata = error("unused")
            override suspend fun sandboxFork(sandboxId: String, newName: String): SandboxCreateResult = error("unused")
            override suspend fun sandboxSuspend(sandboxId: String, snapshotId: String): SuspendResult = error("unused")
            override suspend fun sandboxRestart(sandboxId: String): SandboxCreateResult = error("unused")
            override suspend fun sandboxStop(sandboxId: String, timeoutMs: Long?) = error("unused")
            override suspend fun sandboxDestroy(sandboxId: String) = error("unused")
            override suspend fun listSandboxes(): SandboxPage = error("unused")
            override suspend fun removeSandbox(name: String) = error("unused")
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
            override suspend fun listSnapshots(): List<SnapshotMetadata> = error("unused")
            override suspend fun getSnapshot(nameOrGroup: String): SnapshotMetadata = error("unused")
            override suspend fun removeSnapshot(nameOrGroup: String) = error("unused")
            override suspend fun restoreSnapshot(snapshotNameOrId: String, overrides: RestoreOverrides): SandboxCreateResult = error("unused")
            override fun close() {}
        }

        val missingTarget = assertFailsWith<InvalidConfigException> {
            Service.builder("no-target", defaultEngine).create()
        }
        assertEquals(ChangeState.UNCHANGED, missingTarget.changed)
        assertFailsWith<InvalidConfigException> {
            Service.builder("bad-port-zero", defaultEngine).target("web-1", 0).create()
        }
        assertFailsWith<InvalidConfigException> {
            Service.builder("bad-port-high", defaultEngine).target("web-1", 65536).create()
        }
        val unsupported = assertFailsWith<UnsupportedOperationMicrosandboxException> {
            Service.builder("shop", defaultEngine).target("web-1", 8080).create()
        }
        assertEquals(ChangeState.UNCHANGED, unsupported.changed)
        assertEquals(ChangeState.UNCHANGED, ConnectionFailedException("refused").changed)
        assertEquals(ChangeState.UNCHANGED, NetworkBuilderException("bad rule").changed)
        assertEquals(ChangeState.UNCHANGED, SandboxNotFoundException("box").changed)
        assertEquals(ChangeState.UNKNOWN, SandboxRuntimeException("boom").changed)
        assertFailsWith<UnsupportedOperationMicrosandboxException> {
            Service.get("shop", defaultEngine)
        }
        assertFailsWith<UnsupportedOperationMicrosandboxException> {
            Service.list(engine = defaultEngine)
        }
        assertFailsWith<UnsupportedOperationMicrosandboxException> {
            Service.remove("shop", defaultEngine)
        }
    }

    @Test
    fun cloudServiceCrudEndToEndOverNativeBridge() {
        assumeTrue(isNativeLibraryLoaded(), "libmicrosandbox_uniffi not present on java.library.path")
        assumeTrue(RustCore.hasCloudRuntime(), "libmicrosandbox_uniffi built without cloud feature")

        data class FakeServiceState(
            val slug: String,
            val url: String,
            var status: String,
            var targetSandbox: String?,
            var targetPort: Int?,
            val createdAt: String,
            var updatedAt: String,
        ) {
            fun toWireJson(): String = jsonObject {
                put("slug", slug)
                put("url", url)
                put("status", status)
                if (targetSandbox != null && targetPort != null) {
                    put(
                        "target",
                        jsonObject {
                            put("sandbox", targetSandbox!!)
                            put("port", targetPort!!)
                        },
                    )
                } else {
                    putNull("target")
                }
                put("created_at", createdAt)
                put("updated_at", updatedAt)
            }.toJsonString()
        }

        val services = ConcurrentHashMap<String, FakeServiceState>()
        val requests = CopyOnWriteArrayList<String>()

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/v1/services") { exchange ->
            val method = exchange.requestMethod
            val path = exchange.requestURI.path
            val query = exchange.requestURI.rawQuery
            val auth = exchange.requestHeaders.getFirst("Authorization")
            requests.add(if (query.isNullOrEmpty()) "$method $path" else "$method $path?$query")

            if (auth != "Bearer msb_test_cloud_key") {
                sendJson(exchange, 401, """{"error":{"code":"unauthorized","message":"bad key"}}""")
                return@createContext
            }

            val body = exchange.requestBody.readBytes().toString(StandardCharsets.UTF_8)

            when {
                method == "POST" && path == "/v1/services" -> {
                    val req = JsonCodec.parseObject(body)
                    val slug = req.requireString("slug")
                    if (services.containsKey(slug)) {
                        sendJson(
                            exchange,
                            409,
                            """{"error":{"code":"service_already_exists","message":"service \"$slug\" already exists"}}""",
                        )
                        return@createContext
                    }
                    val target = req.obj("target")!!
                    val created = FakeServiceState(
                        slug = slug,
                        url = "https://$slug.test.microsandbox.dev",
                        status = "enabled",
                        targetSandbox = target.requireString("sandbox"),
                        targetPort = target.int("port")!!,
                        createdAt = "2026-10-26T10:00:00Z",
                        updatedAt = "2026-10-26T10:00:00Z",
                    )
                    services[slug] = created
                    sendJson(exchange, 201, created.toWireJson())
                }

                method == "GET" && path == "/v1/services" -> {
                    val params = parseQueryParams(query)
                    val sandboxFilter = params["sandbox"]
                    val filtered = services.values
                        .filter { sandboxFilter == null || it.targetSandbox == sandboxFilter }
                        .sortedBy { it.slug }
                    val dataJson = filtered.joinToString(",") { it.toWireJson() }
                    val nextCursor = if (params["cursor"] == null && filtered.isNotEmpty()) "\"next-page-1\"" else "null"
                    sendJson(exchange, 200, """{"data":[$dataJson],"next_cursor":$nextCursor,"has_more":false}""")
                }

                method == "GET" && path.startsWith("/v1/services/") -> {
                    val slug = path.removePrefix("/v1/services/")
                    val found = services[slug]
                    if (found == null) {
                        sendJson(exchange, 404, """{"error":{"code":"service_not_found","message":"not found"}}""")
                    } else {
                        sendJson(exchange, 200, found.toWireJson())
                    }
                }

                method == "PATCH" && path.startsWith("/v1/services/") -> {
                    val slug = path.removePrefix("/v1/services/")
                    val found = services[slug]
                    if (found == null) {
                        sendJson(exchange, 404, """{"error":{"code":"service_not_found","message":"not found"}}""")
                    } else {
                        val req = JsonCodec.parseObject(body)
                        val target = req.obj("target")!!
                        found.targetSandbox = target.requireString("sandbox")
                        found.targetPort = target.int("port")!!
                        found.updatedAt = "2026-10-26T10:05:00Z"
                        sendJson(exchange, 200, found.toWireJson())
                    }
                }

                method == "POST" && path.endsWith("/disable") -> {
                    val slug = path.removePrefix("/v1/services/").removeSuffix("/disable")
                    val found = services[slug]
                    if (found == null) {
                        sendJson(exchange, 404, """{"error":{"code":"service_not_found","message":"not found"}}""")
                    } else {
                        found.status = "disabled"
                        found.updatedAt = "2026-10-26T10:06:00Z"
                        sendJson(exchange, 200, found.toWireJson())
                    }
                }

                method == "POST" && path.endsWith("/enable") -> {
                    val slug = path.removePrefix("/v1/services/").removeSuffix("/enable")
                    when (slug) {
                        "unreachable-app" -> sendJson(
                            exchange,
                            422,
                            """{"error":{"code":"target_unreachable","message":"target unreachable"}}""",
                            extraHeaders = mapOf("Retry-After" to "5"),
                        )
                        "paused-app" -> sendJson(
                            exchange,
                            503,
                            """{"error":{"code":"service_changes_paused","message":"service changes paused"}}""",
                            extraHeaders = mapOf("Retry-After" to "12"),
                        )
                        "unknown-app" -> sendJson(
                            exchange,
                            503,
                            """{"error":{"code":"internal_error","message":"upstream timeout"}}""",
                        )
                        else -> {
                            val found = services[slug]
                            if (found == null) {
                                sendJson(exchange, 404, """{"error":{"code":"service_not_found","message":"not found"}}""")
                            } else {
                                found.status = "enabled"
                                found.updatedAt = "2026-10-26T10:07:00Z"
                                sendJson(exchange, 200, found.toWireJson())
                            }
                        }
                    }
                }

                method == "DELETE" && path.startsWith("/v1/services/") -> {
                    val slug = path.removePrefix("/v1/services/")
                    services.remove(slug)
                    exchange.sendResponseHeaders(204, -1)
                    exchange.close()
                }

                else -> sendJson(exchange, 404, """{"error":{"code":"not_found","message":"unknown route"}}""")
            }
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"
            RemoteContext(apiKey = "msb_test_cloud_key", url = baseUrl).use { cloud ->
                // Verify volume convenience builder is wired on RemoteContext too.
                assertEquals("cloud-vol", cloud.volume("cloud-vol").buildSpec().name)

                runBlocking {
                    // Create
                    val svc = cloud.service("shop")
                        .target("web-1", 8080)
                        .create()
                    assertEquals("shop", svc.slug)
                    assertEquals("https://shop.test.microsandbox.dev", svc.url)
                    assertEquals(ServiceStatus.ENABLED, svc.status)
                    assertEquals(ServiceTarget("web-1", 8080), svc.target)
                    assertNotNull(svc.createdAtIso)
                    assertNotNull(svc.updatedAtIso)

                    // Get
                    val fetched = Service.get("shop", cloud.engine)
                    assertEquals("shop", fetched.slug)
                    assertEquals(ServiceTarget("web-1", 8080), fetched.target)

                    // List with options
                    val page = Service.list(
                        ServiceListOptions(sandbox = "web-1", limit = 10),
                        cloud.engine,
                    )
                    assertEquals(1, page.services.size)
                    assertEquals("shop", page.services[0].slug)
                    assertEquals("next-page-1", page.nextCursor)

                    val emptyPage = Service.list(
                        ServiceListOptions(sandbox = "other-box", limit = 5, cursor = "next-page-1"),
                        cloud.engine,
                    )
                    assertTrue(emptyPage.services.isEmpty())
                    assertNull(emptyPage.nextCursor)

                    // Update
                    val updated = svc.update("web-2", 9090)
                    assertEquals(ServiceTarget("web-2", 9090), updated.target)
                    assertEquals(ServiceTarget("web-2", 9090), svc.target)

                    // Disable
                    val disabled = svc.disable()
                    assertEquals(ServiceStatus.DISABLED, disabled.status)
                    assertEquals(ServiceStatus.DISABLED, svc.status)
                    assertEquals(ServiceTarget("web-2", 9090), disabled.target)

                    // Enable
                    val enabled = svc.enable()
                    assertEquals(ServiceStatus.ENABLED, enabled.status)
                    assertEquals(ServiceStatus.ENABLED, svc.status)

                    // Refresh after server-side detach
                    services["shop"]!!.apply {
                        status = "detached"
                        targetSandbox = null
                        targetPort = null
                        updatedAt = "2026-10-26T10:10:00Z"
                    }
                    val refreshed = svc.refresh()
                    assertEquals(ServiceStatus.DETACHED, refreshed.status)
                    assertNull(refreshed.target)
                    assertEquals(ServiceStatus.DETACHED, svc.status)
                    assertNull(svc.target)

                    // Destroy via handle
                    svc.destroy()
                    assertTrue(services.isEmpty())

                    // Remove via companion + ServiceAlreadyExistsException change state
                    cloud.service("temp-svc").target("web-1", 3000).create()
                    assertEquals(1, services.size)
                    val alreadyExists = assertFailsWith<ServiceAlreadyExistsException> {
                        cloud.service("temp-svc").target("web-1", 3000).create()
                    }
                    assertEquals(ChangeState.UNCHANGED, alreadyExists.changed)
                    Service.remove("temp-svc", cloud.engine)
                    assertTrue(services.isEmpty())

                    // Structured Service error mapping + ChangeState
                    val notFound = assertFailsWith<ServiceNotFoundException> {
                        cloud.engine.getService("missing")
                    }
                    assertEquals(ChangeState.UNCHANGED, notFound.changed)

                    val unreachable = assertFailsWith<ServiceException> {
                        cloud.engine.enableService("unreachable-app")
                    }
                    assertEquals("unreachable-app", unreachable.slug)
                    assertEquals("target_unreachable", unreachable.reason)
                    assertEquals("unchanged", unreachable.changeState)
                    assertEquals(ChangeState.UNCHANGED, unreachable.changed)
                    assertEquals(5000L, unreachable.retryAfterMs)

                    val paused = assertFailsWith<ServiceException> {
                        cloud.engine.enableService("paused-app")
                    }
                    assertEquals("paused-app", paused.slug)
                    assertEquals("service_changes_paused", paused.reason)
                    assertEquals("unchanged", paused.changeState)
                    assertEquals(ChangeState.UNCHANGED, paused.changed)
                    assertEquals(12000L, paused.retryAfterMs)

                    val unknown = assertFailsWith<ServiceException> {
                        cloud.engine.enableService("unknown-app")
                    }
                    assertEquals("unknown-app", unknown.slug)
                    assertEquals("outcome_unknown", unknown.reason)
                    assertEquals("unknown", unknown.changeState)
                    assertEquals(ChangeState.UNKNOWN, unknown.changed)
                }
            }

            assertTrue(requests.any { it == "POST /v1/services" })
            assertTrue(requests.any { it == "GET /v1/services/shop" })
            assertTrue(requests.any { it.startsWith("GET /v1/services?") && it.contains("sandbox=web-1") && it.contains("limit=10") })
            assertTrue(requests.any { it == "PATCH /v1/services/shop" })
            assertTrue(requests.any { it == "POST /v1/services/shop/disable" })
            assertTrue(requests.any { it == "POST /v1/services/shop/enable" })
            assertTrue(requests.any { it == "DELETE /v1/services/shop" })
            assertTrue(requests.any { it == "DELETE /v1/services/temp-svc" })
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun cloudSnapshotListGetAndRemoveOverNativeBridge() {
        assumeTrue(isNativeLibraryLoaded(), "libmicrosandbox_uniffi not present on java.library.path")
        assumeTrue(RustCore.hasCloudRuntime(), "libmicrosandbox_uniffi built without cloud feature")

        val managedId = "11111111-2222-3333-4444-555555555555"
        val otherManagedId = "99999999-2222-3333-4444-555555555555"
        val snapName = "base-snap"
        val canonicalManifest =
            """{"schema":1,"artifact":"snapshot","scope":"disk","created_at":"2026-05-01T12:00:00Z","parent":null,"image":{"ref":"docker.io/library/python:3.12","manifest_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"source_sandbox":"build-1","state":{"kind":"file","format":"raw","fstype":"ext4","upper":{"file":"upper.ext4","size_bytes":4096,"integrity":null}},"labels":{"env":"prod","owner":"alice"},"extensions":{},"requires":[]}"""
        val digest = "sha256:${sha256Hex(canonicalManifest)}"

        val snapshotWireJson =
            """{"kind":"disk","name":"$snapName","location":{"type":"managed","id":"$managedId"},"sandbox_id":"sbx-1","digest":"$digest","size_bytes":4096,"manifest":$canonicalManifest,"labels":{"env":"prod","owner":"alice"},"created_at":"2026-05-01T12:00:00Z"}"""
        val decoyNamedAsOldIdWireJson =
            """{"kind":"disk","name":"$managedId","location":{"type":"managed","id":"$otherManagedId"},"sandbox_id":"sbx-2","digest":"$digest","size_bytes":4096,"manifest":$canonicalManifest,"labels":{"env":"prod"},"created_at":"2026-05-01T12:05:00Z"}"""

        val snapshots = ConcurrentHashMap<String, String>()
        snapshots[managedId] = snapshotWireJson
        val requests = CopyOnWriteArrayList<String>()

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/v1/snapshots") { exchange ->
            val method = exchange.requestMethod
            val path = exchange.requestURI.path
            val auth = exchange.requestHeaders.getFirst("Authorization")
            requests.add("$method $path")

            if (auth != "Bearer msb_test_cloud_key") {
                sendJson(exchange, 401, """{"error":{"code":"unauthorized","message":"bad key"}}""")
                return@createContext
            }

            when {
                method == "GET" && path == "/v1/snapshots" -> {
                    val items = snapshots.values.joinToString(",")
                    sendJson(exchange, 200, """{"data":[$items],"next_cursor":null}""")
                }

                method == "GET" && path == "/v1/snapshots/$managedId" -> {
                    val payload = snapshots[managedId]
                    if (payload == null) {
                        sendJson(exchange, 404, """{"error":{"code":"snapshot_not_found","message":"not found"}}""")
                    } else {
                        sendJson(exchange, 200, payload)
                    }
                }

                method == "GET" && path == "/v1/snapshots/by-name/$snapName" -> {
                    val payload = snapshots[managedId]
                    if (payload == null) {
                        sendJson(exchange, 404, """{"error":{"code":"snapshot_not_found","message":"not found"}}""")
                    } else {
                        sendJson(exchange, 200, payload)
                    }
                }

                method == "GET" && path == "/v1/snapshots/by-name/$managedId" -> {
                    val payload = snapshots[otherManagedId]
                    if (payload == null) {
                        sendJson(exchange, 404, """{"error":{"code":"snapshot_not_found","message":"not found"}}""")
                    } else {
                        sendJson(exchange, 200, payload)
                    }
                }

                method == "DELETE" && path == "/v1/snapshots/$managedId" -> {
                    val removed = snapshots.remove(managedId)
                    if (removed == null) {
                        sendJson(exchange, 404, """{"error":{"code":"snapshot_not_found","message":"not found"}}""")
                    } else {
                        exchange.sendResponseHeaders(204, -1)
                        exchange.close()
                    }
                }

                method == "DELETE" && path == "/v1/snapshots/$otherManagedId" -> {
                    val removed = snapshots.remove(otherManagedId)
                    if (removed == null) {
                        sendJson(exchange, 404, """{"error":{"code":"snapshot_not_found","message":"not found"}}""")
                    } else {
                        exchange.sendResponseHeaders(204, -1)
                        exchange.close()
                    }
                }

                method == "DELETE" && path == "/v1/snapshots/by-name/$snapName" -> {
                    val removed = snapshots.remove(managedId)
                    if (removed == null) {
                        sendJson(exchange, 404, """{"error":{"code":"snapshot_not_found","message":"not found"}}""")
                    } else {
                        exchange.sendResponseHeaders(204, -1)
                        exchange.close()
                    }
                }

                method == "DELETE" && path == "/v1/snapshots/by-name/$managedId" -> {
                    val removed = snapshots.remove(otherManagedId)
                    if (removed == null) {
                        sendJson(exchange, 404, """{"error":{"code":"snapshot_not_found","message":"not found"}}""")
                    } else {
                        exchange.sendResponseHeaders(204, -1)
                        exchange.close()
                    }
                }

                else -> sendJson(exchange, 404, """{"error":{"code":"snapshot_not_found","message":"not found"}}""")
            }
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"
            RemoteContext(apiKey = "msb_test_cloud_key", url = baseUrl).use { cloud ->
                runBlocking {
                    // Snapshot.list
                    val listed = Snapshot.list(cloud.engine)
                    assertEquals(1, listed.size)
                    val first = listed[0]
                    assertEquals(managedId, first.id)
                    assertEquals(snapName, first.name)
                    assertEquals("disk", first.metadata.scope)
                    assertEquals("build-1", first.metadata.sourceSandbox)
                    assertEquals(4096L, first.metadata.sizeBytes)
                    assertEquals(mapOf("env" to "prod", "owner" to "alice"), first.metadata.labels)
                    assertEquals("2026-05-01T12:00:00Z", first.metadata.createdAtIso)

                    // Snapshot.get by name
                    val byName = Snapshot.get(snapName, cloud.engine)
                    assertEquals(managedId, byName.id)
                    assertEquals(snapName, byName.name)
                    assertEquals("disk", byName.metadata.scope)
                    assertEquals("build-1", byName.metadata.sourceSandbox)
                    assertEquals(4096L, byName.metadata.sizeBytes)

                    // Snapshot.get by managed UUID
                    val byId = Snapshot.get(managedId, cloud.engine)
                    assertEquals(managedId, byId.id)
                    assertEquals(snapName, byId.name)
                    assertEquals("build-1", byId.metadata.sourceSandbox)

                    // Volume path strings must be rejected instead of triggering volume deletion.
                    assertFailsWith<InvalidConfigException> {
                        Snapshot.remove("data/subdir", cloud.engine)
                    }

                    // Snapshot.remove via companion
                    Snapshot.remove(snapName, cloud.engine)
                    assertTrue(Snapshot.list(cloud.engine).isEmpty())

                    // Re-seed and test handle.remove()
                    snapshots[managedId] = snapshotWireJson
                    val reFetched = Snapshot.get(managedId, cloud.engine)
                    reFetched.remove()
                    assertTrue(Snapshot.list(cloud.engine).isEmpty())

                    // Stale handle.remove() must call DELETE /v1/snapshots/{id} only (never /by-name/)
                    // and throw SnapshotNotFoundException even when another snapshot is named `{id}`.
                    snapshots[otherManagedId] = decoyNamedAsOldIdWireJson
                    assertFailsWith<SnapshotNotFoundException> {
                        reFetched.remove()
                    }
                    assertTrue(snapshots.containsKey(otherManagedId))
                }
            }

            assertTrue(requests.contains("GET /v1/snapshots"))
            assertTrue(requests.contains("GET /v1/snapshots/by-name/$snapName"))
            assertTrue(requests.contains("GET /v1/snapshots/$managedId"))
            assertEquals(3, requests.count { it == "DELETE /v1/snapshots/$managedId" })
            assertFalse(requests.contains("DELETE /v1/snapshots/by-name/$snapName"))
            assertFalse(requests.contains("GET /v1/snapshots/by-name/$managedId"))
            assertFalse(requests.contains("DELETE /v1/snapshots/by-name/$managedId"))
            assertFalse(requests.contains("DELETE /v1/snapshots/$otherManagedId"))
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun cloudSandboxSnapshotShorthandCapturesDiskSnapshot() {
        assumeTrue(isNativeLibraryLoaded(), "libmicrosandbox_uniffi not present on java.library.path")
        assumeTrue(RustCore.hasCloudRuntime(), "libmicrosandbox_uniffi built without cloud feature")

        val sandboxId = "sbx-workshop-1"
        val managedSnapId = "22222222-3333-4444-5555-666666666666"
        val snapName = "workshop-base"
        val canonicalManifest =
            """{"schema":1,"artifact":"snapshot","scope":"disk","created_at":"2026-06-01T12:00:00Z","parent":null,"image":{"ref":"docker.io/library/python:3.12","manifest_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"source_sandbox":"workshop","state":{"kind":"file","format":"raw","fstype":"ext4","upper":{"file":"upper.ext4","size_bytes":4096,"integrity":null}},"labels":{},"extensions":{},"requires":[]}"""
        val digest = "sha256:${sha256Hex(canonicalManifest)}"
        val snapshotWireJson =
            """{"kind":"disk","name":"$snapName","location":{"type":"managed","id":"$managedSnapId"},"sandbox_id":"$sandboxId","digest":"$digest","size_bytes":4096,"manifest":$canonicalManifest,"labels":{},"created_at":"2026-06-01T12:00:00Z"}"""
        val sandboxWireJson =
            """{"id":"$sandboxId","org_id":"org-1","name":"workshop","slug":"workshop","status":"stopped","ephemeral":false,"created_at":"2026-06-01T12:00:00Z","stopped_at":"2026-06-01T12:01:00Z"}"""

        val capturedSnapshotBodies = CopyOnWriteArrayList<String>()

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/v1/sandboxes") { exchange ->
            val method = exchange.requestMethod
            val path = exchange.requestURI.path
            when {
                method == "GET" && path == "/v1/sandboxes" -> {
                    sendJson(exchange, 200, """{"data":[$sandboxWireJson],"next_cursor":null,"has_more":false}""")
                }
                method == "GET" && path == "/v1/sandboxes/by-name/workshop" -> {
                    sendJson(exchange, 200, sandboxWireJson)
                }
                else -> sendJson(exchange, 404, """{"error":{"code":"sandbox_not_found","message":"not found"}}""")
            }
        }
        server.createContext("/v1/snapshots") { exchange ->
            val method = exchange.requestMethod
            val path = exchange.requestURI.path
            val body = exchange.requestBody.readBytes().toString(StandardCharsets.UTF_8)
            when {
                method == "POST" && path == "/v1/snapshots" -> {
                    capturedSnapshotBodies.add(body)
                    val opJson =
                        """{"id":"op-1","kind":"disk","status":"succeeded","result":$snapshotWireJson,"created_at":"2026-06-01T12:02:00Z","updated_at":"2026-06-01T12:02:00Z","completed_at":"2026-06-01T12:02:00Z"}"""
                    sendJson(exchange, 201, opJson)
                }
                else -> sendJson(exchange, 404, """{"error":{"code":"snapshot_not_found","message":"not found"}}""")
            }
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"
            RemoteContext(apiKey = "msb_test_cloud_key", url = baseUrl).use { cloud ->
                runBlocking {
                    val sb = Sandbox.get("workshop", cloud.engine)
                    assertEquals(SandboxStatus.STOPPED, sb.status())

                    // Shorthand sb.snapshot("workshop-base") must omit full=true and succeed on Cloud.
                    val result = sb.snapshot(snapName)
                    assertEquals(snapName, result.name)
                    assertEquals(managedSnapId, result.snapshot.id)
                    assertEquals("disk", result.snapshot.metadata.scope)
                    assertEquals("workshop", result.snapshot.metadata.sourceSandbox)
                    assertEquals(4096L, result.sizeBytes)

                    assertEquals(1, capturedSnapshotBodies.size)
                    val reqBody = JsonCodec.parseObject(capturedSnapshotBodies[0])
                    assertEquals("disk", reqBody.string("kind"))
                    assertEquals(snapName, reqBody.string("name"))
                    assertEquals(sandboxId, reqBody.string("sandbox_id"))
                    assertFalse(capturedSnapshotBodies[0].contains("\"full\":true"))

                    // snapshotWith with non-full options (e.g. label) must also omit full=true and succeed.
                    val labeledResult = sb.snapshotWith(snapName) { label("env", "ci") }
                    assertEquals(snapName, labeledResult.name)
                    assertEquals(managedSnapId, labeledResult.snapshot.id)
                    assertEquals(2, capturedSnapshotBodies.size)
                    val labeledReqBody = JsonCodec.parseObject(capturedSnapshotBodies[1])
                    assertEquals("disk", labeledReqBody.string("kind"))
                    assertEquals(snapName, labeledReqBody.string("name"))
                    assertEquals(sandboxId, labeledReqBody.string("sandbox_id"))
                    assertEquals("ci", labeledReqBody.obj("labels")?.string("env"))
                    assertFalse(capturedSnapshotBodies[1].contains("\"full\":true"))

                    // Explicitly opting into full snapshots via property assignment, builder method,
                    // direct engine call, or data-class copy must all be rejected by Cloud.
                    val unsupportedProp = assertFailsWith<UnsupportedOperationMicrosandboxException> {
                        sb.snapshotWith(snapName) { full = true }
                    }
                    assertEquals(ChangeState.UNCHANGED, unsupportedProp.changed)

                    val unsupportedMethod = assertFailsWith<UnsupportedOperationMicrosandboxException> {
                        sb.snapshotWith(snapName) { full(true) }
                    }
                    assertEquals(ChangeState.UNCHANGED, unsupportedMethod.changed)

                    val unsupportedDirect = assertFailsWith<UnsupportedOperationMicrosandboxException> {
                        cloud.engine.sandboxSnapshot(sb.id, snapName, SnapshotCaptureOptions(full = true))
                    }
                    assertEquals(ChangeState.UNCHANGED, unsupportedDirect.changed)

                    val unsupportedCopy = assertFailsWith<UnsupportedOperationMicrosandboxException> {
                        cloud.engine.sandboxSnapshot(
                            sb.id,
                            snapName,
                            SnapshotCaptureOptions(full = false).copy(full = true),
                        )
                    }
                    assertEquals(ChangeState.UNCHANGED, unsupportedCopy.changed)
                    assertEquals(2, capturedSnapshotBodies.size)
                }
            }
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun cloudSandboxGetPinsHandleAcrossStopAndRejectsReplacedSnapshot() {
        assumeTrue(isNativeLibraryLoaded(), "libmicrosandbox_uniffi not present on java.library.path")
        assumeTrue(RustCore.hasCloudRuntime(), "libmicrosandbox_uniffi built without cloud feature")

        val oldId = "sb-uuid-old"
        val newId = "sb-uuid-new"
        val replaced = AtomicBoolean(false)
        val stopPostHit = AtomicBoolean(false)
        val snapshotPostHit = AtomicBoolean(false)
        val requests = CopyOnWriteArrayList<String>()

        fun sandboxWire(id: String, status: String): String =
            """{"id":"$id","org_id":"org-1","name":"workshop-target","slug":"workshop-target","status":"$status","ephemeral":false,"created_at":"2026-06-01T12:00:00Z"}"""

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/v1/sandboxes") { exchange ->
            val method = exchange.requestMethod
            val path = exchange.requestURI.path
            requests.add("$method $path")
            when {
                method == "GET" && path == "/v1/sandboxes/by-name/workshop-target" -> {
                    val payload = if (replaced.get()) {
                        sandboxWire(newId, "stopped")
                    } else {
                        sandboxWire(oldId, if (stopPostHit.get()) "stopped" else "running")
                    }
                    sendJson(exchange, 200, payload)
                }
                method == "GET" && path == "/v1/sandboxes/$oldId" -> {
                    sendJson(exchange, 200, sandboxWire(oldId, if (stopPostHit.get()) "stopped" else "running"))
                }
                method == "POST" && path == "/v1/sandboxes/$oldId/stop" -> {
                    stopPostHit.set(true)
                    sendJson(exchange, 200, sandboxWire(oldId, "stopped"))
                }
                else -> sendJson(exchange, 404, """{"error":{"code":"sandbox_not_found","message":"not found"}}""")
            }
        }
        server.createContext("/v1/snapshots") { exchange ->
            requests.add("${exchange.requestMethod} ${exchange.requestURI.path}")
            if (exchange.requestMethod == "POST" && exchange.requestURI.path == "/v1/snapshots") {
                snapshotPostHit.set(true)
            }
            sendJson(exchange, 500, """{"error":{"code":"unexpected","message":"POST /v1/snapshots must not be called"}}""")
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"
            RemoteContext(apiKey = "msb_test_cloud_key", url = baseUrl).use { cloud ->
                runBlocking {
                    val sb = Sandbox.get("workshop-target", cloud.engine)
                    assertEquals("workshop-target", sb.name)

                    // Simulate sandbox replacement under the same name after Sandbox.get().
                    replaced.set(true)

                    // sb.stop() must still target the pinned old sandbox ID.
                    sb.stop()
                    assertTrue(stopPostHit.get(), "expected POST /v1/sandboxes/$oldId/stop")

                    // sb.snapshot() must detect that workshop-target was replaced and fail without POST /v1/snapshots.
                    val err = assertFailsWith<MicrosandboxException> {
                        sb.snapshot("workshop-replaced")
                    }
                    assertTrue(
                        err.message.contains("replaced", ignoreCase = true) ||
                            err.message.contains(oldId) ||
                            err.message.contains(newId),
                        "expected sandbox replaced error, got: ${err.message}",
                    )
                    assertFalse(snapshotPostHit.get(), "POST /v1/snapshots must not run after replacement")

                    // Missing sandbox still surfaces SandboxNotFoundException cleanly.
                    assertFailsWith<SandboxNotFoundException> {
                        Sandbox.get("missing-workshop", cloud.engine)
                    }
                }
            }
            assertTrue(requests.contains("POST /v1/sandboxes/$oldId/stop"))
            assertFalse(requests.contains("POST /v1/snapshots"))
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun cloudTwoLookupReplacementIsolationPinsDistinctHandles() {
        assumeTrue(isNativeLibraryLoaded(), "libmicrosandbox_uniffi not present on java.library.path")
        assumeTrue(RustCore.hasCloudRuntime(), "libmicrosandbox_uniffi built without cloud feature")

        val oldId = "sb-old"
        val newId = "sb-new"
        val replaced = AtomicBoolean(false)
        val stopPostHit = AtomicBoolean(false)
        val snapshotPostHit = AtomicBoolean(false)
        val requests = CopyOnWriteArrayList<String>()

        fun sandboxWire(id: String, status: String): String =
            """{"id":"$id","org_id":"org-1","name":"two-lookup","slug":"two-lookup","status":"$status","ephemeral":false,"created_at":"2026-06-01T12:00:00Z"}"""

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/v1/sandboxes") { exchange ->
            val method = exchange.requestMethod
            val path = exchange.requestURI.path
            requests.add("$method $path")
            when {
                method == "GET" && path == "/v1/sandboxes/by-name/two-lookup" -> {
                    val payload = if (replaced.get()) {
                        sandboxWire(newId, "stopped")
                    } else {
                        sandboxWire(oldId, if (stopPostHit.get()) "stopped" else "running")
                    }
                    sendJson(exchange, 200, payload)
                }
                method == "GET" && path == "/v1/sandboxes/$oldId" -> {
                    sendJson(exchange, 200, sandboxWire(oldId, if (stopPostHit.get()) "stopped" else "running"))
                }
                method == "GET" && path == "/v1/sandboxes/$newId" -> {
                    sendJson(exchange, 200, sandboxWire(newId, "stopped"))
                }
                method == "POST" && path == "/v1/sandboxes/$oldId/stop" -> {
                    stopPostHit.set(true)
                    sendJson(exchange, 200, sandboxWire(oldId, "stopped"))
                }
                else -> sendJson(exchange, 404, """{"error":{"code":"sandbox_not_found","message":"not found"}}""")
            }
        }
        server.createContext("/v1/snapshots") { exchange ->
            requests.add("${exchange.requestMethod} ${exchange.requestURI.path}")
            if (exchange.requestMethod == "POST" && exchange.requestURI.path == "/v1/snapshots") {
                snapshotPostHit.set(true)
            }
            sendJson(exchange, 500, """{"error":{"code":"unexpected","message":"POST /v1/snapshots must not be called"}}""")
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"
            RemoteContext(apiKey = "msb_test_cloud_key", url = baseUrl).use { cloud ->
                runBlocking {
                    val sb1 = Sandbox.get("two-lookup", cloud.engine)
                    assertEquals("two-lookup", sb1.name)

                    sb1.stop()
                    assertTrue(stopPostHit.get(), "expected POST /v1/sandboxes/$oldId/stop")

                    // Replace sandbox under the same name with sb-new (stopped).
                    replaced.set(true)

                    val sb2 = Sandbox.get("two-lookup", cloud.engine)
                    assertEquals("two-lookup", sb2.name)
                    assertNotEquals(sb1.id, sb2.id, "each lookup must allocate a distinct per-handle token")

                    assertFailsWith<SandboxNotRunningException> {
                        Sandbox.getRunning("two-lookup", cloud.engine)
                    }

                    // Earlier handle sb1 must still be pinned to sb-old and refuse snapshot without POST /v1/snapshots.
                    val err = assertFailsWith<MicrosandboxException> {
                        sb1.snapshot("should-fail")
                    }
                    assertTrue(
                        err.message.contains("replaced", ignoreCase = true) ||
                            err.message.contains(oldId) ||
                            err.message.contains(newId),
                        "expected sandbox replaced error, got: ${err.message}",
                    )
                    assertFalse(snapshotPostHit.get(), "POST /v1/snapshots must not run for replaced handle sb1")
                }
            }
            assertTrue(requests.contains("POST /v1/sandboxes/$oldId/stop"))
            assertFalse(requests.contains("POST /v1/snapshots"))
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun cloudGetRunningUsesSingleLookupMetadataWithoutSecondFetch() {
        assumeTrue(isNativeLibraryLoaded(), "libmicrosandbox_uniffi not present on java.library.path")
        assumeTrue(RustCore.hasCloudRuntime(), "libmicrosandbox_uniffi built without cloud feature")

        val lookupCount = AtomicInteger(0)
        val requests = CopyOnWriteArrayList<String>()

        fun sandboxWire(id: String, status: String): String =
            """{"id":"$id","org_id":"org-1","name":"single-lookup","slug":"single-lookup","status":"$status","ephemeral":false,"created_at":"2026-06-01T12:00:00Z"}"""

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/v1/sandboxes") { exchange ->
            val method = exchange.requestMethod
            val path = exchange.requestURI.path
            requests.add("$method $path")
            when {
                method == "GET" && path == "/v1/sandboxes/by-name/single-lookup" -> {
                    val callNum = lookupCount.incrementAndGet()
                    if (callNum == 1) {
                        sendJson(exchange, 200, sandboxWire("sb-old", "stopped"))
                    } else {
                        sendJson(exchange, 200, sandboxWire("sb-new", "running"))
                    }
                }
                else -> sendJson(exchange, 404, """{"error":{"code":"sandbox_not_found","message":"not found"}}""")
            }
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"
            RemoteContext(apiKey = "msb_test_cloud_key", url = baseUrl).use { cloud ->
                runBlocking {
                    assertFailsWith<SandboxNotRunningException> {
                        Sandbox.getRunning("single-lookup", cloud.engine)
                    }
                }
            }
            assertEquals(1, lookupCount.get(), "Sandbox.getRunning must perform exactly one backend lookup")
            assertEquals(listOf("GET /v1/sandboxes/by-name/single-lookup"), requests)
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun legacySandboxEngineCompatibilityWithoutOptionalInterfaces() = runTest {
        var capturedSnapshotOptions: SnapshotCaptureOptions? = null
        var removedSnapshotArg: String? = null

        val legacyEngine: SandboxEngine = object : SandboxEngine {
            override suspend fun hostCapabilities(): HostCapabilities =
                HostCapabilities(protocol = "legacy-test", isBrowser = false, recommendedCpus = 1)
            override suspend fun createSandbox(config: SandboxConfig): SandboxCreateResult = error("unused")
            override suspend fun resumeSandbox(config: SandboxConfig, snapshotId: String): SandboxCreateResult = error("unused")
            override suspend fun sandboxInfo(sandboxId: String): SandboxInfo = error("unused")
            override suspend fun sandboxStatus(sandboxId: String): SandboxStatus = SandboxStatus.RUNNING
            override suspend fun sandboxConfig(sandboxId: String): JsonObject = JsonObject.EMPTY
            override suspend fun sandboxMetrics(sandboxId: String): SandboxMetrics = SandboxMetrics()
            override suspend fun sandboxLogs(sandboxId: String, options: LogReadOptions): List<LogEntry> = emptyList()
            override suspend fun sandboxPing(sandboxId: String): SandboxPingResult = SandboxPingResult(sandboxId, 1L)
            override suspend fun sandboxTouch(sandboxId: String): SandboxTouchResult = SandboxTouchResult(sandboxId, 1L)
            override suspend fun sandboxModify(sandboxId: String, options: ModifyOptions): SandboxModificationPlan = error("unused")
            override suspend fun sandboxSnapshot(
                sandboxId: String,
                group: String,
                options: SnapshotCaptureOptions,
            ): SnapshotMetadata {
                capturedSnapshotOptions = options
                return SnapshotMetadata(
                    id = "legacy-snap-id",
                    group = group,
                    name = options.name ?: group,
                    sourceSandbox = sandboxId,
                    sizeBytes = 512L,
                )
            }
            override suspend fun sandboxFork(sandboxId: String, newName: String): SandboxCreateResult = error("unused")
            override suspend fun sandboxSuspend(sandboxId: String, snapshotId: String): SuspendResult = error("unused")
            override suspend fun sandboxRestart(sandboxId: String): SandboxCreateResult = error("unused")
            override suspend fun sandboxStop(sandboxId: String, timeoutMs: Long?) {}
            override suspend fun sandboxDestroy(sandboxId: String) {}
            override suspend fun listSandboxes(): SandboxPage = SandboxPage(
                items = listOf(
                    SandboxInfo(
                        id = "legacy-sb-1",
                        name = "legacy-box",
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
            override suspend fun removeSnapshot(nameOrGroup: String) {
                removedSnapshotArg = nameOrGroup
            }
            override suspend fun restoreSnapshot(snapshotNameOrId: String, overrides: RestoreOverrides): SandboxCreateResult = error("unused")
            override fun close() {}
        }

        assertFalse(legacyEngine is HandleAwareSandboxEngine)
        assertFalse(legacyEngine is CloudServiceEngine)

        val sb = Sandbox.get("legacy-box", legacyEngine)
        assertEquals("legacy-sb-1", sb.id)
        assertEquals("legacy-box", sb.name)

        val snapResult = sb.snapshot("legacy-group")
        assertEquals("legacy-snap-id", snapResult.snapshot.id)
        assertEquals(true, capturedSnapshotOptions?.full)

        snapResult.snapshot.remove()
        assertEquals("legacy-snap-id", removedSnapshotArg)

        assertFailsWith<UnsupportedOperationMicrosandboxException> {
            Service.get("shop", legacyEngine)
        }
    }

    @Test
    fun cloudSandboxRestartRejectsReplacedSandboxWithoutStartingReplacement() {
        assumeTrue(isNativeLibraryLoaded(), "libmicrosandbox_uniffi not present on java.library.path")
        assumeTrue(RustCore.hasCloudRuntime(), "libmicrosandbox_uniffi built without cloud feature")

        val oldId = "sb-old"
        val newId = "sb-new"
        val replaced = AtomicBoolean(false)
        val requests = CopyOnWriteArrayList<String>()

        fun sandboxWire(id: String, status: String): String =
            """{"id":"$id","org_id":"org-1","name":"restart-target","slug":"restart-target","status":"$status","ephemeral":false,"created_at":"2026-06-01T12:00:00Z"}"""

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/v1/sandboxes") { exchange ->
            val method = exchange.requestMethod
            val path = exchange.requestURI.path
            requests.add("$method $path")
            when {
                method == "GET" && path == "/v1/sandboxes/by-name/restart-target" -> {
                    val payload = if (replaced.get()) {
                        sandboxWire(newId, "stopped")
                    } else {
                        sandboxWire(oldId, "running")
                    }
                    sendJson(exchange, 200, payload)
                }
                method == "GET" && path == "/v1/sandboxes/$oldId" -> {
                    if (replaced.get()) {
                        sendJson(exchange, 404, """{"error":{"code":"sandbox_not_found","message":"sandbox not found"}}""")
                    } else {
                        sendJson(exchange, 200, sandboxWire(oldId, "running"))
                    }
                }
                method == "POST" && path == "/v1/sandboxes/$oldId/stop" -> {
                    sendJson(exchange, 200, sandboxWire(oldId, "stopped"))
                }
                method == "POST" && path == "/v1/sandboxes/$newId/start" -> {
                    sendJson(exchange, 200, sandboxWire(newId, "running"))
                }
                method == "POST" && path == "/v1/sandboxes/$newId/restart" -> {
                    sendJson(exchange, 200, sandboxWire(newId, "running"))
                }
                else -> sendJson(exchange, 404, """{"error":{"code":"sandbox_not_found","message":"not found"}}""")
            }
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"
            RemoteContext(apiKey = "msb_test_cloud_key", url = baseUrl).use { cloud ->
                runBlocking {
                    val sb = Sandbox.get("restart-target", cloud.engine)
                    assertEquals("restart-target", sb.name)

                    replaced.set(true)

                    val err = assertFailsWith<MicrosandboxException> {
                        sb.restart()
                    }
                    assertTrue(
                        err.message.contains("replaced", ignoreCase = true) ||
                            err.message.contains(oldId) ||
                            err.message.contains(newId),
                        "expected sandbox replaced error, got: ${err.message}",
                    )
                }
            }
            assertFalse(
                requests.contains("POST /v1/sandboxes/$newId/start"),
                "sb.restart() must never send POST /v1/sandboxes/$newId/start; requests=$requests",
            )
            assertFalse(
                requests.contains("POST /v1/sandboxes/$newId/restart"),
                "sb.restart() must never send POST /v1/sandboxes/$newId/restart; requests=$requests",
            )
            assertFalse(
                requests.contains("POST /v1/sandboxes/$oldId/stop"),
                "sb.restart() must use identity-bound restart rather than stop-then-start; requests=$requests",
            )
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun cloudSandboxDestroyFailurePreservesHandleForStatusAndRetry() {
        assumeTrue(isNativeLibraryLoaded(), "libmicrosandbox_uniffi not present on java.library.path")
        assumeTrue(RustCore.hasCloudRuntime(), "libmicrosandbox_uniffi built without cloud feature")

        val sandboxId = "sb-destroy-retry"
        val destroyAttempts = AtomicInteger(0)
        val stopped = AtomicBoolean(false)
        val destroyed = AtomicBoolean(false)
        val requests = CopyOnWriteArrayList<String>()

        fun sandboxWire(status: String): String =
            """{"id":"$sandboxId","org_id":"org-1","name":"destroy-retry","slug":"destroy-retry","status":"$status","ephemeral":false,"created_at":"2026-06-01T12:00:00Z"}"""

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/v1/sandboxes") { exchange ->
            val method = exchange.requestMethod
            val path = exchange.requestURI.path
            requests.add("$method $path")
            when {
                method == "GET" && path == "/v1/sandboxes/by-name/destroy-retry" -> {
                    if (destroyed.get()) {
                        sendJson(exchange, 404, """{"error":{"code":"sandbox_not_found","message":"not found"}}""")
                    } else {
                        sendJson(exchange, 200, sandboxWire(if (stopped.get()) "stopped" else "running"))
                    }
                }
                method == "GET" && path == "/v1/sandboxes/$sandboxId" -> {
                    if (destroyed.get()) {
                        sendJson(exchange, 404, """{"error":{"code":"sandbox_not_found","message":"not found"}}""")
                    } else {
                        sendJson(exchange, 200, sandboxWire(if (stopped.get()) "stopped" else "running"))
                    }
                }
                method == "POST" && path == "/v1/sandboxes/$sandboxId/stop" -> {
                    stopped.set(true)
                    sendJson(exchange, 200, sandboxWire("stopped"))
                }
                method == "DELETE" && path == "/v1/sandboxes/$sandboxId" -> {
                    val attempt = destroyAttempts.incrementAndGet()
                    if (attempt == 1) {
                        sendJson(exchange, 503, """{"error":{"code":"service_unavailable","message":"try again"}}""")
                    } else {
                        destroyed.set(true)
                        sendJson(exchange, 200, """{"message":"deleted"}""")
                    }
                }
                else -> sendJson(exchange, 404, """{"error":{"code":"sandbox_not_found","message":"not found"}}""")
            }
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"
            RemoteContext(apiKey = "msb_test_cloud_key", url = baseUrl).use { cloud ->
                runBlocking {
                    val sb = Sandbox.get("destroy-retry", cloud.engine)
                    assertTrue(cloud.engine.handleNames.containsKey(sb.id))

                    // First destroy fails with HTTP 503 — handle must stay retained.
                    assertFailsWith<MicrosandboxException> {
                        sb.destroy()
                    }
                    assertTrue(
                        cloud.engine.handleNames.containsKey(sb.id),
                        "handleNames must retain handle after failed destroy",
                    )

                    // Subsequent status() and retry destroy() on the same handle must succeed.
                    assertEquals(SandboxStatus.STOPPED, sb.status())
                    sb.destroy()
                    assertFalse(
                        cloud.engine.handleNames.containsKey(sb.id),
                        "handleNames must remove handle after destroy succeeds",
                    )
                }
            }
            assertEquals(2, destroyAttempts.get())
            assertEquals(2, requests.count { it == "DELETE /v1/sandboxes/$sandboxId" })
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun rustBackedEngineGetSandboxHandleDoesNotFallbackToListWhenUnderlyingIsHandleAware() = runTest {
        assumeTrue(isNativeLibraryLoaded(), "libmicrosandbox_uniffi not present on java.library.path")

        val listCalls = AtomicInteger(0)
        val getHandleCalls = AtomicInteger(0)

        val handleAwareUnderlying = object : SandboxEngine, HandleAwareSandboxEngine {
            override val defaultSnapshotFull: Boolean = false

            override suspend fun getSandboxHandle(name: String): Pair<String, SandboxInfo>? {
                getHandleCalls.incrementAndGet()
                return null
            }

            override suspend fun removeSnapshotById(id: String) = error("unused")
            override fun releaseSandboxHandle(sandboxId: String) {}
            override fun trackSandboxHandle(owner: Any, sandboxId: String) {}
            override suspend fun inspectJob(sandboxId: String, jobId: String): JobInfo = error("unused")
            override suspend fun waitJob(sandboxId: String, jobId: String): JobExit = error("unused")
            override suspend fun signalJob(sandboxId: String, jobId: String, signal: Int) = error("unused")
            override suspend fun killJob(sandboxId: String, jobId: String) = error("unused")
            override suspend fun jobLogs(
                sandboxId: String,
                jobId: String,
                options: JobLogOptions,
            ): List<JobLogEntry> = error("unused")

            override suspend fun hostCapabilities(): HostCapabilities = error("unused")
            override suspend fun createSandbox(config: SandboxConfig): SandboxCreateResult = error("unused")
            override suspend fun resumeSandbox(config: SandboxConfig, snapshotId: String): SandboxCreateResult = error("unused")
            override suspend fun sandboxInfo(sandboxId: String): SandboxInfo = error("unused")
            override suspend fun sandboxStatus(sandboxId: String): SandboxStatus = error("unused")
            override suspend fun sandboxConfig(sandboxId: String): JsonObject = error("unused")
            override suspend fun sandboxMetrics(sandboxId: String): SandboxMetrics = error("unused")
            override suspend fun sandboxLogs(sandboxId: String, options: LogReadOptions): List<LogEntry> = error("unused")
            override suspend fun sandboxPing(sandboxId: String): SandboxPingResult = error("unused")
            override suspend fun sandboxTouch(sandboxId: String): SandboxTouchResult = error("unused")
            override suspend fun sandboxModify(sandboxId: String, options: ModifyOptions): SandboxModificationPlan = error("unused")
            override suspend fun sandboxSnapshot(sandboxId: String, group: String, options: SnapshotCaptureOptions): SnapshotMetadata = error("unused")
            override suspend fun sandboxFork(sandboxId: String, newName: String): SandboxCreateResult = error("unused")
            override suspend fun sandboxSuspend(sandboxId: String, snapshotId: String): SuspendResult = error("unused")
            override suspend fun sandboxRestart(sandboxId: String): SandboxCreateResult = error("unused")
            override suspend fun sandboxStop(sandboxId: String, timeoutMs: Long?) = error("unused")
            override suspend fun sandboxDestroy(sandboxId: String) = error("unused")
            override suspend fun listSandboxes(): SandboxPage {
                listCalls.incrementAndGet()
                return SandboxPage(
                    items = listOf(
                        SandboxInfo(id = "should-not-be-used", name = "missing", status = SandboxStatus.RUNNING),
                    ),
                )
            }
            override suspend fun removeSandbox(name: String) = error("unused")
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
            override suspend fun listSnapshots(): List<SnapshotMetadata> = error("unused")
            override suspend fun getSnapshot(nameOrGroup: String): SnapshotMetadata = error("unused")
            override suspend fun removeSnapshot(nameOrGroup: String) = error("unused")
            override suspend fun restoreSnapshot(snapshotNameOrId: String, overrides: RestoreOverrides): SandboxCreateResult = error("unused")
            override fun close() {}
        }

        RustBackedSandboxEngine(handleAwareUnderlying).use { wrapped ->
            val result = wrapped.getSandboxHandle("missing")
            assertNull(result)
            assertEquals(1, getHandleCalls.get())
            assertEquals(0, listCalls.get(), "getSandboxHandle must not fall back to listSandboxes()")
        }
    }

    @Test
    fun cloudGetRunningOnStoppedSandboxImmediatelyReleasesHandle() {
        assumeTrue(isNativeLibraryLoaded(), "libmicrosandbox_uniffi not present on java.library.path")
        assumeTrue(RustCore.hasCloudRuntime(), "libmicrosandbox_uniffi built without cloud feature")

        fun sandboxWire(id: String, status: String): String =
            """{"id":"$id","org_id":"org-1","name":"stopped-release","slug":"stopped-release","status":"$status","ephemeral":false,"created_at":"2026-06-01T12:00:00Z"}"""

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/v1/sandboxes") { exchange ->
            val method = exchange.requestMethod
            val path = exchange.requestURI.path
            when {
                method == "GET" && path == "/v1/sandboxes/by-name/stopped-release" -> {
                    sendJson(exchange, 200, sandboxWire("sb-stopped-1", "stopped"))
                }
                method == "GET" && path == "/v1/sandboxes/sb-stopped-1" -> {
                    sendJson(exchange, 200, sandboxWire("sb-stopped-1", "stopped"))
                }
                else -> sendJson(exchange, 404, """{"error":{"code":"sandbox_not_found","message":"not found"}}""")
            }
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"
            RemoteContext(apiKey = "msb_test_cloud_key", url = baseUrl).use { cloud ->
                val capturedHandles = CopyOnWriteArrayList<String>()
                val spyEngine = object : SandboxEngine by cloud.engine, HandleAwareSandboxEngine {
                    override val defaultSnapshotFull: Boolean
                        get() = cloud.engine.defaultSnapshotFull

                    override suspend fun getSandboxHandle(name: String): Pair<String, SandboxInfo>? {
                        val pair = cloud.engine.getSandboxHandle(name)
                        if (pair != null) {
                            capturedHandles.add(pair.first)
                        }
                        return pair
                    }

                    override suspend fun removeSnapshotById(id: String) = cloud.engine.removeSnapshotById(id)
                    override fun releaseSandboxHandle(sandboxId: String) = cloud.engine.releaseSandboxHandle(sandboxId)
                    override fun trackSandboxHandle(owner: Any, sandboxId: String) =
                        cloud.engine.trackSandboxHandle(owner, sandboxId)
                    override suspend fun inspectJob(sandboxId: String, jobId: String): JobInfo =
                        cloud.engine.inspectJob(sandboxId, jobId)
                    override suspend fun waitJob(sandboxId: String, jobId: String): JobExit =
                        cloud.engine.waitJob(sandboxId, jobId)
                    override suspend fun signalJob(sandboxId: String, jobId: String, signal: Int) =
                        cloud.engine.signalJob(sandboxId, jobId, signal)
                    override suspend fun killJob(sandboxId: String, jobId: String) =
                        cloud.engine.killJob(sandboxId, jobId)
                    override suspend fun jobLogs(
                        sandboxId: String,
                        jobId: String,
                        options: JobLogOptions,
                    ): List<JobLogEntry> = cloud.engine.jobLogs(sandboxId, jobId, options)
                }

                runBlocking {
                    assertFailsWith<SandboxNotRunningException> {
                        Sandbox.getRunning("stopped-release", spyEngine)
                    }
                    assertEquals(1, capturedHandles.size)
                    val firstHandle = capturedHandles[0]
                    assertTrue(firstHandle.startsWith("__msb_handle:"), "expected handle token, got: $firstHandle")
                    assertFalse(
                        cloud.engine.handleNames.containsKey(firstHandle),
                        "handleNames must not retain handle released by Sandbox.getRunning",
                    )
                    assertFailsWith<SandboxNotFoundException> {
                        cloud.engine.sandboxStatus(firstHandle)
                    }

                    // Also verify Sandbox.getRunningOrNull immediately releases the handle.
                    assertNull(Sandbox.getRunningOrNull("stopped-release", spyEngine))
                    assertEquals(2, capturedHandles.size)
                    val secondHandle = capturedHandles[1]
                    assertFalse(
                        cloud.engine.handleNames.containsKey(secondHandle),
                        "handleNames must not retain handle released by Sandbox.getRunningOrNull",
                    )
                    assertFailsWith<SandboxNotFoundException> {
                        cloud.engine.sandboxStatus(secondHandle)
                    }
                }
            }
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun cloudRefusedConnectionMapsToConnectionFailedWithUnchangedState() {
        assumeTrue(isNativeLibraryLoaded(), "libmicrosandbox_uniffi not present on java.library.path")
        assumeTrue(RustCore.hasCloudRuntime(), "libmicrosandbox_uniffi built without cloud feature")

        val deadPort = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
        RemoteContext(apiKey = "msb_test_cloud_key", url = "http://127.0.0.1:$deadPort").use { cloud ->
            runBlocking {
                val getErr = assertFailsWith<ConnectionFailedException> {
                    Service.get("my-app", cloud.engine)
                }
                assertEquals(MicrosandboxErrorCode.CONNECT_FAILED, getErr.code)
                assertEquals(ChangeState.UNCHANGED, getErr.changed)

                val enableErr = assertFailsWith<ConnectionFailedException> {
                    cloud.engine.enableService("my-app")
                }
                assertEquals(MicrosandboxErrorCode.CONNECT_FAILED, enableErr.code)
                assertEquals(ChangeState.UNCHANGED, enableErr.changed)
            }
        }
    }

    @Test
    fun derivedObjectsRetainHandleLeaseAfterSandboxGcAndReleaseWhenUnreachable() {
        val nextHandleSeq = AtomicInteger(0)
        val releasedQueue = ReferenceQueue<Any>()
        val tracked = ConcurrentHashMap<WeakReference<Any>, String>()
        val activeHandles = ConcurrentHashMap.newKeySet<String>()
        val releasedHandles = CopyOnWriteArrayList<String>()
        val jobToSandbox = ConcurrentHashMap<String, String>()

        fun drainTracked() {
            while (true) {
                val ref = releasedQueue.poll() ?: break
                val id = tracked.remove(ref) ?: continue
                activeHandles.remove(id)
                releasedHandles.add(id)
            }
        }

        val engine = object : SandboxEngine, HandleAwareSandboxEngine {
            override val defaultSnapshotFull: Boolean = false

            override suspend fun getSandboxHandle(name: String): Pair<String, SandboxInfo> {
                drainTracked()
                val handleId = "__msb_handle:${nextHandleSeq.incrementAndGet()}"
                activeHandles.add(handleId)
                return handleId to SandboxInfo(
                    id = handleId,
                    name = name,
                    status = SandboxStatus.RUNNING,
                )
            }

            override suspend fun removeSnapshotById(id: String) = error("unused")

            override fun releaseSandboxHandle(sandboxId: String) {
                drainTracked()
                activeHandles.remove(sandboxId)
                releasedHandles.add(sandboxId)
            }

            override fun trackSandboxHandle(owner: Any, sandboxId: String) {
                drainTracked()
                tracked[WeakReference(owner, releasedQueue)] = sandboxId
            }

            override suspend fun hostCapabilities(): HostCapabilities = error("unused")
            override suspend fun createSandbox(config: SandboxConfig): SandboxCreateResult = error("unused")
            override suspend fun resumeSandbox(config: SandboxConfig, snapshotId: String): SandboxCreateResult = error("unused")
            override suspend fun sandboxInfo(sandboxId: String): SandboxInfo = error("unused")
            override suspend fun sandboxStatus(sandboxId: String): SandboxStatus = error("unused")
            override suspend fun sandboxConfig(sandboxId: String): JsonObject = error("unused")
            override suspend fun sandboxMetrics(sandboxId: String): SandboxMetrics = error("unused")
            override suspend fun sandboxLogs(sandboxId: String, options: LogReadOptions): List<LogEntry> = error("unused")
            override suspend fun sandboxPing(sandboxId: String): SandboxPingResult = error("unused")
            override suspend fun sandboxTouch(sandboxId: String): SandboxTouchResult = error("unused")
            override suspend fun sandboxModify(sandboxId: String, options: ModifyOptions): SandboxModificationPlan = error("unused")
            override suspend fun sandboxSnapshot(sandboxId: String, group: String, options: SnapshotCaptureOptions): SnapshotMetadata = error("unused")
            override suspend fun sandboxFork(sandboxId: String, newName: String): SandboxCreateResult = error("unused")
            override suspend fun sandboxSuspend(sandboxId: String, snapshotId: String): SuspendResult = error("unused")
            override suspend fun sandboxRestart(sandboxId: String): SandboxCreateResult = error("unused")
            override suspend fun sandboxStop(sandboxId: String, timeoutMs: Long?) = error("unused")
            override suspend fun sandboxDestroy(sandboxId: String) = error("unused")
            override suspend fun listSandboxes(): SandboxPage = error("unused")
            override suspend fun removeSandbox(name: String) = error("unused")
            override suspend fun execRun(sandboxId: String, cmd: String, args: List<String>, options: BuiltExecOptions?): ExecOutput = error("unused")
            override suspend fun execDefault(sandboxId: String, options: BuiltExecOptions?): ExecOutput = error("unused")
            override suspend fun execStreamStart(
                sandboxId: String,
                cmd: String,
                args: List<String>,
                options: BuiltExecOptions?,
            ): ExecStreamSession {
                if (!activeHandles.contains(sandboxId)) {
                    throw SandboxNotFoundException(sandboxId)
                }
                val ch = Channel<ExecEvent>(Channel.UNLIMITED)
                ch.trySend(ExecEvent.Stdout("ok:$cmd".toByteArray(StandardCharsets.UTF_8)))
                ch.trySend(ExecEvent.Exited(0))
                ch.close()
                return object : ExecStreamSession {
                    override val streamId: String = "stream-$sandboxId"
                    override val channel: Channel<ExecEvent> = ch
                    override suspend fun writeStdin(data: ByteArray) {}
                    override suspend fun closeStdin() {}
                    override suspend fun resize(rows: Int, cols: Int) {}
                    override suspend fun signal(signal: Int) {}
                    override suspend fun kill() {}
                    override fun closeLocal() {
                        ch.close()
                    }
                }
            }

            override suspend fun startJob(
                sandboxId: String,
                cmd: String,
                args: List<String>,
                options: BuiltExecOptions?,
            ): JobInfo {
                if (!activeHandles.contains(sandboxId)) {
                    throw SandboxNotFoundException(sandboxId)
                }
                val jobId = "job-$sandboxId-${nextHandleSeq.incrementAndGet()}"
                jobToSandbox[jobId] = sandboxId
                return JobInfo(id = jobId, command = listOf(cmd) + args, state = JobState.RUNNING)
            }

            override suspend fun listJobs(sandboxId: String, includeAll: Boolean, limit: Int, cursor: String?): JobPage = error("unused")
            override suspend fun inspectJob(sandboxId: String, jobId: String): JobInfo {
                if (!activeHandles.contains(sandboxId)) {
                    throw SandboxNotFoundException(sandboxId)
                }
                return JobInfo(id = jobId, state = JobState.RUNNING)
            }
            override suspend fun waitJob(sandboxId: String, jobId: String): JobExit = error("unused")
            override suspend fun signalJob(sandboxId: String, jobId: String, signal: Int) = error("unused")
            override suspend fun killJob(sandboxId: String, jobId: String) = error("unused")
            override suspend fun jobLogs(
                sandboxId: String,
                jobId: String,
                options: JobLogOptions,
            ): List<JobLogEntry> = error("unused")
            override suspend fun inspectJob(jobId: String): JobInfo {
                val sandboxId = jobToSandbox[jobId] ?: throw SandboxNotFoundException(jobId)
                return inspectJob(sandboxId, jobId)
            }

            override suspend fun waitJob(jobId: String): JobExit = error("unused")
            override suspend fun signalJob(jobId: String, signal: Int) = error("unused")
            override suspend fun killJob(jobId: String) = error("unused")
            override suspend fun jobLogs(jobId: String, options: JobLogOptions): List<JobLogEntry> = error("unused")
            override suspend fun fsRead(sandboxId: String, path: String): ByteArray {
                if (!activeHandles.contains(sandboxId)) {
                    throw SandboxNotFoundException(sandboxId)
                }
                return "hello:$path".toByteArray(StandardCharsets.UTF_8)
            }

            override suspend fun fsWrite(sandboxId: String, path: String, data: ByteArray) = error("unused")
            override suspend fun fsList(sandboxId: String, path: String): List<FsEntry> = error("unused")
            override suspend fun fsMkdir(sandboxId: String, path: String) = error("unused")
            override suspend fun fsRemove(sandboxId: String, path: String) = error("unused")
            override suspend fun fsRemoveDir(sandboxId: String, path: String) = error("unused")
            override suspend fun fsCopy(sandboxId: String, from: String, to: String) = error("unused")
            override suspend fun fsRename(sandboxId: String, from: String, to: String) = error("unused")
            override suspend fun fsStat(sandboxId: String, path: String): FsMetadata = error("unused")
            override suspend fun fsExists(sandboxId: String, path: String): Boolean = activeHandles.contains(sandboxId)
            override suspend fun createVolume(spec: VolumeCreateSpec): VolumeInfo = error("unused")
            override suspend fun listVolumes(): List<VolumeInfo> = error("unused")
            override suspend fun getVolume(name: String): VolumeInfo = error("unused")
            override suspend fun removeVolume(name: String) = error("unused")
            override suspend fun listSnapshots(): List<SnapshotMetadata> = error("unused")
            override suspend fun getSnapshot(nameOrGroup: String): SnapshotMetadata = error("unused")
            override suspend fun removeSnapshot(nameOrGroup: String) = error("unused")
            override suspend fun restoreSnapshot(snapshotNameOrId: String, overrides: RestoreOverrides): SandboxCreateResult = error("unused")
            override fun close() {}
        }

        // Verify all derived factories share the parent sandbox's exact handleLease instance.
        runBlocking {
            val sb = Sandbox(
                id = "__msb_handle:direct",
                name = "direct",
                initialConfig = SandboxConfig(name = "direct", cmd = listOf("echo", "hi")),
                engine = engine,
            )
            activeHandles.add(sb.id)
            assertSame(sb.handleLease, sb.fs().handleLease)
            val detached = sb.execDetached("sleep", listOf("1"))
            assertSame(sb.handleLease, detached.handleLease)
            assertSame(sb.handleLease, sb.execDetachedWith("sleep") { arg("2") }.handleLease)
            assertSame(sb.handleLease, sb.getJob(detached.id).handleLease)
            assertSame(sb.handleLease, sb.execStream("echo", listOf("1")).handleLease)
            assertSame(sb.handleLease, sb.execStreamWith("echo") { arg("2") }.handleLease)
            assertSame(sb.handleLease, sb.execDefaultStream().handleLease)
            assertSame(sb.handleLease, sb.execDefaultStreamWith {}.handleLease)
            assertSame(sb.handleLease, sb.shellStream("echo ok").handleLease)
            engine.releaseSandboxHandle(sb.id)
        }

        // 1. SandboxFsOps keeps handleLease alive after parent Sandbox is GC'd, then releases once fs is GC'd.
        fun createFsDerived(): Triple<String, WeakReference<Sandbox>, SandboxFsOps> {
            val sb = runBlocking { Sandbox.get("fs-box", engine) }
            val fs = sb.fs()
            assertSame(sb.handleLease, fs.handleLease)
            return Triple(sb.id, WeakReference(sb), fs)
        }

        fun exerciseFsAfterSandboxGc(): Pair<String, WeakReference<SandboxHandleLease>> {
            val (handleId, sandboxRef, fs) = createFsDerived()
            val leaseRef = WeakReference(fs.handleLease!!)
            assertTrue(awaitGc(sandboxRef), "expected parent Sandbox to be GC'd")
            drainTracked()
            assertNotNull(leaseRef.get(), "SandboxFsOps must retain handleLease strongly")
            assertTrue(activeHandles.contains(handleId), "handle must remain active while SandboxFsOps is reachable")
            assertFalse(releasedHandles.contains(handleId), "handle must not be released while SandboxFsOps is reachable")
            val content = runBlocking { fs.readToString("/data.txt") }
            assertEquals("hello:/data.txt", content)
            Reference.reachabilityFence(fs)
            return handleId to leaseRef
        }

        val (fsHandleId, fsLeaseRef) = exerciseFsAfterSandboxGc()
        assertTrue(awaitGc(fsLeaseRef), "expected handleLease to be GC'd once SandboxFsOps is unreachable")
        drainTracked()
        assertFalse(activeHandles.contains(fsHandleId), "handle must be removed once handleLease is GC'd")
        assertTrue(releasedHandles.contains(fsHandleId), "handle must be released once handleLease is GC'd")

        // 2. Job keeps handleLease alive after parent Sandbox is GC'd, then releases once Job is GC'd.
        fun createJobDerived(): Triple<String, WeakReference<Sandbox>, Job> {
            val sb = runBlocking { Sandbox.get("job-box", engine) }
            val job = runBlocking { sb.execDetached("echo", listOf("hi")) }
            assertSame(sb.handleLease, job.handleLease)
            return Triple(sb.id, WeakReference(sb), job)
        }

        fun exerciseJobAfterSandboxGc(): Pair<String, WeakReference<SandboxHandleLease>> {
            val (handleId, sandboxRef, job) = createJobDerived()
            val leaseRef = WeakReference(job.handleLease!!)
            assertTrue(awaitGc(sandboxRef), "expected parent Sandbox to be GC'd")
            drainTracked()
            assertNotNull(leaseRef.get(), "Job must retain handleLease strongly")
            assertTrue(activeHandles.contains(handleId), "handle must remain active while Job is reachable")
            assertFalse(releasedHandles.contains(handleId), "handle must not be released while Job is reachable")
            val info = runBlocking { job.inspect() }
            assertEquals(job.id, info.id)
            Reference.reachabilityFence(job)
            return handleId to leaseRef
        }

        val (jobHandleId, jobLeaseRef) = exerciseJobAfterSandboxGc()
        assertTrue(awaitGc(jobLeaseRef), "expected handleLease to be GC'd once Job is unreachable")
        drainTracked()
        assertFalse(activeHandles.contains(jobHandleId), "handle must be removed once Job handleLease is GC'd")
        assertTrue(releasedHandles.contains(jobHandleId), "handle must be released once Job handleLease is GC'd")

        // 3. ExecHandle keeps handleLease alive after parent Sandbox is GC'd, then releases once ExecHandle is GC'd.
        fun createExecHandleDerived(): Triple<String, WeakReference<Sandbox>, ExecHandle> {
            val sb = runBlocking { Sandbox.get("exec-box", engine) }
            val handle = runBlocking { sb.execStream("echo", listOf("hi")) }
            assertSame(sb.handleLease, handle.handleLease)
            return Triple(sb.id, WeakReference(sb), handle)
        }

        fun exerciseExecHandleAfterSandboxGc(): Pair<String, WeakReference<SandboxHandleLease>> {
            val (handleId, sandboxRef, execHandle) = createExecHandleDerived()
            val leaseRef = WeakReference(execHandle.handleLease!!)
            assertTrue(awaitGc(sandboxRef), "expected parent Sandbox to be GC'd")
            drainTracked()
            assertNotNull(leaseRef.get(), "ExecHandle must retain handleLease strongly")
            assertTrue(activeHandles.contains(handleId), "handle must remain active while ExecHandle is reachable")
            assertFalse(releasedHandles.contains(handleId), "handle must not be released while ExecHandle is reachable")
            val output = runBlocking { execHandle.collect() }
            assertEquals("ok:echo", output.stdout())
            Reference.reachabilityFence(execHandle)
            return handleId to leaseRef
        }

        val (execHandleId, execLeaseRef) = exerciseExecHandleAfterSandboxGc()
        assertTrue(awaitGc(execLeaseRef), "expected handleLease to be GC'd once ExecHandle is unreachable")
        drainTracked()
        assertFalse(activeHandles.contains(execHandleId), "handle must be removed once ExecHandle handleLease is GC'd")
        assertTrue(releasedHandles.contains(execHandleId), "handle must be released once ExecHandle handleLease is GC'd")
    }

    @Test
    fun cloudDerivedFsRetainsNativeHandleAfterSandboxGcUntilFsIsCollected() {
        assumeTrue(isNativeLibraryLoaded(), "libmicrosandbox_uniffi not present on java.library.path")
        assumeTrue(RustCore.hasCloudRuntime(), "libmicrosandbox_uniffi built without cloud feature")

        val sandboxId = "sb-gc-lease"
        fun sandboxWire(): String =
            """{"id":"$sandboxId","org_id":"org-1","name":"gc-lease","slug":"gc-lease","status":"running","ephemeral":false,"created_at":"2026-06-01T12:00:00Z"}"""

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/v1/sandboxes") { exchange ->
            val method = exchange.requestMethod
            val path = exchange.requestURI.path
            when {
                method == "GET" && path == "/v1/sandboxes/by-name/gc-lease" -> {
                    sendJson(exchange, 200, sandboxWire())
                }
                method == "GET" && path == "/v1/sandboxes/$sandboxId" -> {
                    sendJson(exchange, 200, sandboxWire())
                }
                else -> sendJson(exchange, 404, """{"error":{"code":"sandbox_not_found","message":"not found"}}""")
            }
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"
            RemoteContext(apiKey = "msb_test_cloud_key", url = baseUrl).use { cloud ->
                fun createCloudFs(): Triple<String, WeakReference<Sandbox>, SandboxFsOps> {
                    val sb = runBlocking { Sandbox.get("gc-lease", cloud.engine) }
                    return Triple(sb.id, WeakReference(sb), sb.fs())
                }

                fun verifyAliveWhileFsReachable(): Pair<String, WeakReference<SandboxHandleLease>> {
                    val (handleId, sandboxRef, fs) = createCloudFs()
                    val leaseRef = WeakReference(fs.handleLease!!)
                    assertTrue(awaitGc(sandboxRef), "expected parent Sandbox to be GC'd")
                    cloud.engine.drainReleasedHandles()
                    assertNotNull(leaseRef.get(), "SandboxFsOps must retain handleLease strongly")
                    assertTrue(
                        cloud.engine.handleNames.containsKey(handleId),
                        "NativeRuntimeEngine must retain handle while SandboxFsOps is reachable",
                    )
                    assertEquals(SandboxStatus.RUNNING, runBlocking { cloud.engine.sandboxStatus(handleId) })
                    Reference.reachabilityFence(fs)
                    return handleId to leaseRef
                }

                val (handleId, leaseRef) = verifyAliveWhileFsReachable()
                assertTrue(awaitGc(leaseRef), "expected handleLease to be GC'd once SandboxFsOps is unreachable")
                cloud.engine.drainReleasedHandles()
                assertFalse(
                    cloud.engine.handleNames.containsKey(handleId),
                    "NativeRuntimeEngine must release handleNames entry after handleLease is GC'd",
                )
                assertFailsWith<SandboxNotFoundException> {
                    runBlocking { cloud.engine.sandboxStatus(handleId) }
                }
            }
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun jobOperationsRouteThroughOwningHandleLeaseAfterOtherHandleListsAndReleases() = runTest {
        val nextHandleSeq = AtomicInteger(0)
        val activeHandles = ConcurrentHashMap.newKeySet<String>()
        val jobSandboxes = ConcurrentHashMap<String, String>()
        val recordedCalls = CopyOnWriteArrayList<Triple<String, String, String>>()
        val knownJob = JobInfo(id = "job-shared-1", command = listOf("sleep", "30"), state = JobState.RUNNING)

        fun requireActiveHandle(sandboxId: String) {
            if (!activeHandles.contains(sandboxId)) {
                throw SandboxNotFoundException(sandboxId)
            }
        }

        val engine = object : SandboxEngine, HandleAwareSandboxEngine {
            override val defaultSnapshotFull: Boolean = false

            override suspend fun getSandboxHandle(name: String): Pair<String, SandboxInfo> {
                val handleId = "__msb_handle:${nextHandleSeq.incrementAndGet()}"
                activeHandles.add(handleId)
                return handleId to SandboxInfo(
                    id = handleId,
                    name = name,
                    status = SandboxStatus.RUNNING,
                )
            }

            override suspend fun removeSnapshotById(id: String) = error("unused")
            override fun releaseSandboxHandle(sandboxId: String) {
                activeHandles.remove(sandboxId)
            }
            override fun trackSandboxHandle(owner: Any, sandboxId: String) {}

            override suspend fun hostCapabilities(): HostCapabilities = error("unused")
            override suspend fun createSandbox(config: SandboxConfig): SandboxCreateResult = error("unused")
            override suspend fun resumeSandbox(config: SandboxConfig, snapshotId: String): SandboxCreateResult = error("unused")
            override suspend fun sandboxInfo(sandboxId: String): SandboxInfo = error("unused")
            override suspend fun sandboxStatus(sandboxId: String): SandboxStatus = error("unused")
            override suspend fun sandboxConfig(sandboxId: String): JsonObject = error("unused")
            override suspend fun sandboxMetrics(sandboxId: String): SandboxMetrics = error("unused")
            override suspend fun sandboxLogs(sandboxId: String, options: LogReadOptions): List<LogEntry> = error("unused")
            override suspend fun sandboxPing(sandboxId: String): SandboxPingResult = error("unused")
            override suspend fun sandboxTouch(sandboxId: String): SandboxTouchResult = error("unused")
            override suspend fun sandboxModify(sandboxId: String, options: ModifyOptions): SandboxModificationPlan = error("unused")
            override suspend fun sandboxSnapshot(sandboxId: String, group: String, options: SnapshotCaptureOptions): SnapshotMetadata = error("unused")
            override suspend fun sandboxFork(sandboxId: String, newName: String): SandboxCreateResult = error("unused")
            override suspend fun sandboxSuspend(sandboxId: String, snapshotId: String): SuspendResult = error("unused")
            override suspend fun sandboxRestart(sandboxId: String): SandboxCreateResult = error("unused")
            override suspend fun sandboxStop(sandboxId: String, timeoutMs: Long?) = error("unused")
            override suspend fun sandboxDestroy(sandboxId: String) = error("unused")
            override suspend fun listSandboxes(): SandboxPage = error("unused")
            override suspend fun removeSandbox(name: String) = error("unused")
            override suspend fun execRun(sandboxId: String, cmd: String, args: List<String>, options: BuiltExecOptions?): ExecOutput = error("unused")
            override suspend fun execDefault(sandboxId: String, options: BuiltExecOptions?): ExecOutput = error("unused")
            override suspend fun execStreamStart(sandboxId: String, cmd: String, args: List<String>, options: BuiltExecOptions?): ExecStreamSession = error("unused")

            override suspend fun startJob(
                sandboxId: String,
                cmd: String,
                args: List<String>,
                options: BuiltExecOptions?,
            ): JobInfo {
                requireActiveHandle(sandboxId)
                jobSandboxes[knownJob.id] = sandboxId
                return knownJob
            }

            override suspend fun listJobs(
                sandboxId: String,
                includeAll: Boolean,
                limit: Int,
                cursor: String?,
            ): JobPage {
                requireActiveHandle(sandboxId)
                // Mirror NativeRuntimeEngine mutating jobSandboxes[jobId] = sandboxId on listJobs.
                jobSandboxes[knownJob.id] = sandboxId
                return JobPage(items = listOf(knownJob))
            }

            override suspend fun inspectJob(sandboxId: String, jobId: String): JobInfo {
                requireActiveHandle(sandboxId)
                recordedCalls.add(Triple("inspect", sandboxId, jobId))
                return knownJob
            }

            override suspend fun waitJob(sandboxId: String, jobId: String): JobExit {
                requireActiveHandle(sandboxId)
                recordedCalls.add(Triple("wait", sandboxId, jobId))
                return JobExit(code = 0, success = true)
            }

            override suspend fun signalJob(sandboxId: String, jobId: String, signal: Int) {
                requireActiveHandle(sandboxId)
                recordedCalls.add(Triple("signal:$signal", sandboxId, jobId))
            }

            override suspend fun killJob(sandboxId: String, jobId: String) {
                requireActiveHandle(sandboxId)
                recordedCalls.add(Triple("kill", sandboxId, jobId))
            }

            override suspend fun jobLogs(
                sandboxId: String,
                jobId: String,
                options: JobLogOptions,
            ): List<JobLogEntry> {
                requireActiveHandle(sandboxId)
                recordedCalls.add(Triple("logs", sandboxId, jobId))
                return listOf(
                    JobLogEntry(
                        timestamp = 1L,
                        source = JobOutputSource.STDOUT,
                        data = "ok".toByteArray(StandardCharsets.UTF_8),
                        cursor = "1",
                    ),
                )
            }

            override suspend fun inspectJob(jobId: String): JobInfo =
                inspectJob(jobSandboxes[jobId] ?: throw SandboxNotFoundException(jobId), jobId)

            override suspend fun waitJob(jobId: String): JobExit =
                waitJob(jobSandboxes[jobId] ?: throw SandboxNotFoundException(jobId), jobId)

            override suspend fun signalJob(jobId: String, signal: Int) =
                signalJob(jobSandboxes[jobId] ?: throw SandboxNotFoundException(jobId), jobId, signal)

            override suspend fun killJob(jobId: String) =
                killJob(jobSandboxes[jobId] ?: throw SandboxNotFoundException(jobId), jobId)

            override suspend fun jobLogs(jobId: String, options: JobLogOptions): List<JobLogEntry> =
                jobLogs(jobSandboxes[jobId] ?: throw SandboxNotFoundException(jobId), jobId, options)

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
            override suspend fun listSnapshots(): List<SnapshotMetadata> = error("unused")
            override suspend fun getSnapshot(nameOrGroup: String): SnapshotMetadata = error("unused")
            override suspend fun removeSnapshot(nameOrGroup: String) = error("unused")
            override suspend fun restoreSnapshot(snapshotNameOrId: String, overrides: RestoreOverrides): SandboxCreateResult = error("unused")
            override fun close() {}
        }

        val sb1 = Sandbox.get("shared-job-box", engine)
        val job1 = sb1.execDetached("sleep", listOf("30"))
        assertSame(sb1.handleLease, job1.handleLease)

        // Second handle lists the same job (overwriting mutable jobSandboxes[jobId]) and is then released.
        val sb2 = Sandbox.get("shared-job-box", engine)
        assertNotEquals(sb1.id, sb2.id)
        val listed = sb2.listJobs()
        assertEquals(listOf(knownJob.id), listed.items.map { it.id })
        assertEquals(sb2.id, jobSandboxes[knownJob.id])

        engine.releaseSandboxHandle(sb2.id)
        assertFalse(activeHandles.contains(sb2.id))

        // Confirm the legacy 1-arg lookup would fail because jobSandboxes now points at released sb2.
        assertFailsWith<SandboxNotFoundException> {
            engine.inspectJob(knownJob.id)
        }

        // Every Job operation and sb1.getJob must route through sb1's own handleLease.id.
        assertEquals(knownJob.id, job1.inspect().id)
        assertEquals(0, job1.wait().code)
        job1.signal(15)
        job1.kill()
        assertEquals("ok", job1.logs(JobLogOptions(tail = 5)).single().text())

        val fetchedFromSb1 = sb1.getJob(knownJob.id)
        assertSame(sb1.handleLease, fetchedFromSb1.handleLease)
        assertEquals(knownJob.id, fetchedFromSb1.inspect().id)

        assertEquals(
            listOf(
                Triple("inspect", sb1.handleLease.id, knownJob.id),
                Triple("wait", sb1.handleLease.id, knownJob.id),
                Triple("signal:15", sb1.handleLease.id, knownJob.id),
                Triple("kill", sb1.handleLease.id, knownJob.id),
                Triple("logs", sb1.handleLease.id, knownJob.id),
                Triple("inspect", sb1.handleLease.id, knownJob.id),
                Triple("inspect", sb1.handleLease.id, knownJob.id),
            ),
            recordedCalls,
        )

        if (isNativeLibraryLoaded()) {
            recordedCalls.clear()
            RustBackedSandboxEngine(engine).use { wrapped ->
                val wrappedSb1 = Sandbox.get("shared-job-box", wrapped)
                val wrappedJob = wrappedSb1.execDetached("sleep", listOf("30"))
                val wrappedSb2 = Sandbox.get("shared-job-box", wrapped)
                wrappedSb2.listJobs()
                wrapped.releaseSandboxHandle(wrappedSb2.id)

                assertEquals(knownJob.id, wrappedJob.inspect().id)
                assertEquals(0, wrappedJob.wait().code)
                wrappedJob.signal(9)
                wrappedJob.kill()
                assertEquals("ok", wrappedJob.logs().single().text())
                assertEquals(knownJob.id, wrappedSb1.getJob(knownJob.id).id)

                assertEquals(
                    listOf(
                        Triple("inspect", wrappedSb1.handleLease.id, knownJob.id),
                        Triple("wait", wrappedSb1.handleLease.id, knownJob.id),
                        Triple("signal:9", wrappedSb1.handleLease.id, knownJob.id),
                        Triple("kill", wrappedSb1.handleLease.id, knownJob.id),
                        Triple("logs", wrappedSb1.handleLease.id, knownJob.id),
                        Triple("inspect", wrappedSb1.handleLease.id, knownJob.id),
                    ),
                    recordedCalls,
                )
            }
        }
    }

    private fun awaitGc(ref: WeakReference<*>, timeoutMs: Long = 5_000L): Boolean {
        val deadline = System.nanoTime() + timeoutMs * 1_000_000L
        while (ref.get() != null && System.nanoTime() < deadline) {
            System.gc()
            System.runFinalization()
            Thread.sleep(15)
        }
        return ref.get() == null
    }

    private fun sendJson(
        exchange: HttpExchange,
        status: Int,
        body: String,
        extraHeaders: Map<String, String> = emptyMap(),
    ) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        exchange.responseHeaders.add("Content-Type", "application/json")
        for ((k, v) in extraHeaders) {
            exchange.responseHeaders.add(k, v)
        }
        exchange.sendResponseHeaders(status, bytes.size.toLong())
        exchange.responseBody.use { it.write(bytes) }
    }

    private fun parseQueryParams(query: String?): Map<String, String> {
        if (query.isNullOrBlank()) return emptyMap()
        return query.split('&')
            .mapNotNull { part ->
                val idx = part.indexOf('=')
                if (idx <= 0) null else part.substring(0, idx) to part.substring(idx + 1)
            }
            .toMap()
    }

    private fun sha256Hex(text: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(text.toByteArray(StandardCharsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }
}

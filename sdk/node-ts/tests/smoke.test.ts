import { randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Sandbox } from "../dist/index.js";
import { msbPath } from "../dist/internal/resolve-binary.js";
import type { PullProgress, SecretModifySpec } from "../dist/index.js";

const SANDBOX_NAME = `sdk-smoke-${randomUUID()}`;


async function waitForSandboxMetrics(sb: Sandbox) {
  let lastError: unknown;

  // The runtime publishes the live metrics slot asynchronously after boot
  // readiness, so `create()` can return just before the first slot appears.
  for (let attempt = 0; attempt < 20; attempt++) {
    try {
      return await sb.metrics();
    } catch (error) {
      if (
        !(error instanceof Error) ||
        !error.message.includes("no live metrics slot")
      ) {
        throw error;
      }
      lastError = error;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }

  throw lastError;
}

describe.skipIf(!msbPath())("end-to-end smoke", () => {
  let sb: Sandbox;

  beforeAll(async () => {
    sb = await Sandbox.builder(SANDBOX_NAME)
      .image("ghcr.io/superradcompany/ci/alpine")
      .cpus(1)
      .memory(512)
      .label("setup_db", "one").label("setupDb", "two")
      .script("setup_db", "echo one").script("setupDb", "echo two")
      .network(n => n.secretEnvSimple("SDK_SECRET_TOKEN", "dummy-private-value", "example.com"))
      .create();
  });

  afterAll(async () => {
    await sb?.stop().catch(() => undefined);
    await Sandbox.remove(SANDBOX_NAME).catch(() => undefined);
  });

  it("exposes only the generated secret placeholder to guest code", async () => {
    const out = await sb.exec("sh", ["-c", 'printf "%s" "$SDK_SECRET_TOKEN"']);
    expect(out.success).toBe(true);
    expect(out.stdout()).toBe("$MSB_SDK_SECRET_TOKEN");
    expect(out.stdout()).not.toContain("dummy-private-value");
    const handle = await Sandbox.get(SANDBOX_NAME);
    for (const observation of [await sb.config(), await handle.config()]) {
      const config = observation.spec;
      expect(config.labels).toEqual({ setup_db: "one", setupDb: "two" });
      expect(config.runtime.scripts).toEqual({ setup_db: "echo one", setupDb: "echo two" });
    }
  });

  it("exposes name synchronously", () => {
    expect(sb.name).toBe(SANDBOX_NAME);
  });

  it("runs a command via exec()", async () => {
    const out = await sb.exec("echo", ["hello"]);
    expect(out.success).toBe(true);
    expect(out.stdout()).toBe("hello\n");
  });

  it("streams events via execStream()", async () => {
    const handle = await sb.execStream("sh", [
      "-c",
      "echo a; echo b 1>&2; exit 7",
    ]);
    let stdout = "";
    let stderr = "";
    let code: number | null = null;
    for await (const ev of handle) {
      if (ev.kind === "stdout") stdout += new TextDecoder().decode(ev.data);
      if (ev.kind === "stderr") stderr += new TextDecoder().decode(ev.data);
      if (ev.kind === "exited") code = ev.code;
    }
    expect(stdout).toBe("a\n");
    expect(stderr).toBe("b\n");
    expect(code).toBe(7);
  });

  it.skipIf(process.platform === "win32")("closes an idle event follower with pending reads", async () => {
    const events = await sb.eventStream({ follow: true, since: new Date(Date.now() + 60_000) });
    const pending = Promise.all([events.recv(), events.recv()]);

    expect(await Promise.race([pending, delay(25, "waiting")])).toBe("waiting");
    await Promise.all([events.close(), events[Symbol.asyncDispose]()]);
    await expect(pending).resolves.toEqual([null, null]);
    await expect(events.recv()).resolves.toBeNull();
  }, 5_000);

  it("keeps stdin open across an empty write", async () => {
    const handle = await sb.execStreamWith("cat", (exec) => exec.stdinPipe());
    const stdin = await handle.takeStdin();
    expect(stdin).not.toBeNull();

    await stdin!.write("aaaaa");
    await stdin!.write("");
    await stdin!.write(new Uint8Array());
    await stdin!.write("bbbbb");
    await stdin!.close();

    await stdin!.write("");
    await expect(stdin!.write("after EOF")).rejects.toThrow(/stdin closed/);

    const out = await handle.collect();
    expect(out.success).toBe(true);
    expect(out.stdout()).toBe("aaaaabbbbb");
  });

  it("resizes a TTY while recv() is pending", async () => {
    const handle = await sb.execStreamWith("sh", (exec) =>
      exec
        .args(["-c", "printf 'ready\\n'; read value; stty size"])
        .stdinPipe()
        .tty(true),
    );
    const stdin = await handle.takeStdin();
    expect(stdin).not.toBeNull();

    while (true) {
      const event = await handle.recv();
      expect(event).not.toBeNull();
      if (
        event?.kind === "stdout" &&
        new TextDecoder().decode(event.data).includes("ready")
      ) {
        break;
      }
    }

    const pendingEvent = handle.recv();
    let timeout: ReturnType<typeof setTimeout> | undefined;
    try {
      await Promise.race([
        handle.resize(40, 100),
        new Promise<never>((_, reject) => {
          timeout = setTimeout(() => reject(new Error("resize timed out")), 5_000);
        }),
      ]);
    } finally {
      if (timeout !== undefined) clearTimeout(timeout);
    }

    await stdin?.write("continue\n");
    const events = [await pendingEvent];
    for await (const event of handle) events.push(event);
    let output = "";
    for (const event of events) {
      if (event?.kind === "stdout") {
        output += new TextDecoder().decode(event.data);
      }
    }
    expect(output).toContain("40 100");
  });

  it("reads and writes files via SandboxFsOps", async () => {
    const fs = sb.fs();
    await fs.write("/tmp/x.txt", "data\n");
    expect(await fs.readToString("/tmp/x.txt")).toBe("data\n");
    expect(await fs.exists("/tmp/x.txt")).toBe(true);
    expect(await fs.exists("/tmp/missing.txt")).toBe(false);
  });

  it("snapshots metrics", async () => {
    const m = await waitForSandboxMetrics(sb);
    expect(m.timestamp).toBeInstanceOf(Date);
    expect(typeof m.cpuPercent).toBe("number");
  });

  it("pings and touches the running sandbox", async () => {
    const ping = await sb.ping();
    expect(ping.name).toBe(SANDBOX_NAME);
    expect(ping.latencyMs).toBeGreaterThanOrEqual(0);

    const touch = await sb.touch();
    expect(touch.name).toBe(SANDBOX_NAME);
    expect(touch.activitySeq).toBeGreaterThan(0);

    const handle = await Sandbox.get(SANDBOX_NAME);
    await expect(handle.ping()).resolves.toMatchObject({ name: SANDBOX_NAME });
    await expect(handle.touch()).resolves.toMatchObject({ name: SANDBOX_NAME });
  });

  it("plans a dry-run modification without applying it", async () => {
    const plan = await sb.modify({
      cpus: 2,
      rootDiskSize: 8192,
      labels: { tier: "gold" },
      dryRun: true,
    });
    expect(plan.sandbox).toBe(SANDBOX_NAME);
    expect(plan.applied).toBe(false);
    expect(plan.policy).toBe("no_restart");
    const fields = plan.changes.map((change) => change.field);
    expect(fields).toContain("cpus");
    expect(fields).toContain("root_disk_size");
    expect(fields).toContain("label");

    const handle = await Sandbox.get(SANDBOX_NAME);
    const handlePlan = await handle.modify({
      env: { MODIFIED: "1" },
      dryRun: true,
    });
    expect(handlePlan.sandbox).toBe(SANDBOX_NAME);
    expect(handlePlan.applied).toBe(false);
  });

  it("plans each secret policy field on the sandbox and on a handle", async () => {
    const handle = await Sandbox.get(SANDBOX_NAME);
    const specs: SecretModifySpec[] = [
      { substitution: { headerFields: ["authorization"] } },
      { violationAction: "block" },
      { requireTlsIdentity: false },
      { allowPlaceholderFor: ["logs.example.com"] },
    ];
    for (const [target, spec] of [sb, handle].flatMap((t) => specs.map((s) => [t, s] as const))) {
      const plan = await target.modify({
        secrets: { SDK_SECRET_TOKEN: spec },
        policy: "restart",
        dryRun: true,
      });
      expect(plan.applied).toBe(false);
      expect(plan.changes).toContainEqual(
        expect.objectContaining({
          kind: "config",
          field: "secret.SDK_SECRET_TOKEN.policy",
          disposition: "requires restart",
        }),
      );
    }
  });

  it("rejects an unknown secret violation action", async () => {
    await expect(
      sb.modify({
        secrets: { SDK_SECRET_TOKEN: { violationAction: "explode" as never } },
        policy: "restart",
        dryRun: true,
      }),
    ).rejects.toThrow('secret "SDK_SECRET_TOKEN": invalid secret violation action: explode');
  });

  it("rejects a substitution rule with no location before persisting it", async () => {
    await expect(
      sb.modify({
        secrets: { SDK_SECRET_TOKEN: { substitution: { headers: false } } },
        policy: "next_start",
      }),
    ).rejects.toThrow("invalid secret configuration");

    // `headerFields: []` is the stored all-header rule, so nothing to plan.
    const plan = await sb.modify({
      secrets: { SDK_SECRET_TOKEN: { substitution: { headerFields: [] } } },
      policy: "restart",
      dryRun: true,
    });
    expect(plan.changes.map((change) => change.field)).not.toContain(
      "secret.SDK_SECRET_TOKEN.policy",
    );
  });
});

describe.skipIf(!msbPath())("Node.js SDK Pull Progress", () => {
	const NAME_ITER = "sdk-pp-i";
	const NAME_RECV = "sdk-pp-r";
	const NAME_DETACHED = "sdk-pp-d";
	const NAME_ERROR = "sdk-pp-e";
	const STARTUP_TEST_TIMEOUT_MS = 300_000;

	afterAll(async () => {
		for (const n of [NAME_ITER, NAME_RECV, NAME_DETACHED, NAME_ERROR]) {
			await Sandbox.remove(n).catch(() => {});
		}
	});

	it("emits resolving → resolved → complete in order with populated fields", async () => {
		// pullPolicy:"always" forces a fresh resolve so we reliably see the
		// resolving→resolved→complete milestone sequence. Layer events may or
		// may not appear depending on local cache state.
		const session = await Sandbox.builder(NAME_ITER)
			.image("ghcr.io/superradcompany/ci/alpine")
			.cpus(1)
			.memory(512)
			.replace()
			.pullPolicy("always")
			.createWithPullProgress();

		const events: PullProgress[] = [];
		for await (const ev of session) events.push(ev);

		expect(events.length).toBeGreaterThan(0);

		const first = events[0];
		if (first.kind !== "resolving") throw new Error(`expected first event to be resolving, got ${first.kind}`);
		expect(first.reference).toBeTruthy();
		const reference = first.reference;

		const resolved = events.find((e) => e.kind === "resolved");
		if (resolved?.kind !== "resolved") throw new Error("resolved event missing");
		expect(resolved.reference).toBe(reference);
		expect(resolved.manifestDigest).toBeTruthy();
		expect(resolved.layerCount).toBeGreaterThan(0);

		const last = events[events.length - 1];
		if (last.kind !== "complete") throw new Error(`expected last event to be complete, got ${last.kind}`);
		expect(last.reference).toBe(reference);
		expect(last.layerCount).toBe(resolved.layerCount);

		const idx = (t: PullProgress["kind"]) => events.findIndex((e) => e.kind === t);
		expect(idx("resolving")).toBeLessThan(idx("resolved"));
		expect(idx("resolved")).toBeLessThan(idx("complete"));

		// Field population is best-effort — layer events only fire on cache miss.
		const progress = events.find((e) => e.kind === "layerDownloadProgress");
		if (progress?.kind === "layerDownloadProgress") {
			expect(progress.layerIndex).toBeGreaterThanOrEqual(0);
			expect(progress.digest).toBeTruthy();
			expect(progress.downloadedBytes).toBeGreaterThanOrEqual(0);
		}

		const sb = await session.awaitSandbox();
		expect(sb.name).toBe(NAME_ITER);
		await expect(session.awaitSandbox()).rejects.toThrow(/already (called|consumed)/);
		await sb.stop();
	}, STARTUP_TEST_TIMEOUT_MS);

	it("streams events via recv() without the async iterator", async () => {
		const session = await Sandbox.builder(NAME_RECV)
			.image("ghcr.io/superradcompany/ci/alpine")
			.cpus(1)
			.memory(512)
			.replace()
			.createWithPullProgress();

		const eventTypes: string[] = [];
		let ev = await session.progress.recv();
		while (ev !== null) {
			eventTypes.push(ev.kind);
			ev = await session.progress.recv();
		}

		expect(eventTypes.length).toBeGreaterThanOrEqual(3);
		expect(eventTypes[0]).toBe("resolving");
		expect(eventTypes).toContain("resolved");
		expect(eventTypes[eventTypes.length - 1]).toBe("complete");

		const sb = await session.awaitSandbox();
		await sb.stop();
	}, STARTUP_TEST_TIMEOUT_MS);

	it("detached createWithPullProgress yields events and creates a detached sandbox", async () => {
		const session = await Sandbox.builder(NAME_DETACHED)
			.image("ghcr.io/superradcompany/ci/alpine")
			.cpus(1)
			.memory(512)
			.replace()
			.detached(true)
			.createWithPullProgress();

		const types: string[] = [];
		for await (const ev of session) types.push(ev.kind);

		expect(types[0]).toBe("resolving");
		expect(types).toContain("resolved");
		expect(types[types.length - 1]).toBe("complete");

		const sb = await session.awaitSandbox();
		expect(sb.name).toBe(NAME_DETACHED);

		await sb.stop();
	}, STARTUP_TEST_TIMEOUT_MS);

	it("result() rejects when the image cannot be pulled", async () => {
		// pullPolicy:"never" with an image that is not in the local cache
		// forces a fast failure without hitting any network.
		const session = await Sandbox.builder(NAME_ERROR)
			.image("sdk-nonexistent-image-xyz789:never")
			.cpus(1)
			.memory(512)
			.replace()
			.pullPolicy("never")
			.createWithPullProgress();

		for await (const _ev of session) {}

		await expect(session.awaitSandbox()).rejects.toThrow(/not.*cache|cached|not found/i);
	}, 60_000);
});

describe.skipIf(!msbPath())("listWith by labels", () => {
  const owner = `sdk-owner-${process.pid}`;
  const webName = "sdk-label-web";
  const jobName = "sdk-label-job";
  const otherName = "sdk-label-other";
  let created: Sandbox[] = [];

  const build = (name: string) =>
    Sandbox.builder(name)
      .image("ghcr.io/superradcompany/ci/alpine")
      .cpus(1)
      .memory(512)
      .replace();

  beforeAll(async () => {
    created = await Promise.all([
      build(webName).label("owner", owner).label("tier", "web").create(),
      build(jobName).label("owner", owner).label("tier", "job").create(),
      build(otherName).label("owner", `${owner}-else`).create(),
    ]);
  }, 300_000);

  afterAll(async () => {
    for (const sb of created) await sb.stop().catch(() => undefined);
    for (const n of [webName, jobName, otherName]) {
      await Sandbox.remove(n).catch(() => undefined);
    }
  });

  it("filters by a single label (AND across sandboxes)", async () => {
    const { sandboxes: handles } = await Sandbox.listWith((list) =>
      list.label("owner", owner),
    );
    const names = handles.map((h) => h.name);
    expect(names).toContain(webName);
    expect(names).toContain(jobName);
    expect(names).not.toContain(otherName);

    const web = handles.find((h) => h.name === webName);
    expect(web).toBeDefined();
    await expect(web!.info()).resolves.toMatchObject({ name: webName });
  });

  it("AND-matches multiple labels", async () => {
    const { sandboxes } = await Sandbox.listWith((list) =>
      list.labels({ owner, tier: "web" }),
    );
    const names = sandboxes.map((h) => h.name);
    expect(names).toContain(webName);
    expect(names).not.toContain(jobName);
    expect(names).not.toContain(otherName);
  });
});

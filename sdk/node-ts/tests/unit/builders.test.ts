import { describe, expect, it, vi } from "vitest";
import {
  GiB,
  ImageBuilder,
  InterfaceOverridesBuilder,
  intoRootfsSource,
  InvalidConfigError,
  MiB,
  MountBuilder,
  NetworkBuilder,
  PatchBuilder,
  RootDiskBuilder,
  Sandbox,
  SecretBuilder,
  SecretSource,
  Stdin,
} from "../../dist/index.js";


describe("intoRootfsSource", () => {
  it("treats absolute paths as bind mounts", () => {
    expect(intoRootfsSource("/srv/rootfs")).toEqual({
      kind: "bind",
      path: "/srv/rootfs",
    });
  });

  it("treats relative paths as bind mounts", () => {
    expect(intoRootfsSource("./rootfs")).toEqual({
      kind: "bind",
      path: "./rootfs",
    });
  });

  it("recognises disk-image extensions regardless of leading slash", () => {
    expect(intoRootfsSource("./alpine.qcow2")).toEqual({
      kind: "disk",
      path: "./alpine.qcow2",
      format: "qcow2",
    });
    expect(intoRootfsSource("foo.raw")).toEqual({
      kind: "disk",
      path: "foo.raw",
      format: "raw",
    });
  });

  it("falls back to OCI references", () => {
    expect(intoRootfsSource("python:3.12")).toEqual({
      kind: "oci",
      reference: "python:3.12",
    });
  });

  it("passes through structured RootfsSource values", () => {
    const src = { kind: "oci" as const, reference: "alpine" };
    expect(intoRootfsSource(src)).toBe(src);
  });

  it("treats Windows-style paths as bind mounts on Windows hosts", () => {
    const original = process.platform;
    Object.defineProperty(process, "platform", { value: "win32" });
    try {
      expect(intoRootfsSource("C:\\images\\rootfs")).toEqual({
        kind: "bind",
        path: "C:\\images\\rootfs",
      });
      expect(intoRootfsSource("C:/images/rootfs")).toEqual({
        kind: "bind",
        path: "C:/images/rootfs",
      });
      expect(intoRootfsSource(".\\rootfs")).toEqual({
        kind: "bind",
        path: ".\\rootfs",
      });
      expect(intoRootfsSource("C:\\images\\disk.qcow2")).toEqual({
        kind: "disk",
        path: "C:\\images\\disk.qcow2",
        format: "qcow2",
      });
      // OCI references stay OCI even on Windows.
      expect(intoRootfsSource("python:3.12")).toEqual({
        kind: "oci",
        reference: "python:3.12",
      });
    } finally {
      Object.defineProperty(process, "platform", { value: original });
    }
  });

  it("does not treat Windows-style paths as bind mounts on POSIX hosts", () => {
    if (process.platform === "win32") return;
    expect(intoRootfsSource("C:\\images\\rootfs")).toEqual({
      kind: "oci",
      reference: "C:\\images\\rootfs",
    });
  });
});

describe("MountBuilder", () => {
  it("preserves owned storage without a named or host source", () => {
    const directory = new MountBuilder("/cache")
      .owned({ quotaMib: 512 }).owner(0, 0).build();
    expect(directory).toMatchObject({
      kind: "owned", ownedKind: "dir", quotaMib: 512,
      overrideUid: 0, overrideGid: 0,
    });
    expect(directory.host).toBeUndefined();
    expect(directory.name).toBeUndefined();
    const disk = new MountBuilder("/data")
      .owned({ kind: "disk", sizeMib: 10240 }).noexec().nosuid().nodev().build();
    expect(disk).toMatchObject({
      kind: "owned", ownedKind: "disk", sizeMib: 10240,
      noexec: true, nosuid: true, nodev: true,
    });
    expect(disk.host).toBeUndefined();
    expect(disk.name).toBeUndefined();
    expect(disk.statVirtualization).toBeUndefined();
  });

  it("rejects invalid owned storage settings", () => {
    expect(() => new MountBuilder("/data").owned({ kind: "disk" }).build()).toThrow();
    expect(() => new MountBuilder("/data").owned({ kind: "disk", sizeMib: 0 }).build()).toThrow();
    expect(() => new MountBuilder("/data").owned({ sizeMib: 64 }).build()).toThrow();
    expect(() => new MountBuilder("/data").owned({ kind: "disk", sizeMib: 64, quotaMib: 0 }).build()).toThrow();
    expect(() => new MountBuilder("/data").owned({ kind: "disk", sizeMib: 64 }).owner(0, 0).build()).toThrow();
    for (const size of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 32]) {
      expect(() => new MountBuilder("/data").owned({ kind: "disk", sizeMib: size })).toThrow();
    }
    expect(() => new MountBuilder("/data").owned({ name: "shared" } as never)).toThrow(/unsupported owned/);
    expect(() => new MountBuilder("/data").owned({ kind: "directory" } as never)).toThrow(/invalid owned/);
  });

  it("builds a bind mount with default writeable flag", () => {
    const m = new MountBuilder("/data").bind("/host/data").build();
    expect(m).toEqual({
      kind: "bind",
      host: "/host/data",
      guest: "/data",
      readonly: false,
      noexec: false,
      nosuid: false,
      nodev: false,
      statVirtualization: "strict",
      hostPermissions: "private",
    });
  });

  it("builds a tmpfs mount with size and uniform readonly", () => {
    const m = new MountBuilder("/scratch")
      .tmpfs()
      .size(MiB(64))
      .readonly()
      .build();
    expect(m).toEqual({
      kind: "tmpfs",
      guest: "/scratch",
      sizeMib: 64,
      readonly: true,
      noexec: false,
      nosuid: false,
      nodev: false,
    });
  });

  it("propagates noexec across mount kinds", () => {
    expect(
      new MountBuilder("/data").bind("/host/data").noexec().build(),
    ).toMatchObject({ kind: "bind", noexec: true });
    expect(new MountBuilder("/cache").named("v1").noexec().build()).toMatchObject(
      { kind: "named", noexec: true },
    );
    expect(new MountBuilder("/scratch").tmpfs().noexec().build()).toMatchObject({
      kind: "tmpfs",
      noexec: true,
    });
    expect(
      new MountBuilder("/seed").disk("./fixture.qcow2").noexec().build(),
    ).toMatchObject({ kind: "disk", noexec: true });
  });

  it("propagates nosuid and nodev across mount kinds", () => {
    expect(
      new MountBuilder("/data").bind("/host/data").nosuid().nodev().build(),
    ).toMatchObject({ kind: "bind", nosuid: true, nodev: true });
    expect(new MountBuilder("/cache").named("v1").nosuid().nodev().build()).toMatchObject(
      { kind: "named", nosuid: true, nodev: true },
    );
    expect(new MountBuilder("/scratch").tmpfs().nosuid().nodev().build()).toMatchObject({
      kind: "tmpfs",
      nosuid: true,
      nodev: true,
    });
    expect(
      new MountBuilder("/seed").disk("./fixture.qcow2").nosuid().nodev().build(),
    ).toMatchObject({ kind: "disk", nosuid: true, nodev: true });
  });

  it("auto-infers disk format from the host extension", () => {
    const m = new MountBuilder("/seed")
      .disk("./fixture.qcow2")
      .fstype("ext4")
      .readonly()
      .build();
    expect(m).toMatchObject({
      kind: "disk",
      host: "./fixture.qcow2",
      format: "qcow2",
      fstype: "ext4",
      readonly: true,
    });
  });

  it("rejects .size() on a non-tmpfs mount", () => {
    const builder = new MountBuilder("/data").bind("/host").size(MiB(10));
    expect(() => builder.build()).toThrow(InvalidConfigError);
  });

  it("rejects .format() on a non-disk mount", () => {
    const builder = new MountBuilder("/data").bind("/host").format("qcow2");
    expect(() => builder.build()).toThrow(InvalidConfigError);
  });

  it("rejects .fstype() on a non-disk mount", () => {
    const builder = new MountBuilder("/data").bind("/host").fstype("ext4");
    expect(() => builder.build()).toThrow(InvalidConfigError);
  });

  it("rejects unset mount kind", () => {
    expect(() => new MountBuilder("/data").build()).toThrow(InvalidConfigError);
  });

  it("rejects fstypes containing forbidden separators", () => {
    const builder = new MountBuilder("/data")
      .disk("./d.raw")
      .fstype("ext4,foo");
    expect(() => builder.build()).toThrow(InvalidConfigError);
  });

  it("rejects relative guest paths", () => {
    const builder = new MountBuilder("data").bind("/host");
    expect(() => builder.build()).toThrow(InvalidConfigError);
  });

  it("rejects guest paths containing : or ;", () => {
    const builder = new MountBuilder("/foo:bar").bind("/host");
    expect(() => builder.build()).toThrow(InvalidConfigError);
  });

  it("defaults bind mount to strict + private when policies are not set", () => {
    const m = new MountBuilder("/data").bind("/host/data").build();
    expect(m.statVirtualization).toBe("strict");
    expect(m.hostPermissions).toBe("private");
  });

  it("propagates explicit stat-virt and host-perms on a bind mount", () => {
    const m = new MountBuilder("/work")
      .bind("./project")
      .statVirtualization("relaxed")
      .hostPermissions("mirror")
      .build();
    expect(m).toMatchObject({
      kind: "bind",
      statVirtualization: "relaxed",
      hostPermissions: "mirror",
    });
  });

  it("propagates stat-virt + host-perms on a named volume", () => {
    const m = new MountBuilder("/cache")
      .named("my-cache")
      .statVirtualization("off")
      .build();
    expect(m).toMatchObject({
      kind: "named",
      name: "my-cache",
      statVirtualization: "off",
      hostPermissions: "private",
    });
  });

  it("preserves namedWith disk creation metadata in the flat mount shape", () => {
    const m = new MountBuilder("/var/lib/docker")
      .namedWith("docker-data", "ensure-exists", "disk", 10240)
      .build();
    expect(m).toMatchObject({
      kind: "named",
      name: "docker-data",
      namedMode: "ensure-exists",
      namedKind: "disk",
      sizeMib: 10240,
    });
  });

  it("preserves namedWith directory quota metadata in the flat mount shape", () => {
    const m = new MountBuilder("/cache")
      .namedWith("build-cache", "create", "dir", undefined, 512)
      .build();
    expect(m).toMatchObject({
      kind: "named",
      name: "build-cache",
      namedMode: "create",
      namedKind: "dir",
      quotaMib: 512,
    });
  });

  it("rejects unknown stat-virt strings at the FFI boundary", () => {
    expect(() =>
      new MountBuilder("/data").bind("/host").statVirtualization("bogus"),
    ).toThrow(/invalid stat_virtualization/);
  });

  it("rejects unknown host-perms strings at the FFI boundary", () => {
    expect(() =>
      new MountBuilder("/data").bind("/host").hostPermissions("public"),
    ).toThrow(/invalid host_permissions/);
  });

  it("rejects stat-virt on a tmpfs mount at build time", () => {
    const builder = new MountBuilder("/scratch")
      .tmpfs()
      .statVirtualization("relaxed");
    expect(() => builder.build()).toThrow(InvalidConfigError);
  });

  it("rejects host-perms on a disk mount at build time", () => {
    const builder = new MountBuilder("/data")
      .disk("./d.raw")
      .hostPermissions("mirror");
    expect(() => builder.build()).toThrow(InvalidConfigError);
  });

  it("rejects Off + Mirror at build time", () => {
    const builder = new MountBuilder("/data")
      .bind("/host")
      .statVirtualization("off")
      .hostPermissions("mirror");
    expect(() => builder.build()).toThrow(/Off cannot be combined with/);
  });

  it("preserves an explicit mount owner including root and max IDs", () => {
    expect(new MountBuilder("/data").bind("/host").owner(0, 0).build()).toMatchObject({
      overrideUid: 0,
      overrideGid: 0,
    });
    expect(
      new MountBuilder("/max")
        .bind("/host")
        .owner(0xffffffff, 0xffffffff)
        .build(),
    ).toMatchObject({ overrideUid: 0xffffffff, overrideGid: 0xffffffff });
  });

  it.each([-1, 1.5, 0x100000000, Number.NaN, Infinity, -Infinity])(
    "rejects invalid mount owner ID %s at the JavaScript boundary",
    (id) => {
      expect(() => new MountBuilder("/data").bind("/host").owner(id, 1000)).toThrow(
        /mount owner uid must be an integer/,
      );
      expect(() => new MountBuilder("/data").bind("/host").owner(1000, id)).toThrow(
        /mount owner gid must be an integer/,
      );
    },
  );

  it("rejects commas in bind host paths at build time", () => {
    const builder = new MountBuilder("/data").bind("/host/with,comma");
    expect(() => builder.build()).toThrow(/must not contain ','/);
  });
});

describe("PatchBuilder", () => {
  it("collects patches in declaration order", () => {
    const patches = new PatchBuilder()
      .text("/etc/cfg", "x", { mode: 0o644 })
      .mkdir("/var/cache", { mode: 0o755 })
      .copyFile("./host.pem", "/etc/cert.pem", { replace: true })
      .build();
    expect(patches).toHaveLength(3);
    expect(patches[0]).toMatchObject({ kind: "text", mode: 0o644 });
    expect(patches[1]).toMatchObject({ kind: "mkdir", mode: 0o755 });
    expect(patches[2]).toMatchObject({ kind: "copyFile", replace: true });
  });
});

describe("SandboxBuilder.build", () => {
  it("opts into missing restore resources independently of object validation", () => {
    const builder = Sandbox.restore("saved").name("missing-resources");
    expect(builder.allowMissingResources()).toBe(builder);
    expect(builder.externalMountPolicy("strict")).toBe(builder);
    expect(Sandbox.builder("fresh")).not.toHaveProperty("allowMissingResources");
  });

  it.each(["strict", "relaxed"] as const)("accepts restore mount policy %s", (policy) => {
    const builder = Sandbox.restore("saved").name("external-policy");
    expect(builder.externalMountPolicy(policy)).toBe(builder);
  });

  it("rejects unknown external mount policies without consuming the builder", async () => {
    const builder = Sandbox.restore("saved").name("external-policy");
    expect(() => builder.externalMountPolicy("unsafe" as "strict"))
      .toThrow("external mount policy must be strict or relaxed");
    expect(builder.externalMountPolicy("strict")).toBe(builder);
  });

  it("keeps restore and creation surfaces separate", () => {
    const create = Sandbox.builder("fresh");
    const restore = Sandbox.restore("saved");
    for (const method of ["fromSnapshot", "forked", "diskOnly", "snapshotBase", "externalMountPolicy"]) {
      expect(create).not.toHaveProperty(method);
    }
    for (const method of ["cmd", "entrypoint", "workdir", "shell", "env", "envs", "network"]) {
      expect(typeof (restore as unknown as Record<string, unknown>)[method], method).toBe("function");
    }
    for (const method of ["image", "foregroundCommand", "backgroundCommand", "replace", "create"]) {
      expect(restore).not.toHaveProperty(method);
    }
  });

  it("rejects a missing restore source and cannot reuse its consumed builder", async () => {
    const builder = Sandbox.restore(`/tmp/msb-missing-restore-${process.pid}/snapshot.json`)
      .name(`missing-restore-${process.pid}`);
    await expect(builder.restore()).rejects.toThrow();
    expect(() => builder.name("retry")).toThrow("RestoreBuilder already consumed");
  });

  it("requires .image()", async () => {
    await expect(Sandbox.builder("x").build()).rejects.toThrow(
      InvalidConfigError,
    );
  });

  it("renders branded sizes back to plain numbers", async () => {
    const cfg = await Sandbox.builder("x")
      .image("alpine")
      .memory(GiB(2))
      .maxMemory(GiB(8))
      .cpus(2)
      .maxCpus(8)
      .cpuPlacement("spread")
      .placementProfile("latency")
      .thp("always")
      .nestedVirt(false)
      .build();
    expect((cfg.resources as { memoryMib: number }).memoryMib).toBe(2048);
    expect((cfg.resources as { maxMemoryMib: number }).maxMemoryMib).toBe(8192);
    expect((cfg.resources as { cpus: number }).cpus).toBe(2);
    expect((cfg.resources as { maxCpus: number }).maxCpus).toBe(8);
    expect((cfg.resources as { cpuPlacement: string }).cpuPlacement).toBe(
      "spread",
    );
    expect(
      (cfg.resources as { placementProfile: string }).placementProfile,
    ).toBe("latency");
    expect((cfg.resources as { thp: string }).thp).toBe("always");
    expect((cfg.resources as { nestedVirt: boolean }).nestedVirt).toBe(false);
  });

  it("renders a configured outbound proxy in canonical form", async () => {
    const cfg = await Sandbox.builder("x")
      .image("alpine")
      .proxy((p) => p.socks5("127.0.0.1:1080"))
      .network((n) => n.maxTcpConnections(64))
      .build();

    expect(cfg.network).toMatchObject({
      outboundProxy: {
        protocol: "socks5",
        address: "127.0.0.1:1080",
      },
      maxTcpConnections: 64,
    });
  });

  it("renders SOCKS5 credentials in canonical form", async () => {
    const cfg = await Sandbox.builder("x")
      .image("alpine")
      .proxy((p) =>
        p
          .socks5("127.0.0.1:1080")
          .credentials("sandbox", SecretSource.env("SOCKS5_PASSWORD")),
      )
      .build();

    expect(cfg.network?.outboundProxy).toEqual({
      protocol: "socks5",
      address: "127.0.0.1:1080",
      credentials: {
        username: "sandbox",
        password: {
          kind: "env",
          var: "SOCKS5_PASSWORD",
        },
      },
    });
  });

  it("renders HTTP CONNECT credentials in canonical form", async () => {
    const cfg = await Sandbox.builder("x")
      .image("alpine")
      .proxy((p) =>
        p
          .httpConnect("127.0.0.1:3128")
          .credentials("sandbox", SecretSource.env("HTTP_CONNECT_PASSWORD")),
      )
      .build();

    expect(cfg.network?.outboundProxy).toEqual({
      protocol: "http_connect",
      address: "127.0.0.1:3128",
      credentials: {
        username: "sandbox",
        password: {
          kind: "env",
          var: "HTTP_CONNECT_PASSWORD",
        },
      },
    });
  });

  it("renders store-backed HTTP CONNECT credentials", async () => {
    const cfg = await Sandbox.builder("x")
      .image("alpine")
      .proxy((p) =>
        p
          .httpConnect("127.0.0.1:3128")
          .credentials("sandbox", SecretSource.store("proxy/http")),
      )
      .build();

    expect(cfg.network?.outboundProxy).toMatchObject({
      protocol: "http_connect",
      credentials: {
        username: "sandbox",
        password: {
          kind: "store",
          reference: "proxy/http",
        },
      },
    });
  });

  it("renders store-backed SOCKS5 credentials", async () => {
    const cfg = await Sandbox.builder("x")
      .image("alpine")
      .proxy((p) =>
        p
          .socks5("127.0.0.1:1080")
          .credentials("sandbox", SecretSource.store("proxy/production")),
      )
      .build();

    expect(cfg.network?.outboundProxy).toMatchObject({
      credentials: {
        username: "sandbox",
        password: {
          kind: "store",
          reference: "proxy/production",
        },
      },
    });
  });

  it("renders a SOCKS4 proxy with an optional user ID", async () => {
    const cfg = await Sandbox.builder("x")
      .image("alpine")
      .proxy((p) => p.socks4("127.0.0.1:1080").userId("sandbox"))
      .build();

    expect(cfg.network).toMatchObject({
      outboundProxy: {
        protocol: "socks4",
        address: "127.0.0.1:1080",
        userId: "sandbox",
      },
    });
  });

  it("collects volumes through the MountBuilder callback", async () => {
    const cfg = await Sandbox.builder("x")
      .image("alpine")
      .volume("/data", (m) => m.named("v1").readonly())
      .volume("/tmp", (m) => m.tmpfs().size(MiB(64)))
      .build();
    expect(cfg.mounts).toHaveLength(2);
    // The Rust VolumeMount enum serializes externally-tagged with a shared
    // options object for mount behavior.
    expect(cfg.mounts[0]).toMatchObject({
      type: "Named",
      name: "v1",
      options: { readonly: true },
    });
    expect(cfg.mounts[1]).toMatchObject({
      type: "Tmpfs",
      sizeMib: 64,
    });
  });

  it("sets the restricted security profile", async () => {
    const cfg = await Sandbox.builder("x")
      .image("alpine")
      .security("restricted")
      .build();
    expect(cfg.securityProfile).toBe("restricted");
  });

  it("sets the host-runtime deployment profile", async () => {
    const cfg = await Sandbox.builder("x")
      .image("alpine")
      .deploymentProfile("multi-tenant")
      .build();
    expect(cfg.deploymentProfile).toBe("multi_tenant");
  });

  it("sets lifecycle ephemeral policy", async () => {
    const cfg = await Sandbox.builder("x")
      .image("alpine")
      .ephemeral(true)
      .build();
    expect((cfg.lifecycle as { ephemeral: boolean }).ephemeral).toBe(true);
  });

  it("preserves durable CMD overrides and explicit clears", async () => {
    const configured = await Sandbox.builder("x")
      .image("alpine")
      .cmd(["worker.py", "--once"])
      .build();
    expect((configured.runtime as { cmd: string[] }).cmd).toEqual([
      "worker.py",
      "--once",
    ]);

    const cleared = await Sandbox.builder("x")
      .image("alpine")
      .entrypoint([])
      .cmd([])
      .build();
    expect((cleared.runtime as { entrypoint: string[] }).entrypoint).toEqual([]);
    expect((cleared.runtime as { cmd: string[] }).cmd).toEqual([]);
  });

  it.skipIf(process.platform === "win32")("collects stream and datagram vsock routes", async () => {
    const cfg = await Sandbox.builder("x")
      .image("alpine")
      .vsock("/run/host-api.sock", 5000)
      .vsockDgram("/run/events.sock", 5001)
      .build();
    const routes = (cfg.vsock as {
      routes: Array<{ hostSocket: string; port: number; socketType: string }>;
    }).routes;

    expect(routes).toEqual([
      { hostSocket: "/run/host-api.sock", port: 5000, socketType: "stream" },
      { hostSocket: "/run/events.sock", port: 5001, socketType: "dgram" },
    ]);
  });

  it.runIf(process.platform === "win32")("collects named-pipe streams and rejects datagrams", async () => {
    // Windows routes use local named pipes; datagrams require a Unix host.
    const pipe = String.raw`\\.\pipe\host-api`;
    const cfg = await Sandbox.builder("x").image("alpine").vsock(pipe, 5000).build();
    expect(cfg.vsock).toMatchObject({
      routes: [{ hostSocket: pipe, port: 5000, socketType: "stream" }],
    });
    await expect(
      Sandbox.builder("x").image("alpine").vsockDgram(pipe, 5001).build(),
    ).rejects.toThrow("unix hosts only");
  });

  it("keeps libkrunfwPath as a chainable compatibility alias", async () => {
    const builder = Sandbox.builder("x");
    expect(builder.libkrunfwPath("/tmp/libkrunfw.dylib")).toBe(builder);
  });

  it("invalid volume invocations defer to .build() / .create()", async () => {
    const builder = Sandbox.builder("x")
      .image("alpine")
      .volume("/bad", (m) => m.bind("/host").size(MiB(1)));
    await expect(builder.build()).rejects.toThrow(InvalidConfigError);
  });

  it("defaults metricsSampleIntervalMs to 1000", async () => {
    const cfg = await Sandbox.builder("x").image("alpine").build();
    expect((cfg.runtime as { metricsSampleIntervalMs: number }).metricsSampleIntervalMs).toBe(
      1000,
    );
  });

  it("metricsSampleIntervalMs sets the persisted value", async () => {
    const cfg = await Sandbox.builder("x")
      .image("alpine")
      .metricsSampleIntervalMs(5000)
      .build();
    expect((cfg.runtime as { metricsSampleIntervalMs: number }).metricsSampleIntervalMs).toBe(
      5000,
    );
  });

  it("metricsSampleIntervalMs(0) disables sampling", async () => {
    const cfg = await Sandbox.builder("x")
      .image("alpine")
      .metricsSampleIntervalMs(0)
      .build();
    expect((cfg.runtime as { metricsSampleIntervalMs: number | null }).metricsSampleIntervalMs).toBe(
      null,
    );
  });

  it("disableMetricsSample overrides metricsSampleIntervalMs", async () => {
    const cfg = await Sandbox.builder("x")
      .image("alpine")
      .metricsSampleIntervalMs(5000)
      .disableMetricsSample()
      .build();
    expect((cfg.runtime as { metricsSampleIntervalMs: number }).metricsSampleIntervalMs).toBe(
      5000,
    );
    expect((cfg.runtime as { disableMetricsSample: boolean }).disableMetricsSample).toBe(true);
  });
});

describe("InterfaceOverridesBuilder", () => {
  it("constructs cleanly and accepts MTU + IPv4 + IPv6 + MAC", () => {
    const b = new InterfaceOverridesBuilder()
      .mtu(9000)
      .ipv4("172.16.0.5")
      .ipv6("fd42:6d73:62::5")
      .mac("aa:bb:cc:dd:ee:ff");
    expect(b).toBeInstanceOf(InterfaceOverridesBuilder);
  });

  it("MTU out of range rejected at the call", () => {
    expect(() => new InterfaceOverridesBuilder().mtu(70_000)).toThrow();
  });

  it("invalid IPv4 surfaces at .interface() drain", () => {
    expect(() =>
      new NetworkBuilder().interface((io) => io.ipv4("999.999.999.999")),
    ).toThrow(/invalid IPv4/);
  });

  it("invalid MAC surfaces", () => {
    expect(() =>
      new NetworkBuilder().interface((io) => io.mac("zz:zz:zz:zz:zz:zz")),
    ).toThrow(/MAC/);
  });

  it("valid overrides flow through NetworkBuilder.build()", () => {
    const cfg = new NetworkBuilder()
      .interface((io) => io.mtu(9000).ipv4("172.16.0.5"))
      .ipv4Pool("172.31.240.0/24")
      .ipv6Pool("fd7a:115c:a1e0:100::/56")
      .build() as {
      interface: {
        mtu: number;
        ipv4Address: string;
        ipv4Pool: string;
        ipv6Pool: string;
      };
    };
    expect(cfg.interface.mtu).toBe(9000);
    expect(cfg.interface.ipv4Address).toBe("172.16.0.5");
    expect(cfg.interface.ipv4Pool).toBe("172.31.240.0/24");
    expect(cfg.interface.ipv6Pool).toBe("fd7a:115c:a1e0:100::/56");
  });

  it("defaults to strict hostname policy and supports opting out", () => {
    expect(new NetworkBuilder().build().strict).toBe(true);
    expect(new NetworkBuilder().strict(false).build().strict).toBe(false);
  });

  it("sets strict hostname policy mode", () => {
    const cfg = new NetworkBuilder().strict(true).build() as {
      strict: boolean;
    };
    expect(cfg.strict).toBe(true);
  });
});

describe("NetworkBuilder.secretEnvSimple (3-arg shorthand)", () => {
  it("accepts the 3-arg form mirroring Rust core", () => {
    const cfg = new NetworkBuilder()
      .secretEnvSimple("API_KEY", "sk-abc", "api.example.com")
      .build() as {
      secrets: {
        secrets: ReadonlyArray<{ envVar: string; placeholder: string }>;
      };
    };
    expect(cfg.secrets.secrets).toHaveLength(1);
    expect(cfg.secrets.secrets[0].envVar).toBe("API_KEY");
    // The guest must receive a token rather than the credential.
    expect(cfg.secrets.secrets[0].placeholder).toBe("$MSB_API_KEY");
  });
});

describe("NetworkBuilder secret passthrough", () => {
  it("builds a global blocking action", () => {
    const cfg = new NetworkBuilder()
      .secretViolationAction("block-and-terminate")
      .build() as {
      secrets: {
        violationAction: string;
      };
    };

    expect(cfg.secrets.violationAction).toBe("block-and-terminate");
  });

  it.each(["allowPlaceholderFor", "allowPassthroughFor"] as const)(
    "builds independent per-secret policies through %s",
    (method) => {
      const secret = new SecretBuilder()
        .env("API_KEY")
        .value("sk-abc")
        .allow("api.github.com")[method]("api.anthropic.com")
        .allowPlaceholderFor("*.anthropic.com")
        .substituteInHeaderFields(["authorization"])
        .substituteInBody(true)
        .violationAction("block-and-log")
        .build();

      expect(secret.allowedHosts).toEqual(["api.github.com"]);
      expect(secret.passthroughHosts).toEqual([
        "api.anthropic.com",
        "*.anthropic.com",
      ]);
      expect(secret.substitution.headerFields).toEqual(["authorization"]);
      expect(secret.substitution.body).toBe(true);
    },
  );

  it.each([SecretSource.env("HOST_TOKEN"), SecretSource.store("prod/token")])(
    "keeps a $kind secret source as a reference",
    (source) => {
      const secret = new SecretBuilder()
        .env("API_KEY")
        .source(source)
        .allow("api.github.com")
        .build();

      expect(secret.source).toEqual(source);
      expect(secret.value).toBe("");
      expect(secret.placeholder).toBe("$MSB_API_KEY");
    },
  );

  it("requires exactly one of a secret value and a secret source", () => {
    const secret = () => new SecretBuilder().env("API_KEY").allow("a.example");

    expect(() => secret().build()).toThrow(/exactly one/);
    expect(() =>
      secret().value("sk-abc").source(SecretSource.env("HOST_TOKEN")).build(),
    ).toThrow(/exactly one/);
  });

  it("rejects a malformed secret source", () => {
    const source = (value: unknown) => () =>
      new SecretBuilder().source(value as SecretSource);

    expect(source({ kind: "env" })).toThrow(/requires only var/);
    expect(source({ kind: "file", var: "X" })).toThrow(
      /unsupported secret source "file"/,
    );
  });
});

describe("NetworkBuilder ports", () => {
  it("keeps loopback default and supports explicit bind addresses", () => {
    const cfg = new NetworkBuilder()
      .port(8080, 80)
      .portBind("0.0.0.0", 8081, 81)
      .portUdpBind("::", 5353, 53)
      .build() as {
        ports: ReadonlyArray<{
          hostBind: string;
          hostPort: number;
          guestPort: number;
          protocol: "tcp" | "udp";
        }>;
      };

    expect(cfg.ports[0]).toMatchObject({
      hostBind: "127.0.0.1",
      hostPort: 8080,
      guestPort: 80,
      protocol: "tcp",
    });
    expect(cfg.ports[1]).toMatchObject({
      hostBind: "0.0.0.0",
      hostPort: 8081,
      guestPort: 81,
      protocol: "tcp",
    });
    expect(cfg.ports[2]).toMatchObject({
      hostBind: "::",
      hostPort: 5353,
      guestPort: 53,
      protocol: "udp",
    });
  });
});

describe("SandboxBuilder outbound proxy", () => {
  it("rejects invalid addresses", () => {
    expect(() =>
      Sandbox.builder("x").proxy((p) => p.socks5("not-an-address")),
    ).toThrow(/invalid SOCKS5 proxy address/);
  });

  it("rejects invalid SOCKS4 user IDs", () => {
    expect(() =>
      Sandbox.builder("x").proxy((p) =>
        p.socks4("127.0.0.1:1080").userId(""),
      ),
    ).toThrow(/invalid SOCKS4 user ID/);
  });
});

describe("NetworkBuilder rate limiters", () => {
  it("maps bucket values through build()", () => {
    const cfg = new NetworkBuilder()
      .rateLimiter((r) =>
        r
          .egress((r) =>
            r
              .bandwidth(1_048_576, 1_000)
              .bandwidthBurst(524_288)
              .ops(1_000, 1_000)
              .opsBurst(500),
          )
          .ingress((r) => r.ops(100, 500)),
      )
      .build() as {
        rateLimiter: {
          egress: {
            bandwidth: { size: number; refillTimeMs: number; oneTimeBurst: number };
            ops: { size: number; refillTimeMs: number; oneTimeBurst: number };
          };
          ingress: {
            bandwidth?: unknown;
            ops: { size: number; refillTimeMs: number; oneTimeBurst: number };
          };
        };
      };

    expect(cfg.rateLimiter.egress.bandwidth).toMatchObject({
      size: 1_048_576,
      refillTimeMs: 1_000,
      oneTimeBurst: 524_288,
    });
    expect(cfg.rateLimiter.egress.ops).toMatchObject({
      size: 1_000,
      refillTimeMs: 1_000,
      oneTimeBurst: 500,
    });
    expect(cfg.rateLimiter.ingress.bandwidth).toBeUndefined();
    expect(cfg.rateLimiter.ingress.ops).toMatchObject({
      size: 100,
      refillTimeMs: 500,
      oneTimeBurst: 0,
    });
  });

  it("defaults to unlimited when not configured", () => {
    const cfg = new NetworkBuilder().build() as {
      rateLimiter: unknown;
    };

    expect(cfg.rateLimiter).toBeNull();
  });

  it("rejects a burst without its bucket at build()", () => {
    expect(() =>
      new NetworkBuilder().rateLimiter((r) => r.egress((r) => r.bandwidthBurst(1_024))).build()
    ).toThrow(/bandwidth_burst requires the bandwidth bucket/);
  });

  it("rejects fractional and negative bucket values", () => {
    expect(() =>
      new NetworkBuilder().rateLimiter((r) => r.egress((r) => r.bandwidth(1.5, 1_000))),
    ).toThrow(/non-negative integer/);
    expect(() =>
      new NetworkBuilder().rateLimiter((r) => r.ingress((r) => r.ops(-1, 1_000))),
    ).toThrow(/non-negative integer/);
  });
});

describe("ImageBuilder root disk", () => {
  it("accepts a managed size in MiB", () => {
    const i = new ImageBuilder().oci("python:3.12");
    expect(i.rootDisk(8192)).toBe(i);
  });

  it("accepts a tmpfs root disk via the builder callback", () => {
    const i = new ImageBuilder().oci("python:3.12");
    expect(i.rootDisk((d) => d.tmpfs().size(512))).toBe(i);
  });

  it("accepts a disk-image root disk via the builder callback", () => {
    const i = new ImageBuilder().oci("python:3.12");
    expect(i.rootDisk((d) => d.disk("./scratch.img").format("raw").fstype("ext4"))).toBe(i);
  });

  it("accepts a flat root disk via the builder callback", () => {
    const i = new ImageBuilder().oci("python:3.12");
    expect(i.rootDisk((d) => d.flat().size(8192).cloneStrategy("reflink"))).toBe(i);
  });

  it("rejects an unknown disk-image format eagerly", () => {
    expect(() => new RootDiskBuilder().disk("./scratch.img").format("floppy")).toThrow(
      /invalid root disk image format/,
    );
  });

  it("keeps the deprecated upperSize alias working", () => {
    const i = new ImageBuilder().oci("python:3.12");
    expect(i.upperSize(8192)).toBe(i);
  });
});

describe("SandboxBuilder top-level rootDisk", () => {
  it("sets a managed root disk on the OCI image", async () => {
    const cfg = await Sandbox.builder("x")
      .image("alpine")
      .rootDisk(8192)
      .build();
    expect(cfg.image).toMatchObject({
      Oci: { rootDisk: { kind: "managed", sizeMib: 8192 } },
    });
  });

  it("sets a tmpfs root disk via the builder callback", async () => {
    const cfg = await Sandbox.builder("x")
      .image("alpine")
      .memory(1024)
      .rootDisk((d) => d.tmpfs().size(512))
      .build();
    expect(cfg.image).toMatchObject({
      Oci: { rootDisk: { kind: "tmpfs", sizeMib: 512 } },
    });
  });

  it("rejects a non-OCI image at build time", async () => {
    await expect(
      Sandbox.builder("x").image("./rootfs.qcow2").rootDisk(8192).build(),
    ).rejects.toThrow(InvalidConfigError);
  });
});

describe("Stdin factory", () => {
  it("emits the right discriminants", () => {
    expect(Stdin.null()).toEqual({ kind: "null" });
    expect(Stdin.pipe()).toEqual({ kind: "pipe" });
    const bytes = Stdin.bytes("hello");
    expect(bytes).toMatchObject({ kind: "bytes" });
    if (bytes.kind === "bytes") {
      expect(new TextDecoder().decode(bytes.data)).toBe("hello");
    }
  });
});

describe("TCP connection limit aliases", () => {
  it("keeps omitted limits distinct from explicit unlimited", () => {
    const omitted = new NetworkBuilder().build();
    expect(omitted.maxTcpConnections).toBeNull();
    expect(omitted.maxUdpConnections).toBeNull();
    const explicit = new NetworkBuilder().maxTcpConnections(64).maxUdpConnections(0).build();
    expect(explicit.maxTcpConnections).toBe(64);
    expect(explicit.maxUdpConnections).toBe(0);
  });

  it("keeps the deprecated builder and read accessor TCP-only", () => {
    const config = new NetworkBuilder().maxConnections(0).maxUdpConnections(7).build();
    expect(config.maxTcpConnections).toBe(0);
    expect(config.maxConnections).toBe(0);
    expect(config.maxUdpConnections).toBe(7);
  });

  it("uses the last builder value regardless of spelling", () => {
    expect(new NetworkBuilder().maxConnections(0).maxTcpConnections(64).build().maxTcpConnections)
      .toBe(64);
    expect(new NetworkBuilder().maxTcpConnections(64).maxConnections(0).build().maxTcpConnections)
      .toBe(0);
  });

  it("exposes both read names on a sandbox configuration", async () => {
    const config = await Sandbox.builder("x").image("alpine")
      .network(n => n.maxTcpConnections(64).maxUdpConnections(7)).build();
    expect(config.network.maxTcpConnections).toBe(64);
    expect(config.network.maxConnections).toBe(64);
    expect(config.network.maxUdpConnections).toBe(7);
  });
});

describe("Published TCP configuration", () => {
  it("is absent unless set and survives into the sandbox configuration", async () => {
    const defaults = new NetworkBuilder().build();
    expect(defaults.tcpAcceptQueueSize).toBeUndefined();
    expect(defaults.maxInboundTcpConnections).toBeUndefined();
    expect(new NetworkBuilder().tcpAcceptQueueSize(4096).build().tcpAcceptQueueSize).toBe(4096);
    const config = await Sandbox.builder("x").image("alpine").port(8080, 80)
      .network(n => n.tcpAcceptQueueSize(4096).maxInboundTcpConnections(0)).build();
    expect(config.network.tcpAcceptQueueSize).toBe(4096);
    expect(config.network.maxInboundTcpConnections).toBe(0);
  });

  it("rejects values instead of wrapping or truncating them", () => {
    // N-API's u32 conversion would turn the last three into 1.
    for (const invalid of [0, 2_147_483_648, 4_294_967_297, -4_294_967_295, 1.5]) {
      expect(() => new NetworkBuilder().tcpAcceptQueueSize(invalid))
        .toThrow(/tcpAcceptQueueSize must be an integer/);
      expect(() => Sandbox.restore("saved").tcpAcceptQueueSize(invalid))
        .toThrow(/tcpAcceptQueueSize must be an integer/);
    }
  });
});

describe("SandboxBuilder secret defaults", () => {
  it("keeps sandbox-wide passthrough separate from individual secrets", async () => {
    const config = await Sandbox.builder("secret-defaults")
      .image("alpine")
      .secrets(s => s.allowPlaceholdersFor("api.anthropic.com"))
      .secret(s => s.env("API_TOKEN").value("test-token").allow("api.example.com"))
      .secrets(s => s.allowPlaceholdersFor("*.models.example"))
      .build();

    expect(config.network).toMatchObject({
      secrets: {
        passthroughHosts: [{ exact: "api.anthropic.com" }, { wildcard: "*.models.example" }],
        secrets: [{ envVar: "API_TOKEN", allowedHosts: [{ exact: "api.example.com" }] }],
      },
    });
  });

  it("stores the reference of a sourced secret, not the host value", async () => {
    vi.stubEnv("HOST_TOKEN", "sk-host-value");
    try {
      const config = await Sandbox.builder("secret-source")
        .image("alpine")
        .secret(s => s.env("API_TOKEN").source(SecretSource.env("HOST_TOKEN")).allow("api.example.com"))
        .build();

      expect(config.network).toHaveProperty("secrets.secrets.0.source", { kind: "env", var: "HOST_TOKEN" });
      expect(JSON.stringify(config)).not.toContain("sk-host-value");
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it("keeps the existing defaults if a later callback throws", async () => {
    const builder = Sandbox.builder("secret-defaults-error").image("alpine")
      .secrets(s => s.allowPlaceholdersFor("api.anthropic.com"));
    expect(() => builder.secrets(s => {
      s.allowPlaceholdersFor("discard.example");
      throw new Error("callback failed");
    })).toThrow("callback failed");
    const config = await builder.build();
    expect(config.network).toHaveProperty("secrets.passthroughHosts", [{ exact: "api.anthropic.com" }]);
  });

  it("applies the two blocking action setters in call order", async () => {
    const builder = () => Sandbox.builder("secret-default-action").image("alpine")
      .network(n => n.secretViolationAction("block"))
      .secrets(s => s.allowPlaceholdersFor("api.anthropic.com").violationAction("block-and-terminate"));

    const config = await builder().build();
    expect(config.network).toHaveProperty("secrets.violationAction", "block-and-terminate");

    const updated = await builder().network(n => n.secretViolationAction("block-and-log")).build();
    expect(updated.network).toHaveProperty("secrets.violationAction", "block-and-log");
    expect(updated.network).toHaveProperty("secrets.passthroughHosts", [{ exact: "api.anthropic.com" }]);
  });
});

describe("NetworkBuilder HTTP denial messages", () => {
  it("defaults to JSON and preserves explicit opt-outs across callbacks", () => {
    expect(new NetworkBuilder().build().http.denyResponse).toBe(true);
    expect(new NetworkBuilder().http((h) => h.networkDenyMessage("custom")).build().http.denyResponse).toBe(true);
    expect(new NetworkBuilder().http((h) => h.denyMessage("blocked {host}")).build().http)
      .toEqual({ denyResponse: true, denyResponseFormat: "json", denyMessage: "blocked {host}" });
    expect(new NetworkBuilder().http((h) => h.denyResponseFormat("json")).build().http.denyResponseFormat).toBe("json");
    expect(() => new NetworkBuilder().http((h) => h.denyResponseFormat("xml" as "json"))).toThrow();
    expect(new NetworkBuilder().http((h) => h.denyResponseFormat("text")).build().http.denyResponseFormat).toBe("text");
    const builder = new NetworkBuilder().http((h) => h.denyResponse(true));
    expect(builder.build().http).toEqual({ denyResponseFormat: "json", denyResponse: true });
    builder.http((h) => h.networkDenyMessage("keep"));
    builder.http((h) => h.secretDenyMessage("secret {host}"));
    expect(builder.build().http).toEqual({ denyResponseFormat: "json", denyResponse: true, networkDenyMessage: "keep", secretDenyMessage: "secret {host}" });
    builder.http((h) => h.denyResponse(false));
    expect(builder.build().http).toEqual({ denyResponseFormat: "json", denyResponse: false, networkDenyMessage: "keep", secretDenyMessage: "secret {host}" });
    expect(new NetworkBuilder().http((h) => h.networkDenyMessage("blocked {host}")).build().http.networkDenyMessage)
      .toBe("blocked {host}");
    expect(new NetworkBuilder().http((h) => h.networkDenyMessage("")).build().http.networkDenyMessage).toBe("");
    expect(new NetworkBuilder().http((h) => h.secretDenyMessage("")).build().http.secretDenyMessage).toBe("");
    expect(new NetworkBuilder().http((h) => h.secretDenyMessage("secret")).build().http.denyResponse).toBe(true);
    expect(new NetworkBuilder().http((h) => h).build().http.networkDenyMessage).toBeUndefined();
    expect(new NetworkBuilder().http((h) => h.networkDenyMessage("keep")).http((h) => h).build().http.networkDenyMessage).toBe("keep");
  });
});


describe("restore copy-on-write memory naming", () => {
  it("keeps forked as a fluent alias and warns only for the deprecated spelling", async () => {
    const warning = vi.spyOn(process, "emitWarning").mockImplementation(() => {});
    try {
      const builder = Sandbox.restore("saved").name("child");
      expect(builder.cowMemory()).toBe(builder);
      expect(warning).not.toHaveBeenCalled();
      expect(builder.forked()).toBe(builder);
      expect(builder.forked()).toBe(builder);
      await new Promise<void>(resolve => setImmediate(resolve));
      expect(warning).toHaveBeenCalledTimes(1);
      expect(warning.mock.calls[0][0]).toContain("use cowMemory()");
      expect(warning.mock.calls[0][1]).toBe("DeprecationWarning");
    } finally {
      warning.mockRestore();
    }
  });
});

describe("SandboxBuilder TLS shortcut", () => {
  it("enables interception through the native builder without resetting TLS options", async () => {
    const defaults = await Sandbox.builder("tls-defaults").image("alpine")
      .interceptTls()
      .build();
    expect(defaults.network.tls.enabled).toBe(true);

    const config = await Sandbox.builder("tls-shortcut").image("alpine")
      .network(n => n.tls(t => t.bypass("pinned.example.com")))
      .interceptTls()
      .build();

    expect(config.network.tls.enabled).toBe(true);
    expect(config.network.tls.bypass).toEqual(["pinned.example.com"]);
  });
});

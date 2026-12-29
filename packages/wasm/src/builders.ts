// Full Microsandbox builder suite matching `microsandbox` (`sdk/node-ts`) —
// every builder and field serializes cleanly to plain JSON so JS/browser,
// Swift, Kotlin, and Dart share one exact config contract.
// Strictly zero `node:*` imports.

import type { BlockDevice, DiskSpec, NetBackend, NetSpec } from "unkernel";

import { bytesToBase64 } from "./base64.js";
import { InvalidConfigError, NetworkBuilderError, UnsupportedError } from "./errors.js";
import { MemoryShare, OpfsShare, SingleFileShare, type MemoryTreeEntry } from "./p9-server.js";
import type {
  ExecRlimit,
  ImageCacheMode,
  ImageCacheStore,
  SandboxMount,
  ShareBackend,
} from "./types.js";

// ---------------------------------------------------------------------------
// Image & RootDisk builders
// ---------------------------------------------------------------------------

export type RootDiskKind = "managed" | "tmpfs" | "flat" | "disk";

export interface BuiltRootDiskConfig {
  readonly kind: RootDiskKind;
  readonly sizeMib?: number;
  readonly path?: string;
  readonly format?: "raw" | "qcow2";
  readonly fstype?: string;
  readonly cloneStrategy?: "auto" | "copy" | "reflink";
}

export class RootDiskBuilder {
  private _kind: RootDiskKind = "managed";
  private _sizeMib?: number;
  private _path?: string;
  private _format?: "raw" | "qcow2";
  private _fstype?: string;
  private _cloneStrategy?: "auto" | "copy" | "reflink";

  size(mib: number): this {
    this._sizeMib = mib;
    return this;
  }

  tmpfs(): this {
    this._kind = "tmpfs";
    return this;
  }

  flat(): this {
    this._kind = "flat";
    return this;
  }

  disk(path: string): this {
    this._kind = "disk";
    this._path = path;
    return this;
  }

  format(format: "raw" | "qcow2"): this {
    this._format = format;
    return this;
  }

  fstype(fstype: string): this {
    this._fstype = fstype;
    return this;
  }

  cloneStrategy(strategy: "auto" | "copy" | "reflink"): this {
    this._cloneStrategy = strategy;
    return this;
  }

  build(): BuiltRootDiskConfig {
    return {
      kind: this._kind,
      ...(this._sizeMib !== undefined ? { sizeMib: this._sizeMib } : {}),
      ...(this._path !== undefined ? { path: this._path } : {}),
      ...(this._format !== undefined ? { format: this._format } : {}),
      ...(this._fstype !== undefined ? { fstype: this._fstype } : {}),
      ...(this._cloneStrategy !== undefined ? { cloneStrategy: this._cloneStrategy } : {}),
    };
  }
}

export interface BuiltImageConfig {
  readonly kind: "oci" | "disk" | "bind";
  readonly reference?: string;
  readonly path?: string;
  readonly fstype?: string;
  readonly rootDisk?: BuiltRootDiskConfig;
}

export interface RuntimeImageOptions {
  readonly baseUrl?: string | URL;
  readonly cache?: ImageCacheMode;
  readonly cacheStore?: ImageCacheStore;
  readonly sha256?: string;
  readonly rootDisk?: BlockDevice | DiskSpec;
  readonly upperDisk?: BlockDevice | DiskSpec;
}

export class ImageBuilder {
  private _kind: "oci" | "disk" | "bind" = "oci";
  private _reference?: string;
  private _path?: string;
  private _fstype?: string;
  private _rootDisk?: BuiltRootDiskConfig;
  private _baseUrl?: string | URL;
  private _cache?: ImageCacheMode;
  private _cacheStore?: ImageCacheStore;
  private _sha256?: string;
  private _rootBlockDevice?: BlockDevice | DiskSpec;
  private _upperBlockDevice?: BlockDevice | DiskSpec;

  oci(reference: string): this {
    this._kind = "oci";
    this._reference = reference;
    return this;
  }

  url(url: string | URL): this {
    this._kind = "oci";
    this._reference = typeof url === "string" ? url : url.href;
    return this;
  }

  baseUrl(url: string | URL): this {
    this._baseUrl = url;
    return this;
  }

  cache(mode: ImageCacheMode, store?: ImageCacheStore): this {
    this._cache = mode;
    if (store) this._cacheStore = store;
    return this;
  }

  sha256(hex: string): this {
    this._sha256 = hex;
    return this;
  }

  blockDevice(disk: BlockDevice | DiskSpec): this {
    this._kind = "disk";
    this._rootBlockDevice = disk;
    return this;
  }

  upperBlockDevice(disk: BlockDevice | DiskSpec): this {
    this._upperBlockDevice = disk;
    return this;
  }

  rootDisk(sizeOrConfigure: number | ((d: RootDiskBuilder) => RootDiskBuilder)): this {
    if (typeof sizeOrConfigure === "number") {
      this._rootDisk = new RootDiskBuilder().size(sizeOrConfigure).build();
    } else {
      this._rootDisk = sizeOrConfigure(new RootDiskBuilder()).build();
    }
    return this;
  }

  upperSize(sizeMiB: number): this {
    return this.rootDisk(sizeMiB);
  }

  disk(path: string): this {
    this._kind = "disk";
    this._path = path;
    return this;
  }

  bind(host: string): this {
    this._kind = "bind";
    this._path = host;
    return this;
  }

  fstype(fstype: string): this {
    this._fstype = fstype;
    return this;
  }

  /** @internal */
  getRuntimeOptions(): RuntimeImageOptions {
    return {
      ...(this._baseUrl !== undefined ? { baseUrl: this._baseUrl } : {}),
      ...(this._cache !== undefined ? { cache: this._cache } : {}),
      ...(this._cacheStore !== undefined ? { cacheStore: this._cacheStore } : {}),
      ...(this._sha256 !== undefined ? { sha256: this._sha256 } : {}),
      ...(this._rootBlockDevice !== undefined ? { rootDisk: this._rootBlockDevice } : {}),
      ...(this._upperBlockDevice !== undefined ? { upperDisk: this._upperBlockDevice } : {}),
    };
  }

  build(): BuiltImageConfig {
    return {
      kind: this._kind,
      ...(this._reference !== undefined ? { reference: this._reference } : {}),
      ...(this._path !== undefined ? { path: this._path } : {}),
      ...(this._fstype !== undefined ? { fstype: this._fstype } : {}),
      ...(this._rootDisk !== undefined ? { rootDisk: this._rootDisk } : {}),
    };
  }
}

// ---------------------------------------------------------------------------
// InitOptionsBuilder
// ---------------------------------------------------------------------------

export interface BuiltInitConfig {
  readonly cmd: string;
  readonly args: readonly string[];
  readonly env: Readonly<Record<string, string>>;
}

export class InitOptionsBuilder {
  private readonly _args: string[] = [];
  private readonly _env: Record<string, string> = {};

  arg(arg: string): this {
    this._args.push(arg);
    return this;
  }

  args(args: readonly string[]): this {
    this._args.push(...args);
    return this;
  }

  env(key: string, value: string): this {
    this._env[key] = value;
    return this;
  }

  envs(vars: Record<string, string>): this {
    Object.assign(this._env, vars);
    return this;
  }

  build(cmd: string): BuiltInitConfig {
    return { cmd, args: [...this._args], env: { ...this._env } };
  }
}

// ---------------------------------------------------------------------------
// MountBuilder
// ---------------------------------------------------------------------------

export interface OwnedVolumeOptions {
  kind?: "dir" | "disk";
  sizeMib?: number;
  quotaMib?: number;
}

export interface VolumeMount {
  readonly kind: "bind" | "named" | "owned" | "tmpfs" | "disk";
  readonly guest: string;
  readonly readonly: boolean;
  readonly noexec: boolean;
  readonly nosuid: boolean;
  readonly nodev: boolean;
  readonly host?: string;
  readonly name?: string;
  readonly namedMode?: "existing" | "create" | "ensure-exists";
  readonly namedKind?: "dir" | "disk";
  readonly ownedKind?: "dir" | "disk";
  readonly sizeMib?: number;
  readonly quotaMib?: number;
  readonly format?: string;
  readonly fstype?: string;
  readonly statVirtualization?: string;
  readonly hostPermissions?: string;
  readonly overrideUid?: number;
  readonly overrideGid?: number;
  readonly captured?: boolean;
}

export class MountBuilder {
  private _kind?: VolumeMount["kind"];
  private _readonly = false;
  private _noexec = false;
  private _nosuid = false;
  private _nodev = false;
  private _host?: string;
  private _name?: string;
  private _namedMode?: "existing" | "create" | "ensure-exists";
  private _namedKind?: "dir" | "disk";
  private _ownedKind?: "dir" | "disk";
  private _sizeMib?: number;
  private _quotaMib?: number;
  private _format?: string;
  private _fstype?: string;
  private _statVirtualization?: string;
  private _hostPermissions?: string;
  private _overrideUid?: number;
  private _overrideGid?: number;
  private _captured = false;
  private _shareBackend?: ShareBackend;
  private _singleFile?: { filename: string };

  constructor(private readonly guestPath: string) {}

  memory(initial?: Record<string, MemoryTreeEntry>): this {
    this._shareBackend = new MemoryShare(initial);
    this._singleFile = undefined;
    return this;
  }

  opfs(directory: FileSystemDirectoryHandle): this {
    this._shareBackend = new OpfsShare(directory);
    this._singleFile = undefined;
    return this;
  }

  file(content: string | Uint8Array, filename?: string): this {
    const resolvedName = filename ?? (this.guestPath.split("/").filter(Boolean).pop() || "file");
    const bytes = typeof content === "string" ? new TextEncoder().encode(content) : content;
    this._shareBackend = new SingleFileShare(resolvedName, bytes);
    this._singleFile = { filename: resolvedName };
    return this;
  }

  share(backend: ShareBackend, options?: { singleFile?: { filename: string } }): this {
    this._shareBackend = backend;
    this._singleFile = options?.singleFile;
    return this;
  }

  /** @internal */
  getRuntimeMount(tag: string): SandboxMount | undefined {
    if (!this._shareBackend) return undefined;
    return {
      tag,
      guestPath: this.guestPath,
      share: this._shareBackend,
      ...(this._singleFile ? { singleFile: this._singleFile } : {}),
      ...(this._readonly ? { readonly: true } : {}),
      ...(this._noexec ? { noexec: true } : {}),
      ...(this._nosuid ? { nosuid: true } : {}),
      ...(this._nodev ? { nodev: true } : {}),
    };
  }

  captured(): this {
    this._captured = true;
    return this;
  }

  bind(host: string): this {
    this._kind = "bind";
    this._host = host;
    return this;
  }

  named(name: string): this {
    this._kind = "named";
    this._name = name;
    this._namedMode = "existing";
    return this;
  }

  owned(options: OwnedVolumeOptions = {}): this {
    this._kind = "owned";
    this._ownedKind = options.kind ?? "dir";
    this._sizeMib = options.sizeMib;
    this._quotaMib = options.quotaMib;
    return this;
  }

  namedWith(
    name: string,
    mode: "existing" | "create" | "ensure-exists" = "existing",
    kind: "dir" | "directory" | "disk" = "dir",
    sizeMib?: number,
    quotaMib?: number,
  ): this {
    this._kind = "named";
    this._name = name;
    this._namedMode = mode;
    this._namedKind = kind === "disk" ? "disk" : "dir";
    this._sizeMib = sizeMib;
    this._quotaMib = quotaMib;
    return this;
  }

  tmpfs(): this {
    this._kind = "tmpfs";
    return this;
  }

  disk(host: string): this {
    this._kind = "disk";
    this._host = host;
    return this;
  }

  format(format: string): this {
    this._format = format;
    return this;
  }

  fstype(fstype: string): this {
    this._fstype = fstype;
    return this;
  }

  readonly(): this {
    this._readonly = true;
    return this;
  }

  noexec(): this {
    this._noexec = true;
    return this;
  }

  nosuid(): this {
    this._nosuid = true;
    return this;
  }

  nodev(): this {
    this._nodev = true;
    return this;
  }

  size(mib: number): this {
    this._sizeMib = mib;
    return this;
  }

  quota(mib: number): this {
    this._quotaMib = mib;
    return this;
  }

  statVirtualization(policy: string): this {
    this._statVirtualization = policy;
    return this;
  }

  hostPermissions(policy: string): this {
    this._hostPermissions = policy;
    return this;
  }

  owner(uid: number, gid: number): this {
    this._overrideUid = uid;
    this._overrideGid = gid;
    return this;
  }

  build(): VolumeMount {
    if (!this._kind) {
      throw new InvalidConfigError(
        `volume mount "${this.guestPath}" requires a mount source (.named(), .owned(), .tmpfs(), .bind(), .disk(), .memory(), .opfs(), .file(), or .share())`,
      );
    }
    return {
      kind: this._kind,
      guest: this.guestPath,
      readonly: this._readonly,
      noexec: this._noexec,
      nosuid: this._nosuid,
      nodev: this._nodev,
      ...(this._host !== undefined ? { host: this._host } : {}),
      ...(this._name !== undefined ? { name: this._name } : {}),
      ...(this._namedMode !== undefined ? { namedMode: this._namedMode } : {}),
      ...(this._namedKind !== undefined ? { namedKind: this._namedKind } : {}),
      ...(this._ownedKind !== undefined ? { ownedKind: this._ownedKind } : {}),
      ...(this._sizeMib !== undefined ? { sizeMib: this._sizeMib } : {}),
      ...(this._quotaMib !== undefined ? { quotaMib: this._quotaMib } : {}),
      ...(this._format !== undefined ? { format: this._format } : {}),
      ...(this._fstype !== undefined ? { fstype: this._fstype } : {}),
      ...(this._statVirtualization !== undefined ? { statVirtualization: this._statVirtualization } : {}),
      ...(this._hostPermissions !== undefined ? { hostPermissions: this._hostPermissions } : {}),
      ...(this._overrideUid !== undefined ? { overrideUid: this._overrideUid } : {}),
      ...(this._overrideGid !== undefined ? { overrideGid: this._overrideGid } : {}),
      ...(this._captured ? { captured: true } : {}),
    };
  }
}

// ---------------------------------------------------------------------------
// PatchBuilder
// ---------------------------------------------------------------------------

export interface BuiltPatch {
  readonly kind: "text" | "file" | "copyFile" | "copyDir" | "symlink" | "mkdir" | "remove" | "append";
  readonly path?: string;
  readonly src?: string;
  readonly dst?: string;
  readonly target?: string;
  readonly link?: string;
  readonly content?: string;
  readonly contentBytes?: Uint8Array;
  readonly contentBase64?: string;
  readonly mode?: number;
  readonly replace?: boolean;
}

export class PatchBuilder {
  private readonly patches: BuiltPatch[] = [];

  text(path: string, content: string, opts?: { mode?: number; replace?: boolean }): this {
    this.patches.push({ kind: "text", path, content, mode: opts?.mode, replace: opts?.replace });
    return this;
  }

  file(path: string, content: Uint8Array, opts?: { mode?: number; replace?: boolean }): this {
    const copy = Uint8Array.from(content);
    this.patches.push({
      kind: "file",
      path,
      contentBytes: copy,
      contentBase64: bytesToBase64(copy),
      mode: opts?.mode,
      replace: opts?.replace,
    });
    return this;
  }

  copyFile(src: string, dst: string, opts?: { mode?: number; replace?: boolean }): this {
    this.patches.push({ kind: "copyFile", src, dst, mode: opts?.mode, replace: opts?.replace });
    return this;
  }

  copyDir(src: string, dst: string, opts?: { replace?: boolean }): this {
    this.patches.push({ kind: "copyDir", src, dst, replace: opts?.replace });
    return this;
  }

  symlink(target: string, link: string, opts?: { replace?: boolean }): this {
    this.patches.push({ kind: "symlink", target, link, replace: opts?.replace });
    return this;
  }

  mkdir(path: string, opts?: { mode?: number }): this {
    this.patches.push({ kind: "mkdir", path, mode: opts?.mode });
    return this;
  }

  remove(path: string): this {
    this.patches.push({ kind: "remove", path });
    return this;
  }

  append(path: string, content: string): this {
    this.patches.push({ kind: "append", path, content });
    return this;
  }

  build(): BuiltPatch[] {
    return [...this.patches];
  }
}

// ---------------------------------------------------------------------------
// RegistryConfigBuilder
// ---------------------------------------------------------------------------

export type RegistryAuth =
  | { kind: "anonymous" }
  | { kind: "basic"; username: string; password: string }
  | { kind: "bearer"; token: string };

export interface BuiltRegistryConfig {
  readonly auth?: RegistryAuth;
  readonly insecure: boolean;
  readonly caCertsPem: readonly string[];
  readonly caCertsPath?: string;
}

const textDecoder = new TextDecoder();

export class RegistryConfigBuilder {
  private _auth?: RegistryAuth;
  private _insecure = false;
  private readonly _caCerts: string[] = [];
  private _caCertsPath?: string;

  auth(auth: RegistryAuth): this {
    this._auth = auth;
    return this;
  }

  insecure(): this {
    this._insecure = true;
    return this;
  }

  caCerts(pem: Uint8Array | string): this {
    this._caCerts.push(typeof pem === "string" ? pem : textDecoder.decode(pem));
    return this;
  }

  caCertsPath(path: string): this {
    this._caCertsPath = path;
    return this;
  }

  build(): BuiltRegistryConfig {
    return {
      ...(this._auth ? { auth: this._auth } : {}),
      insecure: this._insecure,
      caCertsPem: [...this._caCerts],
      ...(this._caCertsPath ? { caCertsPath: this._caCertsPath } : {}),
    };
  }
}

// ---------------------------------------------------------------------------
// Networking, Policy, DNS, TLS, HTTP, Secret, RateLimiter, Proxy builders
// ---------------------------------------------------------------------------

export type PolicyAction = "allow" | "deny";
export type RuleDirection = "egress" | "ingress" | "any";
export type ViolationAction = "block" | "block-and-log" | "block-and-terminate";
export type DestinationGroup =
  | "private"
  | "loopback"
  | "link-local"
  | "metadata"
  | "multicast"
  | "host"
  | "public";
export type NetworkProfile = "public" | "private" | "host";

export interface PortRangeSpec {
  readonly start: number;
  readonly end: number;
}

export interface BuiltNetworkPolicyDestination {
  readonly kind: "ip" | "cidr" | "domain" | "domainSuffix" | "group" | "any";
  readonly ip?: string;
  readonly cidr?: string;
  readonly domain?: string;
  readonly suffix?: string;
  readonly group?: string;
}

export interface BuiltNetworkPolicyRule {
  readonly direction: RuleDirection;
  readonly destination: BuiltNetworkPolicyDestination;
  readonly protocols: readonly string[];
  readonly ports: readonly PortRangeSpec[];
  readonly action: PolicyAction;
}

export interface BuiltNetworkPolicy {
  readonly defaultEgress: PolicyAction;
  readonly defaultIngress: PolicyAction;
  readonly rules: readonly BuiltNetworkPolicyRule[];
}

const EMPTY_LIST = Object.freeze([]) as readonly never[];

export const Destination = {
  any: (): BuiltNetworkPolicyDestination => ({ kind: "any" }),
  cidr: (cidr: string): BuiltNetworkPolicyDestination => ({ kind: "cidr", cidr }),
  domain: (domain: string): BuiltNetworkPolicyDestination => ({ kind: "domain", domain }),
  domainSuffix: (suffix: string): BuiltNetworkPolicyDestination => ({ kind: "domainSuffix", suffix }),
  group: (group: DestinationGroup): BuiltNetworkPolicyDestination => ({ kind: "group", group }),
} as const;

export const PortRange = {
  single: (port: number): PortRangeSpec => ({ start: port, end: port }),
  range: (start: number, end: number): PortRangeSpec => ({ start, end }),
} as const;

const allowDnsRule = (): BuiltNetworkPolicyRule => ({
  direction: "egress",
  destination: { kind: "group", group: "host" },
  protocols: ["udp", "tcp"],
  ports: [{ start: 53, end: 53 }],
  action: "allow",
});

export const Rule = {
  allowEgress: (destination: BuiltNetworkPolicyDestination): BuiltNetworkPolicyRule => ({
    direction: "egress",
    destination,
    protocols: EMPTY_LIST,
    ports: EMPTY_LIST,
    action: "allow",
  }),
  denyEgress: (destination: BuiltNetworkPolicyDestination): BuiltNetworkPolicyRule => ({
    direction: "egress",
    destination,
    protocols: EMPTY_LIST,
    ports: EMPTY_LIST,
    action: "deny",
  }),
  allowIngress: (destination: BuiltNetworkPolicyDestination): BuiltNetworkPolicyRule => ({
    direction: "ingress",
    destination,
    protocols: EMPTY_LIST,
    ports: EMPTY_LIST,
    action: "allow",
  }),
  denyIngress: (destination: BuiltNetworkPolicyDestination): BuiltNetworkPolicyRule => ({
    direction: "ingress",
    destination,
    protocols: EMPTY_LIST,
    ports: EMPTY_LIST,
    action: "deny",
  }),
  allowAny: (destination: BuiltNetworkPolicyDestination): BuiltNetworkPolicyRule => ({
    direction: "any",
    destination,
    protocols: EMPTY_LIST,
    ports: EMPTY_LIST,
    action: "allow",
  }),
  denyAny: (destination: BuiltNetworkPolicyDestination): BuiltNetworkPolicyRule => ({
    direction: "any",
    destination,
    protocols: EMPTY_LIST,
    ports: EMPTY_LIST,
    action: "deny",
  }),
  allowDns: allowDnsRule,
  denyDns: (): BuiltNetworkPolicyRule => ({ ...allowDnsRule(), action: "deny" }),
} as const;

export class RuleDestinationBuilder {
  private dest: BuiltNetworkPolicyDestination = { kind: "any" };

  ip(ip: string): this {
    this.dest = { kind: "ip", ip };
    return this;
  }

  cidr(cidr: string): this {
    this.dest = { kind: "cidr", cidr };
    return this;
  }

  domain(domain: string): this {
    this.dest = { kind: "domain", domain };
    return this;
  }

  domainSuffix(suffix: string): this {
    this.dest = { kind: "domainSuffix", suffix };
    return this;
  }

  group(group: string): this {
    this.dest = { kind: "group", group };
    return this;
  }

  any(): this {
    this.dest = { kind: "any" };
    return this;
  }

  build(): BuiltNetworkPolicyDestination {
    return this.dest;
  }
}

export class RuleBuilder {
  private _direction?: RuleDirection;
  private readonly _protocols: string[] = [];
  private readonly _ports: Array<{ start: number; end: number }> = [];
  private readonly _built: BuiltNetworkPolicyRule[] = [];

  constructor(direction?: RuleDirection) {
    this._direction = direction;
  }

  egress(): this {
    this._direction = "egress";
    return this;
  }

  ingress(): this {
    this._direction = "ingress";
    return this;
  }

  any(): this {
    this._direction = "any";
    return this;
  }

  tcp(): this {
    this._protocols.push("tcp");
    return this;
  }

  udp(): this {
    this._protocols.push("udp");
    return this;
  }

  icmpv4(): this {
    this._protocols.push("icmpv4");
    return this;
  }

  icmpv6(): this {
    this._protocols.push("icmpv6");
    return this;
  }

  port(port: number): this {
    this._ports.push({ start: port, end: port });
    return this;
  }

  portRange(lo: number, hi: number): this {
    this._ports.push({ start: lo, end: hi });
    return this;
  }

  ports(ports: readonly number[]): this {
    for (const p of ports) this._ports.push({ start: p, end: p });
    return this;
  }

  private push(action: PolicyAction, destination: BuiltNetworkPolicyDestination): this {
    if (!this._direction) {
      throw new NetworkBuilderError(
        "network policy rule requires a direction (.egress(), .ingress(), or .any())",
      );
    }
    this._built.push({
      direction: this._direction,
      destination,
      protocols: [...this._protocols],
      ports: [...this._ports],
      action,
    });
    return this;
  }

  allowPublic(): this { return this.push("allow", { kind: "group", group: "public" }); }
  denyPublic(): this { return this.push("deny", { kind: "group", group: "public" }); }
  allowPrivate(): this { return this.push("allow", { kind: "group", group: "private" }); }
  denyPrivate(): this { return this.push("deny", { kind: "group", group: "private" }); }
  allowLoopback(): this { return this.push("allow", { kind: "group", group: "loopback" }); }
  denyLoopback(): this { return this.push("deny", { kind: "group", group: "loopback" }); }
  allowLinkLocal(): this { return this.push("allow", { kind: "group", group: "link-local" }); }
  denyLinkLocal(): this { return this.push("deny", { kind: "group", group: "link-local" }); }
  allowMeta(): this { return this.push("allow", { kind: "group", group: "metadata" }); }
  denyMeta(): this { return this.push("deny", { kind: "group", group: "metadata" }); }
  allowMulticast(): this { return this.push("allow", { kind: "group", group: "multicast" }); }
  denyMulticast(): this { return this.push("deny", { kind: "group", group: "multicast" }); }
  allowHost(): this { return this.push("allow", { kind: "group", group: "host" }); }
  denyHost(): this { return this.push("deny", { kind: "group", group: "host" }); }
  allowLocal(): this {
    return this.allowLoopback().allowLinkLocal().allowHost();
  }
  denyLocal(): this {
    return this.denyLoopback().denyLinkLocal().denyHost();
  }

  allowDomain(name: string): this { return this.push("allow", { kind: "domain", domain: name }); }
  denyDomain(name: string): this { return this.push("deny", { kind: "domain", domain: name }); }
  allowDomains(names: readonly string[]): this {
    for (const n of names) this.allowDomain(n);
    return this;
  }
  denyDomains(names: readonly string[]): this {
    for (const n of names) this.denyDomain(n);
    return this;
  }
  allowDomainSuffix(suffix: string): this { return this.push("allow", { kind: "domainSuffix", suffix }); }
  denyDomainSuffix(suffix: string): this { return this.push("deny", { kind: "domainSuffix", suffix }); }
  allowDomainSuffixes(suffixes: readonly string[]): this {
    for (const s of suffixes) this.allowDomainSuffix(s);
    return this;
  }
  denyDomainSuffixes(suffixes: readonly string[]): this {
    for (const s of suffixes) this.denyDomainSuffix(s);
    return this;
  }

  allow(configure: (d: RuleDestinationBuilder) => RuleDestinationBuilder): this {
    return this.push("allow", configure(new RuleDestinationBuilder()).build());
  }

  deny(configure: (d: RuleDestinationBuilder) => RuleDestinationBuilder): this {
    return this.push("deny", configure(new RuleDestinationBuilder()).build());
  }

  /** @internal */
  buildRules(): BuiltNetworkPolicyRule[] {
    return [...this._built];
  }
}

export class NetworkPolicyBuilder {
  private _defaultEgress: PolicyAction = "deny";
  private _defaultIngress: PolicyAction = "allow";
  private readonly _rules: BuiltNetworkPolicyRule[] = [];

  defaultAllow(): this {
    this._defaultEgress = "allow";
    this._defaultIngress = "allow";
    return this;
  }

  defaultDeny(): this {
    this._defaultEgress = "deny";
    this._defaultIngress = "deny";
    return this;
  }

  defaultEgress(action: PolicyAction): this {
    this._defaultEgress = action;
    return this;
  }

  defaultIngress(action: PolicyAction): this {
    this._defaultIngress = action;
    return this;
  }

  rule(configure: (rb: RuleBuilder) => RuleBuilder): this {
    this._rules.push(...configure(new RuleBuilder()).buildRules());
    return this;
  }

  egress(configure: (rb: RuleBuilder) => RuleBuilder): this {
    this._rules.push(...configure(new RuleBuilder("egress")).buildRules());
    return this;
  }

  ingress(configure: (rb: RuleBuilder) => RuleBuilder): this {
    this._rules.push(...configure(new RuleBuilder("ingress")).buildRules());
    return this;
  }

  any(configure: (rb: RuleBuilder) => RuleBuilder): this {
    this._rules.push(...configure(new RuleBuilder("any")).buildRules());
    return this;
  }

  build(): BuiltNetworkPolicy {
    return {
      defaultEgress: this._defaultEgress,
      defaultIngress: this._defaultIngress,
      rules: [...this._rules],
    };
  }
}

export class NetworkPolicy implements BuiltNetworkPolicy {
  readonly defaultEgress: PolicyAction;
  readonly defaultIngress: PolicyAction;
  readonly rules: readonly BuiltNetworkPolicyRule[];

  constructor(readonly spec: BuiltNetworkPolicy) {
    this.defaultEgress = spec.defaultEgress;
    this.defaultIngress = spec.defaultIngress;
    this.rules = spec.rules;
  }

  static builder(): NetworkPolicyBuilder {
    return new NetworkPolicyBuilder();
  }

  static allowAll(): NetworkPolicy {
    return new NetworkPolicy(new NetworkPolicyBuilder().defaultAllow().build());
  }

  static none(): NetworkPolicy {
    return new NetworkPolicy(new NetworkPolicyBuilder().defaultDeny().build());
  }

  /** Build a canonical deny-by-default policy from composable profiles (`"public"`, `"private"`, `"host"`). */
  static fromProfiles(profiles: Iterable<NetworkProfile>): NetworkPolicy {
    const requested = new Set(profiles);
    const canonical: readonly NetworkProfile[] = ["public", "private", "host"];
    for (const profile of requested) {
      if (!canonical.includes(profile)) {
        throw new RangeError(`unknown network profile: ${String(profile)}`);
      }
    }
    return new NetworkPolicy({
      defaultEgress: "deny",
      defaultIngress: "allow",
      rules: [
        ...(requested.size > 0 ? [Rule.allowDns()] : []),
        ...canonical
          .filter((profile) => requested.has(profile))
          .map((group) => Rule.allowEgress({ kind: "group", group })),
      ],
    });
  }

  static publicOnly(): NetworkPolicy {
    return NetworkPolicy.fromProfiles(["public"]);
  }
}

export interface DnsConfig {
  readonly rebindProtection: boolean;
  readonly nameservers: readonly string[];
  readonly queryTimeoutMs: number;
}

export class DnsBuilder {
  private _rebindProtection = true;
  private _nameservers: string[] = [];
  private _queryTimeoutMs = 5000;

  rebindProtection(enabled: boolean): this {
    this._rebindProtection = enabled;
    return this;
  }

  nameservers(servers: readonly string[]): this {
    this._nameservers = [...servers];
    return this;
  }

  queryTimeoutMs(ms: number): this {
    this._queryTimeoutMs = ms;
    return this;
  }

  build(): DnsConfig {
    return {
      rebindProtection: this._rebindProtection,
      nameservers: [...this._nameservers],
      queryTimeoutMs: this._queryTimeoutMs,
    };
  }
}

export interface HttpConfig {
  readonly denyResponse: boolean;
  readonly denyResponseFormat: "text" | "json";
  readonly networkDenyMessage?: string;
  readonly secretDenyMessage?: string;
}

export class HttpBuilder {
  private _denyResponse = true;
  private _denyResponseFormat: "text" | "json" = "json";
  private _networkDenyMessage?: string;
  private _secretDenyMessage?: string;

  denyResponse(enabled: boolean): this {
    this._denyResponse = enabled;
    return this;
  }

  denyResponseFormat(format: "text" | "json"): this {
    this._denyResponseFormat = format;
    return this;
  }

  denyMessage(message: string): this {
    this._networkDenyMessage = message;
    return this;
  }

  networkDenyMessage(message: string): this {
    this._networkDenyMessage = message;
    return this;
  }

  secretDenyMessage(message: string): this {
    this._secretDenyMessage = message;
    return this;
  }

  build(): HttpConfig {
    return {
      denyResponse: this._denyResponse,
      denyResponseFormat: this._denyResponseFormat,
      ...(this._networkDenyMessage !== undefined ? { networkDenyMessage: this._networkDenyMessage } : {}),
      ...(this._secretDenyMessage !== undefined ? { secretDenyMessage: this._secretDenyMessage } : {}),
    };
  }
}

export interface TlsConfig {
  readonly enabled: boolean;
  readonly bypass: readonly string[];
  readonly verifyUpstream: boolean;
  readonly interceptedPorts: readonly number[];
  readonly blockQuic: boolean;
  readonly upstreamCaCertPaths: readonly string[];
  readonly scopedUpstreamCaCerts: readonly { pattern: string; path: string }[];
  readonly scopedVerifyUpstream: readonly { pattern: string; verify: boolean }[];
  readonly interceptCaCertPath: string | null;
  readonly interceptCaKeyPath: string | null;
}

export class TlsBuilder {
  private readonly _bypass: string[] = [];
  private _verifyUpstream = true;
  private _interceptedPorts: number[] = [443];
  private _blockQuic = true;
  private readonly _upstreamCaCerts: string[] = [];
  private readonly _scopedCa: Array<{ pattern: string; path: string }> = [];
  private readonly _scopedVerify: Array<{ pattern: string; verify: boolean }> = [];
  private _interceptCaCert: string | null = null;
  private _interceptCaKey: string | null = null;

  bypass(pattern: string): this { this._bypass.push(pattern); return this; }
  verifyUpstream(verify: boolean): this { this._verifyUpstream = verify; return this; }
  verifyUpstreamFor(pattern: string, verify: boolean): this {
    this._scopedVerify.push({ pattern, verify });
    return this;
  }
  interceptedPorts(ports: readonly number[]): this { this._interceptedPorts = [...ports]; return this; }
  blockQuic(block: boolean): this { this._blockQuic = block; return this; }
  upstreamCaCert(path: string): this { this._upstreamCaCerts.push(path); return this; }
  upstreamCaCertFor(pattern: string, path: string): this {
    this._scopedCa.push({ pattern, path });
    return this;
  }
  interceptCaCert(path: string): this { this._interceptCaCert = path; return this; }
  interceptCaKey(path: string): this { this._interceptCaKey = path; return this; }

  build(): TlsConfig {
    return {
      enabled: true,
      bypass: [...this._bypass],
      verifyUpstream: this._verifyUpstream,
      interceptedPorts: [...this._interceptedPorts],
      blockQuic: this._blockQuic,
      upstreamCaCertPaths: [...this._upstreamCaCerts],
      scopedUpstreamCaCerts: [...this._scopedCa],
      scopedVerifyUpstream: [...this._scopedVerify],
      interceptCaCertPath: this._interceptCaCert,
      interceptCaKeyPath: this._interceptCaKey,
    };
  }
}

export interface SecretSubstitution {
  readonly headers: boolean;
  readonly headerFields: readonly string[];
  readonly query: boolean;
  readonly body: boolean;
}

export interface SecretEntry {
  readonly envVar: string;
  readonly value: string;
  readonly placeholder: string;
  readonly allowedHosts: readonly string[];
  readonly allowedHostPatterns: readonly string[];
  readonly allowAnyHost: boolean;
  readonly passthroughHosts: readonly string[];
  readonly violationAction?: ViolationAction;
  readonly requireTlsIdentity: boolean;
  readonly substitution: SecretSubstitution;
}

export class SecretBuilder {
  private _envVar = "";
  private _value = "";
  private _placeholder = "";
  private readonly _allowedHosts: string[] = [];
  private readonly _allowedPatterns: string[] = [];
  private _allowAnyHost = false;
  private readonly _passthroughHosts: string[] = [];
  private _violationAction?: ViolationAction;
  private _requireTlsIdentity = true;
  private _headers = true;
  private _headerFields: string[] = [];
  private _query = false;
  private _body = false;

  env(varName: string): this { this._envVar = varName; return this; }
  value(value: string): this { this._value = value; return this; }
  placeholder(placeholder: string): this { this._placeholder = placeholder; return this; }
  allow(host: string): this {
    if (host.includes("*")) this._allowedPatterns.push(host);
    else this._allowedHosts.push(host);
    return this;
  }
  allowAnyHostDangerous(iUnderstand: boolean): this { this._allowAnyHost = iUnderstand; return this; }
  allowPlaceholderFor(host: string): this { this._passthroughHosts.push(host); return this; }
  allowPassthroughFor(host: string): this { return this.allowPlaceholderFor(host); }
  requireTlsIdentity(enabled: boolean): this { this._requireTlsIdentity = enabled; return this; }
  substituteInHeaders(enabled: boolean): this { this._headers = enabled; return this; }
  substituteInHeaderFields(fields: readonly string[]): this { this._headerFields = [...fields]; return this; }
  substituteInQuery(enabled: boolean): this { this._query = enabled; return this; }
  substituteInBody(enabled: boolean): this { this._body = enabled; return this; }
  violationAction(action: ViolationAction): this { this._violationAction = action; return this; }

  build(): SecretEntry {
    const placeholder = this._placeholder || `$MSB_${this._envVar}`;
    return {
      envVar: this._envVar,
      value: this._value,
      placeholder,
      allowedHosts: [...this._allowedHosts],
      allowedHostPatterns: [...this._allowedPatterns],
      allowAnyHost: this._allowAnyHost,
      passthroughHosts: [...this._passthroughHosts],
      ...(this._violationAction ? { violationAction: this._violationAction } : {}),
      requireTlsIdentity: this._requireTlsIdentity,
      substitution: {
        headers: this._headers,
        headerFields: [...this._headerFields],
        query: this._query,
        body: this._body,
      },
    };
  }
}

export interface InterfaceOverrides {
  readonly mac?: string;
  readonly mtu?: number;
  readonly ipv4?: string;
  readonly ipv6?: string;
}

export class InterfaceOverridesBuilder {
  private _mac?: string;
  private _mtu?: number;
  private _ipv4?: string;
  private _ipv6?: string;

  mac(mac: string): this { this._mac = mac; return this; }
  mtu(mtu: number): this { this._mtu = mtu; return this; }
  ipv4(address: string): this { this._ipv4 = address; return this; }
  ipv6(address: string): this { this._ipv6 = address; return this; }

  build(): InterfaceOverrides {
    return {
      ...(this._mac !== undefined ? { mac: this._mac } : {}),
      ...(this._mtu !== undefined ? { mtu: this._mtu } : {}),
      ...(this._ipv4 !== undefined ? { ipv4: this._ipv4 } : {}),
      ...(this._ipv6 !== undefined ? { ipv6: this._ipv6 } : {}),
    };
  }
}

export interface RateLimiterBucket {
  readonly bandwidthBytes?: number;
  readonly bandwidthRefillMs?: number;
  readonly bandwidthBurstBytes?: number;
  readonly opsCount?: number;
  readonly opsRefillMs?: number;
  readonly opsBurst?: number;
}

export class RateLimiterBuilder {
  private _bw?: number;
  private _bwRefill?: number;
  private _bwBurst?: number;
  private _ops?: number;
  private _opsRefill?: number;
  private _opsBurst?: number;

  bandwidth(sizeBytes: number, refillTimeMs: number): this {
    this._bw = sizeBytes;
    this._bwRefill = refillTimeMs;
    return this;
  }
  bandwidthBurst(sizeBytes: number): this { this._bwBurst = sizeBytes; return this; }
  ops(count: number, refillTimeMs: number): this {
    this._ops = count;
    this._opsRefill = refillTimeMs;
    return this;
  }
  opsBurst(count: number): this { this._opsBurst = count; return this; }

  build(): RateLimiterBucket {
    return {
      ...(this._bw !== undefined ? { bandwidthBytes: this._bw } : {}),
      ...(this._bwRefill !== undefined ? { bandwidthRefillMs: this._bwRefill } : {}),
      ...(this._bwBurst !== undefined ? { bandwidthBurstBytes: this._bwBurst } : {}),
      ...(this._ops !== undefined ? { opsCount: this._ops } : {}),
      ...(this._opsRefill !== undefined ? { opsRefillMs: this._opsRefill } : {}),
      ...(this._opsBurst !== undefined ? { opsBurst: this._opsBurst } : {}),
    };
  }
}

export interface NetworkRateLimiterConfig {
  readonly egress?: RateLimiterBucket;
  readonly ingress?: RateLimiterBucket;
}

export class NetworkRateLimiterBuilder {
  private _egress?: RateLimiterBucket;
  private _ingress?: RateLimiterBucket;

  egress(configure: (b: RateLimiterBuilder) => RateLimiterBuilder): this {
    this._egress = configure(new RateLimiterBuilder()).build();
    return this;
  }
  ingress(configure: (b: RateLimiterBuilder) => RateLimiterBuilder): this {
    this._ingress = configure(new RateLimiterBuilder()).build();
    return this;
  }

  build(): NetworkRateLimiterConfig {
    return {
      ...(this._egress ? { egress: this._egress } : {}),
      ...(this._ingress ? { ingress: this._ingress } : {}),
    };
  }
}

export type SecretSource =
  | { readonly kind: "env"; readonly var: string }
  | { readonly kind: "store"; readonly reference: string };

export const SecretSource = {
  env(variable: string): Extract<SecretSource, { kind: "env" }> {
    return { kind: "env", var: variable };
  },
  store(reference: string): Extract<SecretSource, { kind: "store" }> {
    return { kind: "store", reference };
  },
} as const;

export interface BuiltSecretsConfig {
  readonly passthroughHosts: readonly string[];
  readonly violationAction?: ViolationAction;
}

export class SecretsBuilder {
  private readonly _passthroughHosts: string[] = [];
  private _violationAction?: ViolationAction;

  allowPlaceholdersFor(host: string): this {
    this._passthroughHosts.push(host);
    return this;
  }

  violationAction(action: ViolationAction): this {
    this._violationAction = action;
    return this;
  }

  build(): BuiltSecretsConfig {
    return {
      passthroughHosts: [...this._passthroughHosts],
      ...(this._violationAction ? { violationAction: this._violationAction } : {}),
    };
  }
}

export interface OutboundProxy {
  readonly kind: "httpConnect" | "socks4" | "socks5";
  readonly address: string;
  readonly username?: string;
  readonly passwordEnvVar?: string;
  readonly userId?: string;
}

export class HttpConnectProxyBuilder {
  private _username?: string;
  private _passwordEnvVar?: string;

  constructor(private readonly address: string) {}

  credentials(username: string, password: SecretSource): this {
    if (password.kind === "store") {
      throw new UnsupportedError("SecretSource.store() is not supported on the wasm runtime");
    }
    this._username = username;
    this._passwordEnvVar = password.var;
    return this;
  }

  build(): OutboundProxy {
    return {
      kind: "httpConnect",
      address: this.address,
      ...(this._username !== undefined ? { username: this._username } : {}),
      ...(this._passwordEnvVar !== undefined ? { passwordEnvVar: this._passwordEnvVar } : {}),
    };
  }
}

export class Socks4ProxyBuilder {
  private _userId?: string;
  constructor(private readonly address: string) {}

  userId(userId: string): this {
    this._userId = userId;
    return this;
  }

  build(): OutboundProxy {
    return {
      kind: "socks4",
      address: this.address,
      ...(this._userId !== undefined ? { userId: this._userId } : {}),
    };
  }
}

export class Socks5ProxyBuilder {
  private _username?: string;
  private _passwordEnvVar?: string;
  constructor(private readonly address: string) {}

  credentials(username: string, password: SecretSource): this {
    if (password.kind === "store") {
      throw new UnsupportedError("SecretSource.store() is not supported on the wasm runtime");
    }
    this._username = username;
    this._passwordEnvVar = password.var;
    return this;
  }

  build(): OutboundProxy {
    return {
      kind: "socks5",
      address: this.address,
      ...(this._username !== undefined ? { username: this._username } : {}),
      ...(this._passwordEnvVar !== undefined ? { passwordEnvVar: this._passwordEnvVar } : {}),
    };
  }
}

export class OutboundProxyBuilder {
  httpConnect(address: string): HttpConnectProxyBuilder { return new HttpConnectProxyBuilder(address); }
  socks4(address: string): Socks4ProxyBuilder { return new Socks4ProxyBuilder(address); }
  socks5(address: string): Socks5ProxyBuilder { return new Socks5ProxyBuilder(address); }
}

export interface PortPublish {
  readonly protocol: "tcp" | "udp";
  readonly bind?: string;
  readonly host: number;
  readonly guest: number;
}

export interface NetworkConfig {
  readonly enabled: boolean;
  readonly ports: readonly PortPublish[];
  readonly policy?: BuiltNetworkPolicy;
  readonly dns?: DnsConfig;
  readonly tls?: TlsConfig;
  readonly http?: HttpConfig;
  readonly secrets: readonly SecretEntry[];
  readonly secretPassthroughHosts?: readonly string[];
  readonly secretViolationAction?: ViolationAction;
  readonly interfaceOverrides?: InterfaceOverrides;
  readonly maxTcpConnections?: number;
  readonly maxUdpConnections?: number;
  readonly tcpAcceptQueueSize?: number;
  readonly maxInboundTcpConnections?: number;
  readonly strict: boolean;
  readonly ipv4Pool?: string;
  readonly ipv6Pool?: string;
  readonly nat64Prefix?: string;
  readonly trustHostCAs: boolean;
  readonly rateLimiter?: NetworkRateLimiterConfig;
  readonly proxy?: OutboundProxy;
}

export interface WispOptions {
  /** Extra headers forwarded on the Wisp WebSocket upgrade (Node/custom transports). */
  readonly headers?: Readonly<Record<string, string>>;
}

export class NetworkBuilder {
  private _enabled = true;
  private _transport?: NetBackend | NetSpec;
  private readonly _ports: PortPublish[] = [];
  private _policy?: BuiltNetworkPolicy;
  private _dns?: DnsConfig;
  private _tls?: TlsConfig;
  private _http?: HttpConfig;
  private readonly _secrets: SecretEntry[] = [];
  private readonly _secretPassthroughHosts: string[] = [];
  private _secretViolationAction?: ViolationAction;
  private _interface?: InterfaceOverrides;
  private _maxTcp?: number;
  private _maxUdp?: number;
  private _tcpAcceptQueue?: number;
  private _maxInboundTcp?: number;
  private _strict = false;
  private _ipv4Pool?: string;
  private _ipv6Pool?: string;
  private _nat64Prefix?: string;
  private _trustHostCAs = false;
  private _rateLimiter?: NetworkRateLimiterConfig;
  private _proxy?: OutboundProxy;

  enabled(enabled: boolean): this { this._enabled = enabled; return this; }

  /** Route guest TCP/UDP traffic through one or more Wisp WebSocket relay URLs. */
  wisp(servers: string | readonly string[], options?: WispOptions): this {
    const list = typeof servers === "string" ? [servers] : [...servers];
    this._transport = {
      kind: "net",
      backend: {
        kind: "wisp",
        servers: list,
        ...(options?.headers ? { headers: { ...options.headers } } : {}),
      },
    };
    this._enabled = true;
    return this;
  }

  /** Use direct host TCP/UDP sockets (Node and native hosts). */
  direct(): this {
    this._transport = { kind: "net", backend: { kind: "direct" } };
    this._enabled = true;
    return this;
  }

  /** Supply a custom low-level network backend or transport spec. */
  backend(net: NetBackend | NetSpec): this {
    this._transport = net;
    this._enabled = true;
    return this;
  }

  /** @internal */
  getTransport(): NetBackend | NetSpec | undefined {
    return this._transport;
  }
  port(host: number, guest: number): this {
    this._ports.push({ protocol: "tcp", host, guest });
    return this;
  }
  portBind(bind: string, host: number, guest: number): this {
    this._ports.push({ protocol: "tcp", bind, host, guest });
    return this;
  }
  portUdp(host: number, guest: number): this {
    this._ports.push({ protocol: "udp", host, guest });
    return this;
  }
  portUdpBind(bind: string, host: number, guest: number): this {
    this._ports.push({ protocol: "udp", bind, host, guest });
    return this;
  }
  policy(policy: NetworkPolicy | NetworkPolicyBuilder | BuiltNetworkPolicy): this {
    this._policy =
      policy instanceof NetworkPolicy
        ? policy.spec
        : policy instanceof NetworkPolicyBuilder
          ? policy.build()
          : policy;
    return this;
  }
  policyJson(json: string): this {
    this._policy = JSON.parse(json) as BuiltNetworkPolicy;
    return this;
  }
  policyFromBuilder(builder: NetworkPolicyBuilder): this {
    this._policy = builder.build();
    return this;
  }
  dns(configure: (b: DnsBuilder) => DnsBuilder): this {
    this._dns = configure(new DnsBuilder()).build();
    return this;
  }
  tls(configure: (b: TlsBuilder) => TlsBuilder): this {
    this._tls = configure(new TlsBuilder()).build();
    return this;
  }
  secret(configure: (b: SecretBuilder) => SecretBuilder): this {
    this._secrets.push(configure(new SecretBuilder()).build());
    return this;
  }
  secrets(configure: (b: SecretsBuilder) => SecretsBuilder): this {
    const built = configure(new SecretsBuilder()).build();
    this._secretPassthroughHosts.push(...built.passthroughHosts);
    if (built.violationAction) this._secretViolationAction = built.violationAction;
    return this;
  }
  secretEnv(envVar: string, value: string, placeholder: string, allowedHost: string): this {
    this._secrets.push(
      new SecretBuilder().env(envVar).value(value).placeholder(placeholder).allow(allowedHost).build(),
    );
    return this;
  }
  secretEnvSimple(envVar: string, value: string, allowedHost: string): this {
    this._secrets.push(
      new SecretBuilder().env(envVar).value(value).allow(allowedHost).build(),
    );
    return this;
  }
  interface(configure: (b: InterfaceOverridesBuilder) => InterfaceOverridesBuilder): this {
    this._interface = configure(new InterfaceOverridesBuilder()).build();
    return this;
  }
  secretViolationAction(action: ViolationAction): this {
    this._secretViolationAction = action;
    return this;
  }
  maxConnections(max: number): this { return this.maxTcpConnections(max); }
  maxTcpConnections(max: number): this { this._maxTcp = max; return this; }
  maxUdpConnections(max: number): this { this._maxUdp = max; return this; }
  tcpAcceptQueueSize(size: number): this { this._tcpAcceptQueue = size; return this; }
  maxInboundTcpConnections(value: number): this { this._maxInboundTcp = value; return this; }
  strict(enabled: boolean): this { this._strict = enabled; return this; }
  ipv4Pool(pool: string): this { this._ipv4Pool = pool; return this; }
  ipv6Pool(pool: string): this { this._ipv6Pool = pool; return this; }
  nat64Prefix(prefix: string): this { this._nat64Prefix = prefix; return this; }
  trustHostCAs(enabled: boolean): this { this._trustHostCAs = enabled; return this; }
  http(configure: (b: HttpBuilder) => HttpBuilder): this {
    this._http = configure(new HttpBuilder()).build();
    return this;
  }
  rateLimiter(configure: (b: NetworkRateLimiterBuilder) => NetworkRateLimiterBuilder): this {
    this._rateLimiter = configure(new NetworkRateLimiterBuilder()).build();
    return this;
  }
  proxy(
    configure: (b: OutboundProxyBuilder) => HttpConnectProxyBuilder | Socks4ProxyBuilder | Socks5ProxyBuilder,
  ): this {
    this._proxy = configure(new OutboundProxyBuilder()).build();
    return this;
  }

  build(): NetworkConfig {
    return {
      enabled: this._enabled,
      ports: [...this._ports],
      ...(this._policy ? { policy: this._policy } : {}),
      ...(this._dns ? { dns: this._dns } : {}),
      ...(this._tls ? { tls: this._tls } : {}),
      ...(this._http ? { http: this._http } : {}),
      secrets: [...this._secrets],
      ...(this._secretPassthroughHosts.length > 0
        ? { secretPassthroughHosts: [...this._secretPassthroughHosts] }
        : {}),
      ...(this._secretViolationAction ? { secretViolationAction: this._secretViolationAction } : {}),
      ...(this._interface ? { interfaceOverrides: this._interface } : {}),
      ...(this._maxTcp !== undefined ? { maxTcpConnections: this._maxTcp } : {}),
      ...(this._maxUdp !== undefined ? { maxUdpConnections: this._maxUdp } : {}),
      ...(this._tcpAcceptQueue !== undefined ? { tcpAcceptQueueSize: this._tcpAcceptQueue } : {}),
      ...(this._maxInboundTcp !== undefined ? { maxInboundTcpConnections: this._maxInboundTcp } : {}),
      strict: this._strict,
      ...(this._ipv4Pool !== undefined ? { ipv4Pool: this._ipv4Pool } : {}),
      ...(this._ipv6Pool !== undefined ? { ipv6Pool: this._ipv6Pool } : {}),
      ...(this._nat64Prefix !== undefined ? { nat64Prefix: this._nat64Prefix } : {}),
      trustHostCAs: this._trustHostCAs,
      ...(this._rateLimiter ? { rateLimiter: this._rateLimiter } : {}),
      ...(this._proxy ? { proxy: this._proxy } : {}),
    };
  }
}

// ---------------------------------------------------------------------------
// Complete wire-serializable SandboxConfig (shared by JS, Swift, Kotlin, Dart)
// ---------------------------------------------------------------------------

export type SandboxRuntimeName = "wasm" | "auto";
export type SecurityProfile = "default" | "restricted";
export type LogLevel = "trace" | "debug" | "info" | "warn" | "error";
export type PullPolicy = "if-missing" | "always" | "never";

export type EventCategory = "network";
export type NetworkEventKind = "dns" | "connection" | "secret";
export type NetworkEventOutcome =
  | "allowed"
  | "denied"
  | "substituted"
  | "blocked_and_terminated"
  | "blocked_and_logged"
  | "passthrough";
export type NetworkEventDirection = "ingress" | "egress" | "any";

export interface NetworkEventFilter {
  readonly category: "network";
  readonly kind?: NetworkEventKind;
  readonly outcomes?: readonly NetworkEventOutcome[];
  readonly directions?: readonly NetworkEventDirection[];
}

export type EventRecordingSelector = EventCategory | NetworkEventFilter;

export interface EventStreamOptions {
  readonly categories?: readonly EventCategory[];
  readonly since?: Date;
  readonly fromCursor?: string;
  readonly until?: Date;
  readonly follow?: boolean;
}

export interface SandboxEvent {
  readonly timestampMs: number;
  readonly sandbox: string;
  readonly category: EventCategory;
  readonly kind: NetworkEventKind;
  readonly outcome: NetworkEventOutcome;
  readonly direction: NetworkEventDirection;
  readonly cursor: string;
  readonly details: Readonly<Record<string, unknown>>;
}

export interface SandboxConfig {
  readonly name: string;
  readonly image?: string;
  readonly imageConfig?: BuiltImageConfig;
  readonly rootDisk?: BuiltRootDiskConfig;
  readonly runtime: SandboxRuntimeName;
  readonly cpus: number;
  readonly maxCpus?: number;
  readonly memoryMib: number;
  readonly maxMemoryMib?: number;
  readonly memory64?: boolean;
  readonly hostname: string;
  readonly workdir?: string;
  readonly shell: string;
  readonly user?: string;
  readonly env: Readonly<Record<string, string>>;
  readonly labels: Readonly<Record<string, string>>;
  readonly rlimits: readonly ExecRlimit[];
  readonly entrypoint?: readonly string[];
  readonly cmd?: readonly string[];
  readonly init?: BuiltInitConfig;
  readonly scripts: Readonly<Record<string, string>>;
  readonly patches: readonly BuiltPatch[];
  readonly volumes: readonly VolumeMount[];
  readonly network: NetworkConfig;
  readonly registry?: BuiltRegistryConfig;
  readonly pullPolicy?: PullPolicy;
  readonly security: SecurityProfile;
  readonly logLevel?: LogLevel;
  readonly quietLogs: boolean;
  readonly ephemeral: boolean;
  readonly metricsSampleIntervalMs?: number | null;
  readonly replace: boolean;
  readonly replaceTimeoutMs?: number;
  readonly maxDurationSeconds?: number;
  readonly idleTimeoutSeconds?: number;
  readonly recordEvents?: readonly EventRecordingSelector[];
}

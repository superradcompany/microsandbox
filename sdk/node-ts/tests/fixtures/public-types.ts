// Compiled by npm run typecheck. Exercise the same fluent types consumers import.
import { NetworkBuilder, Sandbox, Volume, type JobOutputSource, type LogLevel, type PullPolicy, type ViolationAction, type VolumeKind } from "../../src/index.js";

export async function publicTypes(filters: JobOutputSource[]) {
  const volume = await Volume.get("cache");
  const kind: VolumeKind = (await volume.info()).kind;
  const builder = Sandbox.builder("task")
    .imageWith(image => image.oci("alpine"))
    .pullPolicy("if-missing")
    .logLevel("info")
    .registry(registry => registry.caCertsPath("ca.pem"))
    .network(network => network.maxTcpConnections(64));
  // @ts-expect-error Unsupported policies must be caught before creation.
  builder.pullPolicy("if-mising");
  // @ts-expect-error The callback receives a network builder.
  builder.network(network => network.nonexistentMethod());
  const sandbox = await builder.create();
  await sandbox.exec("echo", new Set(["hello"]));
  await sandbox.attach("echo", ["hello"] as const);
  // @ts-expect-error A string is a single argument, not an argv list.
  await sandbox.execStream("echo", "hello");
  const config = await sandbox.config();
  const level: LogLevel | null = config.spec.runtime.logLevel;
  if (level) builder.logLevel(level);
  if (config.kind === "local") {
    const policy: PullPolicy = config.spec.pullPolicy;
    builder.pullPolicy(policy);
  }
  const job = await sandbox.getJob("id");
  await job.logs({ sources: filters });
  // @ts-expect-error Replay gaps are events, not output sources.
  await job.logs({ sources: ["gap"] });
  return kind;
}

export function builtNetworkConfig() {
  const network = new NetworkBuilder()
    .trustHostCAs(true)
    .secretEnvSimple("API_KEY", "value", "api.example.com")
    .secretViolationAction("block-and-terminate")
    .tls(tls => tls.blockQuic(false).interceptCaCert("ca.pem").interceptCaKey("ca.key"))
    .build();
  const trustHostCas: boolean = network.trustHostCas;
  const violationAction: ViolationAction = network.secrets.violationAction;
  const host = network.secrets.secrets[0]?.allowedHosts[0];
  const exactHost: string | undefined = typeof host === "object" && "exact" in host ? host.exact : undefined;
  const blockQuic: boolean | undefined = network.tls?.blockQuicOnIntercept;
  const caPath: string | null | undefined = network.tls?.interceptCa.certPath;
  // @ts-expect-error
  void network.trustHostCAs;
  // @ts-expect-error
  void network.secretViolationAction;
  // @ts-expect-error
  void network.tls?.blockQuic;
  return { trustHostCas, violationAction, exactHost, blockQuic, caPath };
}

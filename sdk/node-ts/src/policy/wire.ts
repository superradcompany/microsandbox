import { napi } from "../internal/napi.js";

// The TS-side `NetworkPolicy` object uses camelCase struct keys
// (`defaultEgress`, `defaultIngress`); the Rust struct expects
// snake_case. The TS-side `Destination` factory produces an
// *internally* tagged shape (`{kind: "group", group: "public"}`)
// while the Rust `Destination` enum is *externally* tagged
// (`{group: "public"}` or just `"any"`). Convert both before
// serializing.
const camelToSnake = (k: string): string =>
  k.replace(/[A-Z]/g, (c) => "_" + c.toLowerCase());
// The Rust enums are `serde(rename_all = "snake_case")`, while TS uses kebab-case.
const kebabToSnake = (s: string): string => s.replace(/-/g, "_");
// Detect a TS-side Destination object (carries `kind` discriminator
// produced by `Destination.any/cidr/domain/domainSuffix/group`) and
// rewrite it to the Rust externally-tagged form.
const isDestination = (v: unknown): v is { kind: string } & Record<string, unknown> => {
  if (!v || typeof v !== "object" || Array.isArray(v)) return false;
  const obj = v as Record<string, unknown>;
  if (typeof obj.kind !== "string") return false;
  return ["any", "cidr", "domain", "domainSuffix", "group"].includes(obj.kind);
};
const remapDestination = (
  v: { kind: string } & Record<string, unknown>,
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  deep: (x: any) => any,
): unknown => {
  const tag = camelToSnake(v.kind);
  if (v.kind === "any") return tag; // unit variant -> bare string
  // The data field name in the TS factory varies by variant: cidr →
  // `cidr`, domain → `domain`, domainSuffix → `suffix`, group → `group`.
  // Map each to its Rust externally-tagged data slot.
  const dataField = v.kind === "domainSuffix" ? "suffix" : v.kind;
  // Only `group` carries an enum string ("link-local" -> "link_local").
  // The other strings must be preserved as-is.
  const value =
    v.kind === "group" && typeof v.group === "string"
      ? kebabToSnake(v.group)
      : deep(v[dataField]);
  return { [tag]: value };
};

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const remapKeys = (v: any): any => {
  if (Array.isArray(v)) return v.map(remapKeys);
  if (isDestination(v)) return remapDestination(v, remapKeys);
  if (v && typeof v === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(v)) out[camelToSnake(k)] = remapKeys(val);
    return out;
  }
  return v;
};

/** Serialize the same public policy forms accepted by sandbox creation. */
export function policyToWire(policy: unknown): unknown {
  return remapKeys(policy instanceof napi.NetworkPolicyBuilder ? policy.build() : policy);
}

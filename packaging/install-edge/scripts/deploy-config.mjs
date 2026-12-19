// Build an isolated Wrangler deploy config from wrangler.toml + CI env vars.
// Keeps local wrangler.toml free of production KV IDs, crons, and custom domains.
import { readFile, writeFile } from "node:fs/promises";
import { parse } from "smol-toml";

const base = parse(await readFile("wrangler.toml", "utf8"));
const kvId = process.env.INSTALL_KV_NAMESPACE_ID?.trim();
if (!kvId || kvId === "00000000000000000000000000000000") {
  throw new Error("INSTALL_KV_NAMESPACE_ID is required for deployment");
}

const config = {
  ...base,
  name: process.env.INSTALL_WORKER_NAME?.trim() || base.name,
  kv_namespaces: [{ binding: "INSTALL_CACHE", id: kvId }],
  triggers: {
    crons: [process.env.INSTALL_CRON?.trim() || "*/15 * * * *"],
  },
};

const customDomain = process.env.INSTALL_CUSTOM_DOMAIN?.trim();
if (customDomain) {
  config.routes = [{ pattern: customDomain, custom_domain: true }];
}

await writeFile("wrangler.deploy.json", JSON.stringify(config, null, 2) + "\n");
console.log(
  `Prepared wrangler.deploy.json for ${config.name}` +
    (customDomain ? ` (domain: ${customDomain})` : ""),
);

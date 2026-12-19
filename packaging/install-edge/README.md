# `install.microsandbox.dev` Edge Worker

Public Cloudflare Worker serving `https://install.microsandbox.dev` (`scripts/install.sh` at `/` and `/install.sh`, and `scripts/install.ps1` at `/install.ps1`).

## How It Works

1. **Integrity-verified mirror:** Every 15 minutes (and on cache miss), the Worker queries `https://api.github.com/repos/superradcompany/microsandbox/releases/latest`, fetches the release asset, requires HTTP `200`, and verifies exact byte length + SHA-256 digest before updating Cloudflare KV (`INSTALL_CACHE`).
2. **Fast, resilient delivery:** Responses are served from Cloudflare Edge Cache (`max-age=300, stale-while-revalidate=86400`) backed by KV, so `curl -fsSL https://install.microsandbox.dev | sh` stays fast and unaffected by GitHub Releases hiccups.
3. **Privacy-preserving aggregate metrics:** Each request emits a single anonymous data point to Cloudflare Workers Analytics Engine (`msb_install_edge`) containing only 5 bounded enums:
   - `script` (`sh` | `ps1`)
   - `client` (`curl` | `wget` | `powershell` | `probe` | `browser` | `other`)
   - `cache` (`edge` | `kv` | `origin` | `stale` | `miss`)
   - `status` (`200` | `503`)
   - `method` (`GET` | `HEAD`)

   **No IP addresses, raw User-Agent strings, headers, or other PII are logged or stored.**

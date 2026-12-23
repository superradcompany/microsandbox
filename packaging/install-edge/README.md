# `install.microsandbox.dev` Edge Worker

Public Cloudflare Worker serving `https://install.microsandbox.dev`:

- `/` and `/install.sh` → `scripts/install.sh`
- `/windows` and `/install.ps1` → `scripts/install.ps1`
- `/healthz` → `200 ok`

Both installer scripts are bundled directly into the Worker at deploy time — no KV namespace, no runtime GitHub API calls, and no cron jobs.

## Privacy-Preserving Telemetry

Each request writes a single anonymous data point to Cloudflare Workers Analytics Engine (`msb_install_edge`) with 5 bounded values:

- `script` (`sh` | `ps1`)
- `client` (`curl` | `wget` | `powershell` | `probe` | `browser` | `other`)
- `source` (`bundled`)
- `status` (`200`)
- `method` (`GET` | `HEAD`)

No IP addresses, raw User-Agent strings, headers, or other PII are logged or stored.

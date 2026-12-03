# Don't Leak

Local-first PII redaction, secret redaction, linear-time custom regex (RE2), and blocked-words management exposed through an MCP Server, a bilingual (ID/EN) Web Dashboard, and a CLI.

All components share one `@dont-leak/core` protection engine. Raw sensitive values are never written to SQLite audit logs.

## Quick Start (`npx`)

Requirements: Node.js `>= 22.13`.

```bash
# 1. Interactive setup wizard (detectors, policy preset, fail-mode, admin password)
npx -y dont-leak-mcp setup

# 2. System, RE2, config, and SQLite WAL health check
npx -y dont-leak-mcp doctor

# 3. Open the local Web Dashboard on http://localhost:3000
npx -y dont-leak-mcp dashboard
```

### Connect an MCP Client (Claude Desktop, Cursor, Antigravity)

```json
{
  "mcpServers": {
    "dont-leak": {
      "command": "npx",
      "args": ["-y", "dont-leak-mcp"]
    }
  }
}
```

Pass `"--allow-admin"` in `args` only if you explicitly want the AI client to add or remove custom regex rules and blocked words.

## Architecture

- **`packages/core`**: Shared detection, deterministic overlap resolution, output validation, RE2-WASM custom rule compiler, and accuracy/throughput benchmark corpus.
- **`packages/storage`**: Atomic YAML config loader/writer, `scrypt` admin password store, config snapshot backup/rollback, and WAL-mode SQLite metadata audit (`node:sqlite`).
- **`apps/mcp-server`**: Standalone npm package (`dont-leak-mcp`) exposing MCP tools, read-only metadata resources, prompts, CLI subcommands, and bundled Dashboard assets.
- **`apps/dashboard`**: Local Hono HTTP API + React/Vite/Tailwind/shadcn Web Dashboard, bound to `127.0.0.1` by default with `scrypt` password auth, `HttpOnly` session cookies, and CSRF tokens.
- **`apps/cli`**: Interactive `@clack/prompts` wizard, `doctor` diagnostics, and `backup` / `restore` commands.

## Docker Compose Deployment

```bash
git clone https://github.com/ItsAxware/DontLeak.git
cd DontLeak
docker compose up -d --build
```

Prebuilt container image target: `ghcr.io/itsaxware/dontleak:latest`.

- Dashboard listens on `http://127.0.0.1:3000` on the host.
- Persistent config, backups, and SQLite metadata live in the `privacy-data` volume (`/data`).
- To connect a host AI client over MCP stdio using the same container config and audit database:

```json
{
  "mcpServers": {
    "dont-leak": {
      "command": "docker",
      "args": ["exec", "-i", "dont-leak", "node", "/app/apps/mcp-server/dist/server.js"]
    }
  }
}
```

## Linux `systemd` Deployment

```bash
git clone https://github.com/ItsAxware/DontLeak.git
cd DontLeak
pnpm install --frozen-lockfile
pnpm -r build
sudo ./deployment/scripts/install.sh --from-dir .
```

- Runs under dedicated system user `dont-leak` with `NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectSystem=strict`, and `ProtectHome=true`.
- Config lives in `/etc/dont-leak/config.yaml` and SQLite/backups in `/var/lib/dont-leak`.
- Upgrade with automatic pre-update snapshot: `sudo ./deployment/scripts/update.sh --from-dir .`
- Uninstall while preserving config and audit data: `sudo ./deployment/scripts/uninstall.sh`

## Configuration Format (`config.yaml`)

```yaml
policy:
  name: default
  failMode: closed
  maxInputBytes: 1000000
  enabled:
    pii: true
    secret: true
    custom_regex: true
    blocked_words: true
  actions:
    pii: redact
    secret: redact
    custom_regex: redact
    blocked_words: block

rules:
  - id: employee-id
    label: EMPLOYEE_ID
    pattern: \bEMP-[0-9]{6}\b
    case_insensitive: false
    severity: medium
    action: redact
    enabled: true

blocked_words:
  - value: project phoenix
    group: internal_project
    match: phrase
    action: block
```

## Measured Benchmark (`pnpm benchmark`)

Evaluated locally on Node.js `v26.14.0` (Windows x64) across the 36-case structured positive + lookalike negative test corpus (`packages/core/src/benchmark.ts`) and a `1.00 MB` (`1,049,616` bytes) mixed sanitization + output-validation payload:

| Metric | Measured Value |
|---|---|
| Structured corpus cases | `36` (`24` positive spans, `12` hard-negative lookalikes) |
| Precision (corpus) | `1.0000` (`TP = 24`, `FP = 0`) |
| Recall (corpus) | `1.0000` (`FN = 0`) |
| False-positive rate (lookalike negatives) | `0.0000` (`TN = 12`) |
| `1 MB` sanitize + output validation time | `610.11 ms` (`1.64 MB/s`) |
| Heap delta during `1 MB` pass | `6.13 MB` |

Re-run anytime on your hardware with `pnpm benchmark`.

## Limitations & Security Scope

- Structured PII rules validate format and checksums (Email, Indonesian phone numbers, NIK Kemendagri province/date, NPWP, Luhn payment cards, IPv4, US SSN). Unstructured free-text person names and street addresses are intentionally excluded from regex-only V1.0 rules to avoid false sense of security.
- Fail-closed guarantees apply to content routed through `dont-leak` tools or APIs; manual MCP integration cannot intercept an AI client if the client chooses not to call the tool.
- For network-exposed Dashboard deployments, keep Don't Leak behind a TLS reverse proxy and list the external `host:port` in `DASHBOARD_ALLOWED_HOSTS`.

Indonesian technical specification: see `docs/masterplan.md` and `DESIGN.md`.

## License

MIT

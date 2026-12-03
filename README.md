<p align="center">
  <picture>
    <img src="assets/dontleak-banner.png" alt="dontleak" width="100%" />
  </picture>
</p>

<div align="center">

# Your Data. Your Control.

[![NPM Version](https://img.shields.io/npm/v/dont-leak-mcp)](https://www.npmjs.com/package/dont-leak-mcp)
[![Node.js](https://img.shields.io/badge/Node.js-20.12%2B-339933?style=flat-square&logo=nodedotjs&logoColor=white)](package.json)
[![MIT license](https://img.shields.io/badge/license-MIT-f4c430?style=flat-square)](LICENSE)

</div>

## Quick Start (`npx`)

Requirements: Node.js `>= 22.13`.

```bash
# 1. Interactive setup wizard (detectors, policy preset, fail-mode, admin password)
npx -y dont-leak-mcp setup

# 2. System, RE2, config, and SQLite WAL health check
npx -y dont-leak-mcp doctor

# 3. Open the local Web Dashboard on http://localhost:3000
npx -y dont-leak-mcp dashboard

# 4. Upgrade package, clean stale npx cache, and refresh all installed agent hooks/plugins
npx -y dont-leak-mcp@latest update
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

Pass `"--allow-admin"` in `args` only if you explicitly want the AI client to add, update, or remove custom regex rules, blocked words, and allowlist exclusions.

### Automatic Interception (Zero Manual Tool Calls)

Because standard MCP servers are passive tools, Don't Leak also provides three local interception layers so every new session filters automatically before raw secrets reach the model:

1. **Agent Lifecycle Hooks & Plugins (10 AI Agents Supported)**:
   ```bash
   # Auto-detect installed agents in the current workspace, or target specific / all agents:
   npx -y dont-leak-mcp setup-hooks --target opencode,omp,antigravity,claude,cursor --strict-prompt
   npx -y dont-leak-mcp setup-hooks --target all --global
   npx -y dont-leak-mcp setup-hooks --list
   ```
   Supported targets:
   - **`opencode`**: `.opencode/plugins/dont-leak.js` / `~/.opencode/plugins/dont-leak.js` (OpenCode v2 `{ id, setup(ctx) }` plugin hooking `ctx.session.hook("prompt")` to sanitize prompts in-place and `ctx.tool.hook("execute.before")` to block `.env`/secret calls)
   - **`omp`** *(alias `pi`)*: `.omp/extensions/dont-leak.js` + `.omp/settings.json` (transforms/sanitizes `input` prompts and blocks sensitive `tool_call` runs in Oh My Pi / Pi coding agent)
   - **`antigravity`**: `.agents/hooks.json` (`PreInvocation` + `PreToolUse`)
   - **`claude`**: `.claude/settings.json` (`UserPromptSubmit` + `PreToolUse`)
   - **`cursor`**: `.cursor/hooks.json` (`beforeSubmitPrompt` + `beforeReadFile` + `beforeShellExecution`)
   - **`gemini`**: `.gemini/settings.json` (`BeforeAgent` + `BeforeTool`)
   - **`windsurf`**: `.windsurf/hooks.json` (`pre_user_prompt` + `pre_read_code` + `pre_run_command`, exit-code `2` block)
   - **`cline`**: `.clinerules/hooks/UserPromptSubmit` & `PreToolUse` (global: `~/Documents/Cline/Rules/Hooks/*`)
   - **`copilot`**: `.github/hooks/dont-leak.json` (`userPromptSubmitted` + `preToolUse`)
   - **`codex`**: `.codex/hooks.json` (`UserPromptSubmit` + `PreToolUse`, exit-code `2` block)

   Whenever a new Don't Leak release updates hook or plugin schemas, run one command to upgrade and regenerate all installed global and workspace hooks automatically:
   ```bash
   npx -y dont-leak-mcp@latest update
   # or inspect status without modifying files:
   npx -y dont-leak-mcp update --check
   ```
2. **Safe Local File Reader (`read_sanitized_file`)**:
   MCP tool that reads `.env`, logs, and configs in-process and returns only sanitized text to the AI client.
3. **Local LLM HTTP Proxy (`dont-leak-mcp proxy`)**:
   ```bash
   npx -y dont-leak-mcp proxy --port 8787
   # Route SDKs/apps through:
   # OPENAI_BASE_URL=http://127.0.0.1:8787/openai/v1
   # ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic
   ```

### Human-Only Encrypted Token Vault (Optional)

Enable reversible `<LABEL_VXXXXXX>` tokens encrypted locally with hybrid `RSA-OAEP-256` + ephemeral `AES-256-GCM` (`vault.db`). Headless MCP, Hooks, and Proxy seal tokens using only the public key; restoring original values (`detokenize`) always requires the human admin password via CLI or Dashboard and is never exposed to AI Agents:

```bash
npx -y dont-leak-mcp vault init
npx -y dont-leak-mcp detokenize ./ai-response.txt
```

## Architecture

- **`packages/core`**: Shared detection, contextual Shannon entropy, deterministic overlap resolution, output validation, and RE2-WASM custom rule compiler.
- **`packages/storage`**: Atomic YAML config loader/writer, `scrypt` admin password store, hybrid `RSA-OAEP` + `AES-256-GCM` token vault, config snapshot backup/rollback, and WAL-mode SQLite metadata audit (`node:sqlite`).
- **`apps/mcp-server`**: Standalone npm package (`dont-leak-mcp`) exposing MCP tools, read-only metadata resources, prompts, CLI subcommands, and bundled Dashboard assets.
- **`apps/dashboard`**: Local Hono HTTP API + React/Vite/Tailwind/shadcn Web Dashboard, bound to `127.0.0.1` by default with `scrypt` password auth, `HttpOnly` session cookies, and CSRF tokens.
- **`apps/cli`**: Interactive `@clack/prompts` wizard, `update` hook/cache upgrader, 10-agent lifecycle hooks, local HTTP reverse proxy, `doctor` diagnostics, and `backup` / `restore` commands.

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
  entropyDetection: true
  reversibleTokenization: false
  countryProfiles:
    - id
    - us
    - eu
    - intl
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
    replacement: "[EMPLOYEE_ID]"
    enabled: true

blocked_words:
  - value: project phoenix
    group: internal_project
    match: phrase
    action: block

allowlist:
  - value: "@example.com"
    kind: literal
    description: Internal synthetic domain
```

Note: `allowlist` entries (`literal`, `@domain` suffix, or `regex` RE2) skip `warn`, `mask`, and `redact` findings, while rules or words with `action: block` always override the allowlist.

## Measured Performance

Evaluated on Node.js `>= 22.13` (x64) across 46 positive + hard-negative lookalike cases (including contextual Shannon entropy) and a `1.00 MB` mixed sanitization + output-validation payload:

| Metric | Measured Value |
|---|---|
| Precision | `1.0000` (`FP = 0`) |
| Recall | `1.0000` (`FN = 0`) |
| False-positive rate (lookalike negatives) | `0.0000` |
| `1 MB` sanitize + output validation throughput | `~3.21 MB/s` (`~312 ms`) |
| Heap delta during `1 MB` pass | `~6.88 MB` |

## Limitations & Security Scope

- Structured PII rules validate format and checksums across active country profiles (`id`, `us`, `eu`, `intl`: Email, Indonesian/US/E.164 phone numbers, NIK Kemendagri province/date, NPWP, Luhn payment cards, ISO 13616 MOD-97 IBAN, IPv4/IPv6, US SSN). Unstructured free-text person names and street addresses are intentionally excluded from regex-only rules to avoid a false sense of security.
- Fail-closed guarantees apply to content routed through `dont-leak` tools, hooks, or proxy APIs; manual MCP integration alone cannot intercept an AI client if the client chooses not to call the tool.
- For network-exposed Dashboard deployments, keep Don't Leak behind a TLS reverse proxy and list the external `host:port` in `DASHBOARD_ALLOWED_HOSTS`.

## License

MIT

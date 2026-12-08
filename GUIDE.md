# The Don't Leak guide

Don't Leak is a local-first privacy filter for the AI coding agents and LLM clients you already use. It detects, redacts, masks, or blocks personal data (PII), secrets, custom RE2 regex rules, and blocked words before they leave your machine.

Use this guide to pick an installation route, wire up automatic interception for your agent, tune your `config.yaml` policy, or troubleshoot an installation. New to Don't Leak? Start with [What is Don't Leak?](#what-is-dont-leak). Ready to set it up? Jump to [Choose an installation route](#choose-an-installation-route).

## Table of Contents

- [About Don't Leak](#what-is-dont-leak)
  - [Why MCP alone is not enough](#why-mcp-alone-is-not-enough)
  - [How the four layers fit together](#how-the-four-layers-fit-together)
- [Install, update, and remove](#install-update-and-remove)
  - [Choose an installation route](#choose-an-installation-route)
  - [Before you start](#before-you-start)
  - [The setup wizard](#the-setup-wizard)
  - [MCP Server](#mcp-server)
  - [Automatic agent hooks and plugins](#automatic-agent-hooks-and-plugins)
    - [OpenCode v2](#opencode-v2)
    - [OMP (Oh My Pi) and Pi](#omp-oh-my-pi-and-pi)
    - [Antigravity](#antigravity)
    - [Claude Code](#claude-code)
    - [Cursor](#cursor)
    - [Gemini CLI](#gemini-cli)
    - [Windsurf Cascade](#windsurf-cascade)
    - [Cline](#cline)
    - [GitHub Copilot](#github-copilot)
    - [OpenAI Codex CLI](#openai-codex-cli)
  - [Local LLM HTTP proxy](#local-llm-http-proxy)
  - [Docker Compose](#docker-compose)
  - [Linux systemd service](#linux-systemd-service)
- [Detectors, policies, and Vault](#detectors-policies-and-vault)
  - [Country profiles and built-in detectors](#country-profiles-and-built-in-detectors)
  - [Policy actions and fail modes](#policy-actions-and-fail-modes)
  - [Custom RE2 regex rules](#custom-re2-regex-rules)
  - [Blocked words and allowlist exclusions](#blocked-words-and-allowlist-exclusions)
  - [Human-only Encrypted Token Vault](#human-only-encrypted-token-vault)
  - [Backup and restore](#backup-and-restore)
- [Reference](#reference)
  - [CLI command cheat sheet](#cli-command-cheat-sheet)
  - [Which version do I have?](#which-version-do-i-have)
  - [Where Don't Leak stores files](#where-dont-leak-stores-files)
  - [Where each agent reads hooks from](#where-each-agent-reads-hooks-from)
  - [What Don't Leak does not do](#what-dont-leak-does-not-do)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)

---

## What is Don't Leak?

One shared `@dont-leak/core` protection engine packaged with four interfaces:

- **Core engine (`@dont-leak/core`):** Runs PII checksum validators, secret & contextual Shannon entropy detectors, linear-time `re2-wasm` custom rules, and NFKC-normalized blocked words. Resolves overlapping matches deterministically and validates sanitized output before returning it.
- **MCP Server (`dont-leak-mcp`):** Exposes 11 local tools (`sanitize_content`, `redact_content`, `scan_content`, `read_sanitized_file` with JSON/JSONL/YAML/TOML/.env/CSV structure preservation and `.pdf`/`.docx`/`.xlsx`/`.pptx` extraction, `list_detection_rules`, `list_policies`, `get_sanitization_report`, `test_regex_rule`, plus 3 opt-in `--allow-admin` management tools) over `stdio`.
- **Automatic Interception (`setup-hooks`, `scan`, & `proxy`):** Enforces protection on every new agent session and blocks accidental credential commits via `.git/hooks/pre-commit` without waiting for the AI to call an MCP tool.
- **Bilingual Web Dashboard (`ID` / `EN`) & CLI:** Lets you test rules in the Playground, manage policies and snapshots, restore tokens from the Encrypted Token Vault, and view metadata-only SQLite WAL audit charts.

Raw sensitive strings are never written to `audit.db`. Only rule labels, counts, timestamps, and action statuses are recorded.

### Why MCP alone is not enough

Model Context Protocol (MCP) tools are passive by design: an AI assistant only invokes an MCP tool when the model decides to call it. If you paste an API key directly into chat or ask an agent to inspect `.env`, a standalone MCP server cannot intercept that turn unless paired with an active gate.

Don't Leak solves this by combining **active interception** with **MCP**:
1. **Lifecycle hooks / plugins** inspect user prompts, `@file` mentions, file attachments, and `read_file` / shell read calls before execution.
2. When a local text file, config, or `.pdf`/`.docx`/`.xlsx`/`.pptx` document contains PII or secrets, Don't Leak stages a structure-preserving sanitized copy inside `<workspace>/.dont-leak-cache/` (self-ignored by Git) and transparently redirects the agent (`overwrite` / `updatedInput` / plugin rewrite / auto-read directive) without asking the user first, or via **`read_sanitized_file`**.
3. For custom SDKs or apps without hooks, the **local HTTP proxy** rewrites JSON request payloads in transit before forwarding to OpenAI, Anthropic, or Gemini.

### How the four layers fit together

```text
User Prompt / Local .env
        │
        ▼
┌──────────────────────────────────────────────────────────┐
│ 1. Agent Hook / Plugin  OR  2. Local LLM HTTP Proxy      │
│    (rewrites prompt in-place, blocks raw .env/key reads) │
└──────────────────────────┬───────────────────────────────┘
                           │  If agent needs a sensitive config file:
                           ▼
┌──────────────────────────────────────────────────────────┐
│ 3. MCP Tool: read_sanitized_file / sanitize_text         │
│    (sanitizes locally via @dont-leak/core + RE2-WASM)    │
└──────────────────────────┬───────────────────────────────┘
                           │
                           ▼
┌──────────────────────────────────────────────────────────┐
│ 4. Web Dashboard & CLI (127.0.0.1)                       │
│    Policy, Rules, Snapshots, Metadata Audit, Token Vault │
└──────────────────────────────────────────────────────────┘
```

---

## Install, update, and remove

### Choose an installation route

| If you want to... | Choose |
|---|---|
| Set up your policy, Dashboard password, and project hooks interactively | [The setup wizard](#the-setup-wizard) |
| Filter every prompt and `.env` read automatically in your coding agent | [Automatic agent hooks and plugins](#automatic-agent-hooks-and-plugins) |
| Give Claude Desktop, Cursor, Antigravity, or OpenCode local sanitization tools | [MCP Server](#mcp-server) |
| Filter OpenAI, Anthropic, or Gemini API calls from any SDK or chat app | [Local LLM HTTP proxy](#local-llm-http-proxy) |
| Run Don't Leak 24/7 in a container or on a Linux server | [Docker Compose](#docker-compose) or [Linux systemd](#linux-systemd-service) |

Most users combine **The setup wizard** + **MCP Server** + **Automatic agent hooks** so both active interception and `read_sanitized_file` are available together.

### Before you start

All `npx` routes require **Node.js `22.13` or newer** (Don't Leak uses Node's built-in `node:sqlite` in WAL mode with zero native C++ compilation).

Check your Node version in PowerShell, WSL, macOS Terminal, or Linux shell:

```bash
node -v
```

If it prints `v22.13.0` or higher (for example `v22.14.0` or `v24.x`), you are ready. Otherwise, install the current LTS from [nodejs.org](https://nodejs.org) and reopen your terminal.

---

### The setup wizard

#### Install

Run the interactive wizard from your terminal:

```bash
npx -y dont-leak-mcp setup
```

Use arrow keys, `Space` to toggle selections, and `Enter` to confirm:
1. **Detector categories:** PII, Secrets, Custom Regex (RE2), Blocked Words.
2. **Country profiles:** Indonesia (`id`), United States (`us`), European Union (`eu`), International (`intl`).
3. **Policy preset:** `Default` (redact PII & Secrets, block Blocked Words), `Strict` (block Secrets, Custom Regex & Blocked Words), or `Development` (mask PII, redact Secrets, warn Blocked Words).
4. **Failure mode:** `Fail-closed` (recommended: withhold output on validation error) or `Fail-open`.
5. **Dashboard password:** Optional `scrypt` admin password (minimum 8 characters).
6. **Project hooks:** Optionally install automatic hooks in the current folder right away.

For non-interactive scripts or CI, pass `--yes` to initialize safe defaults while preserving any existing custom rules and allowlist entries:

```bash
npx -y dont-leak-mcp setup --yes
npx -y dont-leak-mcp doctor
```

#### Update

Run one command to check npm for the newest release, update any global install, clean older `_npx` cached versions, and regenerate all installed hooks/plugins across your home folder and current workspace:

```bash
npx -y dont-leak-mcp@latest update
```

Use `--check` to preview version status and detected hooks without modifying files, or `--hooks-only` to regenerate hooks offline using your current binary.

#### Remove

1. Delete any hook entries you installed (see the **Remove** subsection under your agent below).
2. Delete your local Don't Leak data folder if you no longer want your config, backups, vault, or audit database (paths listed in [Where Don't Leak stores files](#where-dont-leak-stores-files)).
3. If you installed globally via `npm install -g dont-leak-mcp`, run `npm uninstall -g dont-leak-mcp`.

---

### MCP Server

#### Install

Add `dont-leak` to your MCP client configuration file:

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

Optional environment variables and flags:
- Add `"--allow-admin"` to `args` if you want the AI client to manage custom rules and blocked words on your behalf.
- Set `"env": { "DONT_LEAK_CONFIG": "/custom/path/config.yaml" }` only if you want to override the default OS config path.

Restart your MCP client or reload MCP servers so the 9 tools appear.

#### Update

Run `npx -y dont-leak-mcp@latest update` to clear older `_npx` cached slots, then restart your MCP client session.

#### Remove

Remove the `"dont-leak"` block from your client's `mcpServers` JSON file and restart the client.

---

### Automatic agent hooks and plugins

`setup-hooks` supports **10 AI coding agents** at both **project scope** (current directory) and **global scope** (`--global`, under your home folder):

```bash
# List all 10 supported targets and their exact paths:
npx -y dont-leak-mcp setup-hooks --list

# Auto-detect agent folders present on your machine/project:
npx -y dont-leak-mcp setup-hooks

# Install for specific agents (comma-separated):
npx -y dont-leak-mcp setup-hooks --target opencode,omp,antigravity,claude,cursor --global
```

Add `--strict-prompt` if you want prompts that contain redactable PII (such as an email address) to be blocked outright on command-hook agents that cannot rewrite prompt text in-place. Raw secrets pasted into prompts, sensitive UI file attachments, and direct writes of secrets or `.env` modifications are blocked and reported proactively by default across all agents.

#### OpenCode v2

- **Install:**
  ```bash
  npx -y dont-leak-mcp setup-hooks --target opencode --global
  # Or omit --global to write .opencode/plugins/dont-leak.js in the current repo
  ```
  Generates an OpenCode v2 plugin (`{ id, setup(ctx) }`) that hooks `ctx.session.hook("prompt")` to rewrite PII/secrets in `event.prompt.text` before persistence and `ctx.tool.hook("execute.before")` to block `.env` and sensitive shell/file reads. Global (`dont-leak-global`) and workspace (`dont-leak`) plugin IDs are separated and deduplicated so both scopes can coexist without duplicate-ID conflicts.
- **Activate / Update:** Run `npx -y dont-leak-mcp@latest update` (which automatically restarts OpenCode's background service if running), or run `opencode reload` / `opencode service restart` inside your terminal.
- **Remove:** Delete `~/.opencode/plugins/dont-leak.js` (and `.opencode/plugins/dont-leak.js` if installed per-project), then run `opencode service restart`.

#### OMP (Oh My Pi) and Pi

- **Install:**
  ```bash
  npx -y dont-leak-mcp setup-hooks --target omp --global
  # --target pi is an alias for omp
  ```
  Writes the native `ExtensionAPI` module (`dont-leak.js`) into `~/.omp/agent/extensions/` (and `~/.pi/agent/extensions/` when `~/.pi` is present), plus hook entries in `settings.json`. Rewrites prompts in-place via `{ action: "transform" }` and shows an error notification via `ctx.ui.notify` when a blocked phrase stops a prompt.
- **Project trust note (Pi):** On project-level installs (`.pi/extensions/dont-leak.js`), Pi asks you to trust the project on first run (`/trust` saves your answer).
- **Update:** `npx -y dont-leak-mcp@latest update`
- **Remove:** Delete `dont-leak.js` from `~/.omp/agent/extensions/` (and `~/.pi/agent/extensions/`) and remove the `dont-leak-mcp` entries under `"hooks"` in `settings.json`.

#### Antigravity

- **Install:**
  ```bash
  npx -y dont-leak-mcp setup-hooks --target antigravity --global
  ```
  Writes `"dont-leak-guard"` (`PreInvocation` and `PreToolUse` for `read_file|view_file|view_file_outline|write_file|write_to_file|edit_file|replace_file_content|multi_replace_file_content|run_command|grep_search`) into `~/.gemini/config/hooks.json` (or `.agents/hooks.json` per workspace), preserving any other hooks in the file.
- **Update:** `npx -y dont-leak-mcp@latest update`
- **Remove:** Delete the `"dont-leak-guard"` key from `.agents/hooks.json` or `~/.gemini/config/hooks.json`.

#### Claude Code

- **Install:**
  ```bash
  npx -y dont-leak-mcp setup-hooks --target claude --global
  ```
  Merges `UserPromptSubmit` and `PreToolUse` (`Read|Write|Edit|MultiEdit|NotebookEdit|Bash|Grep`) command hooks into `~/.claude/settings.json` (or `.claude/settings.json`), keeping all existing Claude settings and non-Don't-Leak hooks intact.
- **Update:** `npx -y dont-leak-mcp@latest update`
- **Remove:** Remove the `dont-leak-mcp` hook objects from `"hooks"` in `settings.json` and start a new Claude Code session.

#### Cursor

- **Install:**
  ```bash
  npx -y dont-leak-mcp setup-hooks --target cursor --global
  ```
  Merges `beforeSubmitPrompt`, `beforeReadFile`, and `beforeShellExecution` into `~/.cursor/hooks.json` (or `.cursor/hooks.json`).
- **Update:** `npx -y dont-leak-mcp@latest update`
- **Remove:** Remove the `dont-leak-mcp` entries from `hooks.json`.

#### Gemini CLI

- **Install:**
  ```bash
  npx -y dont-leak-mcp setup-hooks --target gemini --global
  ```
  Merges `BeforeAgent` and `BeforeTool` (`read_file|read_many_files|write_file|replace|edit|run_shell_command|shell|grep_search`) into `~/.gemini/settings.json` (or `.gemini/settings.json`).
- **Update:** `npx -y dont-leak-mcp@latest update`
- **Remove:** Remove `dont-leak-prompt` and `dont-leak-tool` from `"hooks"` in `settings.json`.

#### Windsurf Cascade

- **Install:**
  ```bash
  npx -y dont-leak-mcp setup-hooks --target windsurf --global
  ```
  Merges `pre_user_prompt`, `pre_read_code`, and `pre_run_command` into `~/.codeium/windsurf/hooks.json` (or `.windsurf/hooks.json`). Exits with code `2` and displays the block reason in Cascade when triggered.
- **Update:** `npx -y dont-leak-mcp@latest update`
- **Remove:** Remove the `dont-leak-mcp` entries from `hooks.json`.

#### Cline

- **Install:**
  ```bash
  npx -y dont-leak-mcp setup-hooks --target cline --global
  ```
  Writes executable POSIX `sh` wrappers `UserPromptSubmit` and `PreToolUse` into `~/Documents/Cline/Rules/Hooks/` (global) or `.clinerules/hooks/` (workspace), embedding your Node binary path so VS Code GUI launches on macOS, Linux, and WSL always find `npx`.
- **Update:** `npx -y dont-leak-mcp@latest update`
- **Remove:** Delete `UserPromptSubmit` and `PreToolUse` from `.clinerules/hooks/` or `~/Documents/Cline/Rules/Hooks/`.

#### GitHub Copilot

- **Install:**
  ```bash
  npx -y dont-leak-mcp setup-hooks --target copilot
  # Add --global for ~/.copilot/hooks/dont-leak.json
  ```
  Writes `.github/hooks/dont-leak.json` (`userPromptSubmitted` and `preToolUse`), returning both top-level `permissionDecision` and `hookSpecificOutput` so VS Code Copilot Agent and Copilot CLI both enforce blocks.
- **Update:** `npx -y dont-leak-mcp@latest update`
- **Remove:** Delete `.github/hooks/dont-leak.json` or `~/.copilot/hooks/dont-leak.json`.

#### OpenAI Codex CLI

- **Install:**
  ```bash
  npx -y dont-leak-mcp setup-hooks --target codex --global
  ```
  Merges `UserPromptSubmit` and `PreToolUse` (`Bash|Read|read_file|Grep`) into `~/.codex/hooks.json` (or `.codex/hooks.json`). Note: project-scoped `.codex/hooks.json` files require project trust approval inside Codex (`/hooks`).
- **Update:** `npx -y dont-leak-mcp@latest update`
- **Remove:** Remove the `dont-leak-mcp` entries from `hooks.json`.

---

### Local LLM HTTP proxy

Run the reverse proxy when you want network-layer sanitization for SDKs (`openai`, `@anthropic-ai/sdk`), LangChain/LlamaIndex scripts, or desktop chat apps:

```bash
npx -y dont-leak-mcp proxy --port 8787 --host 127.0.0.1
```

Built-in upstream routes:
- `http://127.0.0.1:8787/openai/*` -> forwards to `https://api.openai.com/*`
- `http://127.0.0.1:8787/anthropic/*` -> forwards to `https://api.anthropic.com/*`
- `http://127.0.0.1:8787/gemini/*` -> forwards to `https://generativelanguage.googleapis.com/*`

For OpenRouter, Ollama, vLLM, or LiteLLM, pass `--upstream https://openrouter.ai/api`:

```bash
npx -y dont-leak-mcp proxy --port 8787 --upstream https://openrouter.ai/api
```

Check proxy health at `GET http://127.0.0.1:8787/health`. Stop the proxy anytime with `Ctrl+C`.

---

### Docker Compose

#### Install

```bash
git clone https://github.com/ItsAxware/DontLeak.git
cd DontLeak
docker compose up -d --build
```

Or pull the prebuilt image from GitHub Container Registry (`ghcr.io/itsaxware/dontleak:latest`).
- Open `http://127.0.0.1:3000` and check `docker logs dont-leak` on first boot to grab the one-time initialization code if no admin password has been set yet.
- Connect host MCP clients via `docker exec -i dont-leak node /app/apps/mcp-server/dist/server.js`.

#### Update

```bash
git pull origin main
docker compose up -d --build
```

Your `privacy-data` Docker volume (`/data`) preserves `config.yaml`, snapshots, Vault, and `privacy.db` across container rebuilds.

#### Remove

```bash
docker compose down
# Add -v only if you also want to delete the persistent privacy-data volume
```

---

### Linux systemd service

#### Install

```bash
git clone https://github.com/ItsAxware/DontLeak.git
cd DontLeak
pnpm install --frozen-lockfile
pnpm -r build
sudo ./deployment/scripts/install.sh --from-dir .
```

Check service health with `sudo systemctl status dont-leak`.

#### Update

Creates an automatic `pre-update` config snapshot before installing the new build and restarting the service:

```bash
git pull origin main
pnpm install --frozen-lockfile
pnpm -r build
sudo ./deployment/scripts/update.sh --from-dir .
```

#### Remove

Stops and removes the `systemd` unit and `/opt/dont-leak` binaries while leaving `/etc/dont-leak` and `/var/lib/dont-leak` intact:

```bash
sudo ./deployment/scripts/uninstall.sh
```

---

## Detectors, policies, and Vault

### Country profiles and built-in detectors

Toggle profiles in the Web Dashboard (**Policy** tab) or under `policy.countryProfiles` in `config.yaml`:

| Profile | Detectors active |
|---|---|
| `id` | Indonesian 16-digit NIK (Kemendagri province code + calendar date validation, including `+40` female day offset), 15-digit NPWP, `+62` / `08xx` mobile numbers |
| `us` | US Social Security Number (SSN area/group/serial rules, excluding `000`, `666`, `9xx`), NANP phone numbers |
| `eu` | IBAN bank account numbers across EU/SEPA countries with full ISO 13616 `MOD-97 == 1` checksum verification |
| `intl` | RFC-compliant Email, Visa/Mastercard/Amex/Discover cards (`Luhn` check), IPv4 & IPv6 addresses, E.164 international phones, plus all Secret & contextual Shannon entropy rules |

### Policy actions and fail modes

Each category (`pii`, `secret`, `custom_regex`, `blocked_words`) and each custom rule or blocked word supports four actions:

- `warn`: Leaves text unchanged, records the finding in audit metadata.
- `mask`: Partially obscures characters (for example `bu***@klien.co.id` or `41************11`).
- `redact`: Replaces with numbered deterministic placeholders (`<EMAIL_001>`, `<STRIPE_KEY_001>`), or custom `replacement` text on custom rules/words, or `<EMAIL_VXXXXXX>` when Vault is active.
- `block`: Rejects the entire input. If multiple findings overlap, higher-priority actions always win (`block > redact > mask > warn`).

Failure modes (`policy.failMode`):
- `closed` *(default)*: If an internal error occurs or post-sanitization validation detects a leaked `block`/`redact` span, output is withheld completely.
- `open`: Returns original text on engine error while logging the error status.

### Custom RE2 regex rules

Custom rules compile through `re2-wasm` so user patterns execute in guaranteed linear time (`O(n)`). Unsupported backtracking constructs (such as lookaheads `(?=...)` or backreferences `\1`) are rejected at validation time before saving.

Test a pattern safely from the Dashboard Playground or via MCP `test_regex`, and optionally set `replacement: "[INTERNAL_ID]"` when `action: redact`.

### Blocked words and allowlist exclusions

- **Blocked words** support three match modes: `whole_word` (word boundaries), `phrase` (collapsed whitespace-insensitive phrase), and `exact`.
- **Allowlist exclusions** accept:
  - `literal`: exact case-insensitive value, or `@domain.com` suffix to allow all emails under an approved test domain (such as `@example.com`).
  - `regex`: RE2 pattern matching synthetic fixtures you never want redacted.
- **Safety invariant:** Rules or blocked words configured with `action: block` **always override** the allowlist.

### Human-only Encrypted Token Vault

When you want reversible placeholders without exposing raw data to AI models:

1. Set a Dashboard admin password if you have not already:
   ```bash
   npx -y dont-leak-mcp set-password
   ```
2. Initialize the vault (generates an `RSA-OAEP-SHA256` 2048-bit keypair, wraps the private key with `scrypt` + `AES-256-GCM`, and enables `reversibleTokenization: true`):
   ```bash
   npx -y dont-leak-mcp vault init
   ```
3. Headless MCP, hooks, and the HTTP proxy seal redacted values into `vault.db` using only the public key, emitting `<EMAIL_V4F9A2C>` tokens. Rotating your Dashboard password automatically re-wraps the private key without losing existing tokens.
4. Restore original values manually via CLI or the Dashboard **MCP & Settings -> Token Vault** panel:
   ```bash
   npx -y dont-leak-mcp detokenize ./response.md
   # Check count or wipe all stored tokens:
   npx -y dont-leak-mcp vault status
   npx -y dont-leak-mcp vault purge
   ```

### Backup and restore

Every rule, word, policy, or allowlist mutation through MCP or the Dashboard creates an automatic timestamped YAML snapshot in `backups/`. You can also manage snapshots from the CLI:

```bash
npx -y dont-leak-mcp backup before-experiment
npx -y dont-leak-mcp backups
npx -y dont-leak-mcp restore <snapshot-name-or-file.yaml>
```

---

## Reference

### CLI command cheat sheet

| Command | Description |
|---|---|
| `dont-leak-mcp` | Start MCP Server over `stdio` (add `--allow-admin` for write tools) |
| `dont-leak-mcp setup [--yes]` | Interactive setup wizard (or non-interactive safe defaults) |
| `dont-leak-mcp scan [path...] [--staged] [--diff <ref>] [--json]` | Scan files, folders, `.pdf`/`.docx`/`.xlsx`/`.pptx` documents, or staged/diff Git changes (`--fail-on <any\|secret\|block>`, respects `.dontleakignore` & `dont-leak-ignore-line`) |
| `dont-leak-mcp sanitize <file> [-o <out>] [--format <fmt>]` | Extract and sanitize a local file or document directly to `stdout` or an output file |
| `dont-leak-mcp update [--check] [--hooks-only]` | Upgrade package, clean stale `_npx` cache, refresh installed hooks |
| `dont-leak-mcp dashboard` | Start local Web Dashboard & HTTP API (`DASHBOARD_PORT`, default `3000`) |
| `dont-leak-mcp setup-hooks [flags]` | Install hooks (`--target <agents\|git\|auto\|all>`, `--global`, `--strict-prompt`, `--list`) |
| `dont-leak-mcp hook [--format <agent>]` | Evaluate agent hook JSON from `stdin` |
| `dont-leak-mcp proxy [--port 8787]` | Start local LLM HTTP sanitizing proxy (`--host`, `--upstream`) |
| `dont-leak-mcp vault [status\|init\|purge]` | Manage local encrypted token vault |
| `dont-leak-mcp detokenize <text-or-file>` | Restore `<LABEL_VXXXXXX>` tokens (prompts for admin password) |
| `dont-leak-mcp set-password` | Set or update Dashboard admin password |
| `dont-leak-mcp backup [tag]` / `backups` / `restore` | Create, list, or restore `config.yaml` snapshots |
| `dont-leak-mcp doctor` | Check Node, `re2-wasm`, `config.yaml`, SQLite WAL, Vault, and backups |
| `dont-leak-mcp --version` | Print installed version |

### Which version do I have?

```bash
npx -y dont-leak-mcp --version
npx -y dont-leak-mcp update --check
```

`update --check` prints both your local version and the latest version published on npm, followed by every global and workspace hook file detected on your machine.

### Where Don't Leak stores files

By default, Don't Leak stores `config.yaml`, `auth.json`, `vault-keys.json`, `audit.db`, `vault.db`, and `backups/` in your OS user config directory:

| Operating system | Default directory |
|---|---|
| **Windows** | `%APPDATA%\dont-leak\` (for example `C:\Users\<you>\AppData\Roaming\dont-leak\`) |
| **macOS / Linux / WSL** | `$XDG_CONFIG_HOME/dont-leak/` or `~/.config/dont-leak/` |
| **Docker** | `/data/config/config.yaml` and `/data/privacy.db` |
| **Linux `systemd`** | `/etc/dont-leak/config.yaml` and `/var/lib/dont-leak/` |

Override environment variables (optional): `DONT_LEAK_CONFIG`, `CONFIG_DIR`, `DATA_DIR`, `DATABASE_PATH`. Note that `read_sanitized_file` always blocks AI agents from reading Don't Leak's own internal `auth.json`, `vault-keys.json`, `vault.db`, `config.yaml`, and `backups/` directory.

### Where each agent reads hooks from

| Agent (`--target`) | Project path | Global path (`--global`) |
|---|---|---|
| `opencode` | `.opencode/plugins/dont-leak.js` | `~/.opencode/plugins/dont-leak.js` |
| `omp` *(alias `pi`)* | `.omp/extensions/dont-leak.js` & `.omp/settings.json` (plus `.pi/extensions/` if `.pi` exists) | `~/.omp/agent/extensions/dont-leak.js` & `~/.omp/agent/settings.json` |
| `antigravity` | `.agents/hooks.json` | `~/.gemini/config/hooks.json` |
| `claude` | `.claude/settings.json` | `~/.claude/settings.json` |
| `cursor` | `.cursor/hooks.json` | `~/.cursor/hooks.json` |
| `gemini` | `.gemini/settings.json` | `~/.gemini/settings.json` |
| `windsurf` | `.windsurf/hooks.json` | `~/.codeium/windsurf/hooks.json` |
| `cline` | `.clinerules/hooks/UserPromptSubmit` & `PreToolUse` | `~/Documents/Cline/Rules/Hooks/UserPromptSubmit` & `PreToolUse` |
| `copilot` | `.github/hooks/dont-leak.json` | `~/.copilot/hooks/dont-leak.json` |
| `codex` | `.codex/hooks.json` | `~/.codex/hooks.json` |
| `git` | `.git/hooks/pre-commit` | *(repository-scoped only)* |

### What Don't Leak does not do

- **No regex-only claims for unstructured person names or street addresses.** Without a fixed pattern or local NER model, claiming full name/address detection via regex creates false confidence. Add known client names or project codenames to `blocked_words`.
- **No cloud calls or telemetry.** Every detector, RE2 rule, SQLite query, and Vault operation runs in-process on your machine.
- **No automatic TLS termination.** Dashboard binds to `127.0.0.1` by default; if you expose it on a private network, put Caddy, Nginx, or Traefik in front with HTTPS and list the external host in `DASHBOARD_ALLOWED_HOSTS`.

---

## Troubleshooting

**OpenCode shows a plugin error (`err_...`) after upgrading OpenCode or Don't Leak**
Run `npx -y dont-leak-mcp@latest update`. This removes any legacy `~/.config/opencode/plugins/dont-leak.js` file, writes the current OpenCode v2 `{ id, setup(ctx) }` plugin to `~/.opencode/plugins/dont-leak.js`, and restarts OpenCode's background service. If you have an open OpenCode TUI window, run `opencode reload`.

**Hooks still run an older version of `dont-leak-mcp`**
`npx` caches packages under `~/.npm/_npx` (or `%LOCALAPPDATA%\npm-cache\_npx` on Windows). Run `npx -y dont-leak-mcp@latest update` to purge older `dont-leak-mcp` cache slots automatically.

**All hooks suddenly block every prompt or command with `config/engine error`**
Because hooks are fail-closed, a hand-edited syntax error in `config.yaml` withholds execution rather than failing open. Run `npx -y dont-leak-mcp doctor` to see the exact validation message, or restore your last good snapshot with `npx -y dont-leak-mcp backups` and `npx -y dont-leak-mcp restore <snapshot-name>`.

**I forgot my Dashboard admin password**
Set a new password from your local terminal with `npx -y dont-leak-mcp set-password`. Note: if you initialized the Encrypted Token Vault, resetting `auth.json` without the previous password cannot unwrap the old Vault private key; run `vault purge` and `vault init` to start a fresh vault keypair.

**`ExperimentalWarning: SQLite is an experimental feature` appears in stderr**
Node 22 prints this runtime notice to `stderr` when `node:sqlite` loads. It never touches `stdout`, so MCP `stdio` JSON-RPC framing and hook JSON outputs remain clean.

---

## Contributing

Found a secret prefix Don't Leak missed, a false positive on lookalike data, or a hook schema change in one of the 10 supported agents? Open an [issue](https://github.com/ItsAxware/DontLeak/issues) with a synthetic sample (never paste real credentials!) and the agent version you tested against.

To build and run from source:

```bash
git clone https://github.com/ItsAxware/DontLeak.git
cd DontLeak
pnpm install --frozen-lockfile
pnpm -r typecheck
pnpm -r build
node apps/mcp-server/dist/server.js doctor
```

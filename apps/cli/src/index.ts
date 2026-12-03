import * as clack from "@clack/prompts";
import {
  ALL_COUNTRY_PROFILES,
  DONT_LEAK_VERSION,
  makeRe2,
  parseConfig,
  type Action,
  type Category,
  type Config,
  type CountryProfile,
} from "@dont-leak/core";
import {
  auditDbPath,
  backupsDir,
  configPath,
  createBackup,
  detokenizeText,
  getVaultStatus,
  hasPassword,
  initVault,
  listBackups,
  loadConfig,
  overview,
  purgeVault,
  restoreBackup,
  restoreFromYaml,
  saveConfig,
  setPassword,
  updatePolicy,
} from "@dont-leak/storage";
import { spawn } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  SUPPORTED_HOOK_AGENTS,
  buildHookSnippets,
  evaluateHookPayload,
  installAgentHooks,
  resolveHookTargets,
  type HookAgentId,
} from "./hooks.js";
import { createProxyServer, handleProxyRequest, sanitizeLlmJsonBody } from "./proxy.js";

export {
  SUPPORTED_HOOK_AGENTS,
  buildHookSnippets,
  createProxyServer,
  evaluateHookPayload,
  handleProxyRequest,
  installAgentHooks,
  resolveHookTargets,
  sanitizeLlmJsonBody,
};

export const CLI_COMMANDS = new Set([
  "setup",
  "doctor",
  "backup",
  "backups",
  "restore",
  "set-password",
  "dashboard",
  "hook",
  "setup-hooks",
  "proxy",
  "vault",
  "detokenize",
  "version",
  "--version",
  "-v",
  "help",
  "--help",
  "-h",
]);

const PRESETS: Record<string, { name: string; actions: Record<Category, Action> }> = {
  default: {
    name: "default",
    actions: { pii: "redact", secret: "redact", custom_regex: "redact", blocked_words: "block" },
  },
  strict: {
    name: "strict",
    actions: { pii: "redact", secret: "block", custom_regex: "block", blocked_words: "block" },
  },
  development: {
    name: "development",
    actions: { pii: "mask", secret: "redact", custom_regex: "redact", blocked_words: "warn" },
  },
};

export interface DoctorCheck {
  name: string;
  ok: boolean;
  detail: string;
}

export function runDiagnostics(adminFlag = false): { ok: boolean; checks: DoctorCheck[] } {
  const checks: DoctorCheck[] = [];

  const major = Number(process.versions.node.split(".")[0]);
  checks.push({
    name: "node",
    ok: major >= 22,
    detail: `v${process.versions.node} (min >= 22)`,
  });

  try {
    const re = makeRe2("EMP-[0-9]{4}", false);
    const matched = re.exec("id EMP-1234")?.[0] === "EMP-1234";
    checks.push({ name: "re2-wasm", ok: matched, detail: matched ? "linear-time RE2 active" : "unexpected match result" });
  } catch (e) {
    checks.push({ name: "re2-wasm", ok: false, detail: (e as Error).message });
  }

  try {
    const c = loadConfig();
    const profiles = (c.policy.countryProfiles ?? ALL_COUNTRY_PROFILES).join(",");
    checks.push({
      name: "config",
      ok: true,
      detail: `${configPath()} (${c.rules.length} custom rules, ${c.blocked_words.length} blocked words, ${c.allowlist.length} allowlist, profiles: ${profiles})`,
    });
  } catch (e) {
    checks.push({ name: "config", ok: false, detail: (e as Error).message });
  }

  try {
    const ov = overview();
    checks.push({
      name: "sqlite",
      ok: true,
      detail: `${auditDbPath()} (${ov.scans} recorded scans, WAL mode)`,
    });
  } catch (e) {
    checks.push({ name: "sqlite", ok: false, detail: (e as Error).message });
  }

  const vs = getVaultStatus();
  checks.push({
    name: "auth",
    ok: true,
    detail: `dashboard password ${hasPassword() ? "configured" : "not set"}, mcp admin ${adminFlag ? "on" : "off"}, vault ${vs.initialized ? `${vs.count} tokens` : "off"}, backups ${listBackups().length}`,
  });

  return { ok: checks.every((c) => c.ok), checks };
}

function loadExistingOrEmpty(): Config {
  if (!existsSync(configPath())) return parseConfig("");
  try {
    return loadConfig();
  } catch {
    return parseConfig("");
  }
}

async function runSetup(args: string[]): Promise<number> {
  const nonInteractive = !process.stdin.isTTY || args.includes("--yes") || args.includes("-y");
  const hadFile = existsSync(configPath());
  const base = loadExistingOrEmpty();

  if (nonInteractive) {
    if (hadFile) {
      try {
        createBackup("auto-setup");
      } catch {
        /* ignore if existing file was invalid */
      }
    }
    saveConfig(base);
    console.log(`ok: initialized ${configPath()} (${base.rules.length} custom rules preserved)`);
    return 0;
  }

  clack.intro("Don't Leak: Interactive Setup");

  const enabledList = await clack.multiselect<Category>({
    message: "Select active detector categories:",
    options: [
      { value: "pii", label: "PII (Email, Phone, NIK, NPWP, Card, IBAN, IPv4/IPv6, SSN)" },
      { value: "secret", label: "Secrets (API Keys, Tokens, JWT, Private Keys, DB URLs)" },
      { value: "custom_regex", label: "Custom Regex (RE2)" },
      { value: "blocked_words", label: "Blocked Words & Phrases" },
    ],
    initialValues: ["pii", "secret", "custom_regex", "blocked_words"],
    required: true,
  });
  if (clack.isCancel(enabledList)) {
    clack.cancel("Setup dibatalkan.");
    return 1;
  }

  const countryProfiles = await clack.multiselect<CountryProfile>({
    message: "Select active PII country profiles:",
    options: [
      { value: "id", label: "Indonesia (NIK, NPWP, +62 / 08xx Phone)" },
      { value: "us", label: "United States (SSN, NANP Phone)" },
      { value: "eu", label: "European Union (IBAN ISO 13616)" },
      { value: "intl", label: "International (Email, Card, IPv4/IPv6, E.164 Phone)" },
    ],
    initialValues: base.policy.countryProfiles ?? ALL_COUNTRY_PROFILES,
    required: true,
  });
  if (clack.isCancel(countryProfiles)) {
    clack.cancel("Setup dibatalkan.");
    return 1;
  }

  const presetKey = await clack.select({
    message: "Select protection policy preset:",
    options: [
      { value: "default", label: "Default (redact PII & Secret, block Blocked Words)" },
      { value: "strict", label: "Strict (block Secret, Custom Regex & Blocked Words)" },
      { value: "development", label: "Development (mask PII, redact Secret, warn Blocked Words)" },
    ],
    initialValue: "default",
  });
  if (clack.isCancel(presetKey)) {
    clack.cancel("Setup dibatalkan.");
    return 1;
  }

  const failMode = await clack.select<"closed" | "open">({
    message: "Select failure mode when validation fails:",
    options: [
      { value: "closed", label: "Fail-closed (recommended: withhold output on error)" },
      { value: "open", label: "Fail-open (pass original text on engine error)" },
    ],
    initialValue: "closed",
  });
  if (clack.isCancel(failMode)) {
    clack.cancel("Setup dibatalkan.");
    return 1;
  }

  const pwdInput = await clack.password({
    message: hasPassword()
      ? "Update Dashboard admin password? (press Enter to keep current)"
      : "Set Dashboard admin password (min 8 chars, or press Enter to skip):",
    validate: (val) => (val && val.length > 0 && val.length < 8 ? "Minimum 8 characters." : undefined),
  });
  if (clack.isCancel(pwdInput)) {
    clack.cancel("Setup dibatalkan.");
    return 1;
  }

  if (hadFile) {
    try {
      const snap = createBackup("auto-setup");
      clack.log.info(`Saved backup of existing config: ${snap.name}`);
    } catch {
      /* ignore */
    }
  }

  const preset = PRESETS[presetKey] ?? PRESETS.default!;
  const enabledSet = new Set(enabledList);
  const nextConfig: Config = {
    policy: {
      name: preset.name,
      failMode,
      maxInputBytes: base.policy.maxInputBytes ?? 1_000_000,
      countryProfiles,
      ...(base.policy.entropyDetection !== undefined && { entropyDetection: base.policy.entropyDetection }),
      ...(base.policy.reversibleTokenization !== undefined && {
        reversibleTokenization: base.policy.reversibleTokenization,
      }),
      actions: preset.actions,
      enabled: {
        pii: enabledSet.has("pii"),
        secret: enabledSet.has("secret"),
        custom_regex: enabledSet.has("custom_regex"),
        blocked_words: enabledSet.has("blocked_words"),
      },
    },
    rules: base.rules,
    blocked_words: base.blocked_words,
    allowlist: base.allowlist,
  };

  saveConfig(nextConfig);
  if (pwdInput && pwdInput.length >= 8) {
    setPassword(pwdInput);
    clack.log.success("Dashboard admin password saved (scrypt).");
  }

  const hookAgents = await clack.multiselect<HookAgentId>({
    message: "Install automatic interception hooks for AI Agents in this folder? (Enter to skip)",
    options: [
      { value: "antigravity", label: "Antigravity (.agents/hooks.json)" },
      { value: "opencode", label: "OpenCode (.opencode/plugins/dont-leak.js)" },
      { value: "omp", label: "OMP / Oh My Pi (.omp/extensions & settings.json)" },
      { value: "claude", label: "Claude Code (.claude/settings.json)" },
      { value: "cursor", label: "Cursor (.cursor/hooks.json)" },
      { value: "gemini", label: "Gemini CLI (.gemini/settings.json)" },
      { value: "windsurf", label: "Windsurf Cascade (.windsurf/hooks.json)" },
      { value: "cline", label: "Cline (.clinerules/hooks/)" },
      { value: "copilot", label: "GitHub Copilot (.github/hooks/dont-leak.json)" },
      { value: "codex", label: "OpenAI Codex CLI (.codex/hooks.json)" },
    ],
    required: false,
  });
  if (!clack.isCancel(hookAgents) && hookAgents.length > 0) {
    const installed = installAgentHooks({ target: hookAgents.join(",") });
    clack.log.success(`Installed hooks for: ${installed.targets.join(", ")}`);
  }

  const diag = runDiagnostics(false);
  for (const item of diag.checks) {
    clack.log.step(`[${item.ok ? "OK" : "FAIL"}] ${item.name}: ${item.detail}`);
  }

  clack.note(
    JSON.stringify(
      {
        mcpServers: {
          "dont-leak": {
            command: "npx",
            args: ["-y", "dont-leak-mcp"],
            env: { DONT_LEAK_CONFIG: configPath() },
          },
        },
      },
      null,
      2,
    ),
    "MCP Client Configuration",
  );

  clack.outro(`Setup selesai: ${configPath()}`);
  return diag.ok ? 0 : 1;
}

function printHelp(): void {
  console.log(`Don't Leak CLI & MCP Launcher

Usage:
  dont-leak-mcp                     Start MCP Server over stdio
  dont-leak-mcp --allow-admin       Start MCP Server with rule/word/allowlist admin tools enabled
  dont-leak-mcp setup [--yes]       Run interactive setup wizard (or safe defaults with --yes)
  dont-leak-mcp dashboard           Start local Web Dashboard & HTTP API
  dont-leak-mcp hook [--format <agent>] [--strict-prompt]
                                    Evaluate Agent lifecycle hook JSON from stdin
  dont-leak-mcp setup-hooks [--target <agents|auto|all>] [--global] [--strict-prompt] [--list]
                                    Install automatic hooks (antigravity, opencode, omp, claude, cursor, gemini, windsurf, cline, copilot, codex)
  dont-leak-mcp proxy [--port 8787] [--host 127.0.0.1] [--upstream <url>]
                                    Start local LLM HTTP sanitizing reverse proxy (/openai, /anthropic, /gemini)
  dont-leak-mcp vault [status|init|purge]
                                    Manage local RSA-OAEP + AES-256-GCM encrypted token vault
  dont-leak-mcp detokenize <text-or-file>
                                    Human-only restoration of <LABEL_VXXXXXX> vault tokens (requires admin password)
  dont-leak-mcp doctor              Run config, RE2, vault, and SQLite health diagnostics
  dont-leak-mcp set-password        Set or rotate Dashboard admin password (scrypt)
  dont-leak-mcp backup [tag]        Create a timestamped config snapshot in backups/
  dont-leak-mcp backups             List available config snapshots
  dont-leak-mcp restore <target>    Restore config from a backup name or YAML file path`);
}

function launchDashboard(extraArgs: string[]): Promise<number> {
  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    resolve(here, "dashboard.js"),
    resolve(here, "../../dashboard/dist/main.js"),
    resolve(here, "../dashboard/dist/main.js"),
  ];
  let entry = candidates.find((p) => existsSync(p));
  if (!entry) {
    try {
      entry = createRequire(import.meta.url).resolve("dont-leak-dashboard/dist/main.js");
    } catch {
      /* fall back to npx */
    }
  }
  return new Promise((resolveExit) => {
    const child = entry
      ? spawn(process.execPath, [entry, ...extraArgs], { stdio: "inherit", env: process.env })
      : spawn("npx", ["-y", "dont-leak-dashboard", ...extraArgs], {
          stdio: "inherit",
          env: process.env,
          shell: process.platform === "win32",
        });
    child.on("exit", (code) => resolveExit(code ?? 0));
  });
}

export async function runCli(argv: string[]): Promise<number> {
  const adminFlag = argv.includes("--allow-admin");
  const cleanArgs = argv.filter((a) => a !== "--allow-admin");
  const cmd = cleanArgs[0] ?? "help";

  if (cmd === "version" || cmd === "--version" || cmd === "-v") {
    console.log(DONT_LEAK_VERSION);
    return 0;
  }

  if (cmd === "help" || cmd === "--help" || cmd === "-h") {
    printHelp();
    return 0;
  }

  if (cmd === "doctor") {
    const res = runDiagnostics(adminFlag);
    for (const c of res.checks) {
      console.log(`[${c.ok ? "OK" : "FAIL"}] ${c.name}: ${c.detail}`);
    }
    return res.ok ? 0 : 1;
  }

  if (cmd === "setup") {
    return runSetup(cleanArgs.slice(1));
  }

  if (cmd === "backup") {
    const snap = createBackup(cleanArgs[1] ?? "manual");
    console.log(`ok: created backup ${snap.name} (${snap.bytes} bytes) in ${backupsDir()}`);
    return 0;
  }

  if (cmd === "backups") {
    const list = listBackups();
    if (list.length === 0) {
      console.log(`No backups in ${backupsDir()}`);
      return 0;
    }
    for (const b of list) {
      console.log(`${b.name}\t${b.bytes}B\t${b.createdAt}`);
    }
    return 0;
  }

  if (cmd === "restore") {
    const target = cleanArgs[1];
    if (!target) {
      console.error("Usage: dont-leak-mcp restore <backup-name-or-file.yaml>");
      return 1;
    }
    try {
      const res = existsSync(target)
        ? restoreFromYaml(readFileSync(target, "utf8"))
        : restoreBackup(target);
      console.log(
        `ok: restored ${configPath()} (${res.config.rules.length} rules, ${res.config.blocked_words.length} blocked words, ${res.config.allowlist.length} allowlist)` +
          (res.preRestoreBackup ? `; previous config saved as ${res.preRestoreBackup.name}` : ""),
      );
      return 0;
    } catch (e) {
      console.error(`FAIL: ${(e as Error).message}`);
      return 1;
    }
  }

  if (cmd === "set-password") {
    const direct = process.env.DONT_LEAK_PASSWORD ?? cleanArgs[1];
    if (direct) {
      setPassword(direct);
      console.log(`ok: admin password saved for ${configPath()}`);
      return 0;
    }
    const pwd = await clack.password({
      message: "Enter new Dashboard admin password (min 8 characters):",
      validate: (v) => (!v || v.length < 8 ? "Minimum 8 characters." : undefined),
    });
    if (clack.isCancel(pwd)) return 1;
    setPassword(pwd);
    console.log(`ok: admin password saved for ${configPath()}`);
    return 0;
  }

  if (cmd === "dashboard") {
    return launchDashboard(cleanArgs.slice(1));
  }

  if (cmd === "hook") {
    const strictPrompt = cleanArgs.includes("--strict-prompt");
    const fIdx = cleanArgs.indexOf("--format");
    const rawFmt = fIdx >= 0 ? cleanArgs[fIdx + 1] : undefined;
    const format =
      rawFmt && (SUPPORTED_HOOK_AGENTS as readonly string[]).includes(rawFmt)
        ? (rawFmt as HookAgentId)
        : rawFmt === "pi"
          ? "omp"
          : undefined;
    const raw = readFileSync(0, "utf8");
    const { stdoutJson, stderrText, exitCode } = evaluateHookPayload(raw, { strictPrompt, format });
    if (stderrText) process.stderr.write(stderrText + "\n");
    if (stdoutJson !== undefined) process.stdout.write(JSON.stringify(stdoutJson) + "\n");
    return exitCode;
  }

  if (cmd === "setup-hooks") {
    if (cleanArgs.includes("--list")) {
      console.log("Supported AI Agents for automatic hooks:");
      console.log("  antigravity  .agents/hooks.json                 (global: ~/.gemini/config/hooks.json)");
      console.log("  opencode     .opencode/plugins/dont-leak.js     (global: ~/.config/opencode/plugins/dont-leak.js)");
      console.log("  omp (or pi)  .omp/extensions/dont-leak.js       (global: ~/.omp/agent/extensions/dont-leak.js)");
      console.log("  claude       .claude/settings.json              (global: ~/.claude/settings.json)");
      console.log("  cursor       .cursor/hooks.json                 (global: ~/.cursor/hooks.json)");
      console.log("  gemini       .gemini/settings.json              (global: ~/.gemini/settings.json)");
      console.log("  windsurf     .windsurf/hooks.json               (global: ~/.codeium/windsurf/hooks.json)");
      console.log("  cline        .clinerules/hooks/*                (global: ~/Documents/Cline/Hooks/*)");
      console.log("  copilot      .github/hooks/dont-leak.json       (global: ~/.copilot/hooks/dont-leak.json)");
      console.log("  codex        .codex/hooks.json                  (global: ~/.codex/hooks.json)");
      return 0;
    }
    const tIdx = cleanArgs.indexOf("--target");
    const rawTarget = tIdx >= 0 ? cleanArgs[tIdx + 1] : "auto";
    const dIdx = cleanArgs.indexOf("--dir");
    const workspaceDir = dIdx >= 0 ? cleanArgs[dIdx + 1] : process.cwd();
    const isGlobal = cleanArgs.includes("--global");
    const strictPrompt = cleanArgs.includes("--strict-prompt");
    try {
      const res = installAgentHooks({ target: rawTarget, workspaceDir, global: isGlobal, strictPrompt });
      for (const f of res.written) {
        console.log(`ok: configured Don't Leak hook in ${f}`);
      }
      return 0;
    } catch (e) {
      console.error(`FAIL: ${(e as Error).message}`);
      return 1;
    }
  }

  if (cmd === "proxy") {
    const pIdx = cleanArgs.indexOf("--port");
    const hIdx = cleanArgs.indexOf("--host");
    const uIdx = cleanArgs.indexOf("--upstream");
    const port = Number((pIdx >= 0 ? cleanArgs[pIdx + 1] : undefined) ?? process.env.PROXY_PORT ?? 8787);
    const host = (hIdx >= 0 ? cleanArgs[hIdx + 1] : undefined) ?? process.env.PROXY_HOST ?? "127.0.0.1";
    const upstream = uIdx >= 0 ? cleanArgs[uIdx + 1] : undefined;
    const srv = createProxyServer({ host, port, upstream });
    await new Promise<void>((resolveReady) => {
      srv.listen(port, host, () => {
        console.log(`Don't Leak HTTP Proxy listening on http://${host}:${port} (/openai, /anthropic, /gemini)`);
        resolveReady();
      });
    });
    await new Promise<void>((resolveStop) => {
      const stop = () => srv.close(() => resolveStop());
      process.once("SIGINT", stop);
      process.once("SIGTERM", stop);
    });
    return 0;
  }

  if (cmd === "vault") {
    const sub = cleanArgs[1] ?? "status";
    if (sub === "status") {
      const st = getVaultStatus();
      console.log(
        `vault: ${st.initialized ? "initialized" : "not initialized"}, tokens=${st.count}` +
          (st.createdAt ? `, created=${st.createdAt}` : ""),
      );
      return 0;
    }
    const pwd =
      process.env.DONT_LEAK_PASSWORD ??
      ((await clack.password({ message: "Enter Dashboard admin password:" })) as string);
    if (!pwd || clack.isCancel(pwd)) return 1;
    try {
      if (sub === "init") {
        const st = initVault(pwd);
        updatePolicy({ reversibleTokenization: true });
        console.log(`ok: encrypted token vault ready (${st.count} tokens) and reversibleTokenization enabled`);
        return 0;
      }
      if (sub === "purge") {
        const r = purgeVault(pwd);
        console.log(`ok: purged ${r.deleted} encrypted tokens from vault`);
        return 0;
      }
      console.error("Usage: dont-leak-mcp vault [status|init|purge]");
      return 1;
    } catch (e) {
      console.error(`FAIL: ${(e as Error).message}`);
      return 1;
    }
  }

  if (cmd === "detokenize") {
    const arg = cleanArgs[1];
    if (!arg) {
      console.error("Usage: dont-leak-mcp detokenize <text-or-file>");
      return 1;
    }
    const input = existsSync(arg) ? readFileSync(arg, "utf8") : arg;
    const pwd =
      process.env.DONT_LEAK_PASSWORD ??
      ((await clack.password({ message: "Enter Dashboard admin password to detokenize:" })) as string);
    if (!pwd || clack.isCancel(pwd)) return 1;
    try {
      const res = detokenizeText(input, pwd);
      process.stdout.write(res.output + (res.output.endsWith("\n") ? "" : "\n"));
      console.error(
        `restored ${res.restoredCount} token(s)` +
          (res.missingTokens.length ? `; missing: ${res.missingTokens.join(", ")}` : ""),
      );
      return 0;
    } catch (e) {
      console.error(`FAIL: ${(e as Error).message}`);
      return 1;
    }
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  return 1;
}

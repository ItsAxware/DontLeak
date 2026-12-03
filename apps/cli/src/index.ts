import * as clack from "@clack/prompts";
import {
  ALL_COUNTRY_PROFILES,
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
  hasPassword,
  listBackups,
  loadConfig,
  overview,
  restoreBackup,
  restoreFromYaml,
  saveConfig,
  setPassword,
} from "@dont-leak/storage";
import { spawn } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const CLI_COMMANDS = new Set([
  "setup",
  "doctor",
  "backup",
  "backups",
  "restore",
  "set-password",
  "dashboard",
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

  checks.push({
    name: "auth",
    ok: true,
    detail: `dashboard password ${hasPassword() ? "configured" : "not set"}, mcp admin ${adminFlag ? "on" : "off"}, backups ${listBackups().length}`,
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
  dont-leak-mcp --allow-admin       Start MCP Server with rule/word admin tools enabled
  dont-leak-mcp setup [--yes]       Run interactive setup wizard (or safe defaults with --yes)
  dont-leak-mcp dashboard           Start local Web Dashboard & HTTP API
  dont-leak-mcp doctor              Run config, RE2, and SQLite health diagnostics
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
        `ok: restored ${configPath()} (${res.config.rules.length} rules, ${res.config.blocked_words.length} blocked words)` +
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

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  return 1;
}

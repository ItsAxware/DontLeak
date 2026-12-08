#!/usr/bin/env node
import { CLI_COMMANDS, runCli } from "@dont-leak/cli";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  DONT_LEAK_VERSION,
  PII_RULES,
  SECRET_RULES,
  execAll,
  makeRe2,
  type SanitizeResult,
} from "@dont-leak/core";
import { existsSync, readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { z } from "zod";
import {
  addAllowlist,
  addRule,
  addWord,
  configPath,
  executeProtection,
  extractReadableBuffer,
  getVaultStatus,
  isInternalProtectedPath,
  loadConfig,
  overview,
  removeAllowlist,
  removeRule,
  removeWord,
  resolvedPolicy,
  setRuleEnabled,
  updateRule,
} from "@dont-leak/storage";

const firstNonFlag = process.argv.slice(2).find((a) => a !== "--allow-admin");
if (firstNonFlag && CLI_COMMANDS.has(firstNonFlag)) {
  const exitCode = await runCli(process.argv.slice(2));
  process.exit(exitCode);
}

const DONT_LEAK_MCP_INSTRUCTIONS = [
  "MANDATORY PROACTIVE DATA PROTECTION (Don't Leak):",
  "1. NEVER wait for the user to explicitly ask to 'check', 'scan', or 'sanitize'.",
  "2. Whenever a user prompt, pasted snippet, attached content, or requested edit (such as 'add to .env', 'tambahkan ke env', 'use this data for X', 'gunakan data ini untuk X') contains or touches potentially sensitive data (API keys, tokens, passwords, DB credentials, .env entries, emails, phone numbers, national IDs like NIK/NPWP/SSN, payment cards, IBANs, IP addresses, or confidential records), IMMEDIATELY call `sanitize_content` or `scan_content` FIRST before taking any other action.",
  "3. Whenever reading local config, .env, CSV, JSON, YAML, TOML, log, or document (.pdf, .docx, .xlsx, .pptx) files that may hold PII or secrets, call `read_sanitized_file` instead of raw file-read tools.",
  "4. At the very beginning of your reply, explicitly notify the user which sensitive data labels and counts were detected by Don't Leak.",
  "5. If Don't Leak returns status 'blocked' or detects secrets/credentials, stop and refuse writing or exposing raw secret values; otherwise proceed using only the sanitized placeholders.",
].join("\n");

const admin = process.argv.includes("--allow-admin");
const server = new McpServer(
  { name: "dont-leak", version: DONT_LEAK_VERSION },
  { instructions: DONT_LEAK_MCP_INSTRUCTIONS },
);

const text = (o: unknown, isError = false) => ({
  content: [{ type: "text" as const, text: JSON.stringify(o, null, 2) }],
  isError,
});

/** Findings carry positions/labels only, never original values. */
function report(r: SanitizeResult, withOutput: boolean) {
  return text(
    {
      status: r.status,
      summary: r.summary,
      findings: r.findings.map(({ ruleId, category, label, start, end, severity, action }) => ({
        ruleId,
        category,
        label,
        start,
        end,
        severity,
        action,
      })),
      ...(r.error ? { error: r.error } : {}),
      ...(withOutput && r.output !== undefined ? { output: r.output } : {}),
    },
    r.status === "error" || r.status === "blocked",
  );
}

const formatEnum = z
  .enum(["auto", "text", "json", "jsonl", "yaml", "toml", "env", "csv"])
  .optional()
  .describe("Optional structured format (preserves JSON/JSONL/YAML/TOML/.env/CSV syntax when sanitizing)");

/** Fresh engine per call; a broken config fails closed instead of silently disabling rules. */
function run(
  content: string,
  sanitize: boolean,
  format?: "auto" | "text" | "json" | "jsonl" | "yaml" | "toml" | "env" | "csv",
) {
  try {
    const r = executeProtection(content, "mcp", sanitize ? "sanitize" : "scan", { format });
    return text(
      {
        status: r.status,
        ...(r.resolvedFormat ? { format: r.resolvedFormat } : {}),
        summary: r.summary,
        findings: r.findings.map(({ ruleId, category, label, start, end, severity, action }) => ({
          ruleId,
          category,
          label,
          start,
          end,
          severity,
          action,
        })),
        ...(r.error ? { error: r.error } : {}),
        ...(sanitize && r.output !== undefined ? { output: r.output } : {}),
      },
      r.status === "error" || r.status === "blocked",
    );
  } catch (e) {
    return text({ status: "error", error: (e as Error).message }, true);
  }
}

const scanInput = { content: z.string().max(1_000_000).describe("Text to check") };
const sanitizeInput = {
  content: z.string().max(1_000_000).describe("Text or structured config to sanitize"),
  format: formatEnum,
};
server.tool(
  "scan_content",
  "PROACTIVE GUARD: Call automatically whenever user input, pasted data, attached content, or target .env/config edits may contain PII, secrets, custom rules, or blocked words, EVEN WHEN the user did not ask to check/scan. Returns detected labels, actions, and positions only (never raw values) so you can alert the user immediately.",
  scanInput,
  async ({ content }) => run(content, false),
);
server.tool(
  "sanitize_content",
  "PROACTIVE GUARD: Call automatically before using, transforming, or writing user-provided data or .env/config snippets (e.g. 'add to .env', 'use this data for X') whenever PII or secrets may be present, EVEN WHEN not asked to sanitize. Replaces sensitive content with placeholders (preserving JSON, JSONL, YAML, TOML, .env, or CSV syntax when format is set), or returns 'blocked'/'error' when content must not be used.",
  sanitizeInput,
  async ({ content, format }) => run(content, true, format),
);
server.tool(
  "redact_content",
  "Alias of sanitize_content.",
  sanitizeInput,
  async ({ content, format }) => run(content, true, format),
);

server.tool(
  "read_sanitized_file",
  "PROACTIVE FILE READER: Always prefer this tool before reading local .env, config, dataset, log (JSON, JSONL, YAML, TOML, .env, CSV, source code), or document (.pdf, .docx, .xlsx, .pptx) files that may contain PII or secrets. Sanitizes sensitive values locally BEFORE returning text to the model and reports detected labels.",
  {
    path: z.string().min(1).max(1024).describe("Local file or document path (.env, .json, .jsonl, .yaml, .toml, .csv, .pdf, .docx, .xlsx, .pptx, etc.)"),
    start_line: z.number().int().min(1).optional().describe("Optional 1-based start line (inclusive)"),
    end_line: z.number().int().min(1).optional().describe("Optional 1-based end line (inclusive)"),
    format: formatEnum,
  },
  async ({ path: rawPath, start_line, end_line, format }) => {
    try {
      const full = resolve(rawPath);
      if (isInternalProtectedPath(full)) {
        return text(
          { status: "blocked", error: "Access to Don't Leak internal config, auth, and vault files is denied." },
          true,
        );
      }
      if (!existsSync(full) || !statSync(full).isFile()) {
        return text({ status: "error", error: "File not found or not a regular file." }, true);
      }
      const pol = resolvedPolicy();
      const buf = readFileSync(full);
      const readable = extractReadableBuffer(buf, full, pol.maxInputBytes);

      const allLines = readable.text.split(/\r?\n/);
      const sLine = Math.max(1, start_line ?? 1);
      const eLine = Math.min(allLines.length, end_line ?? allLines.length);
      const isPartialRange = start_line !== undefined || end_line !== undefined;
      const sliced = sLine <= eLine ? allLines.slice(sLine - 1, eLine).join("\n") : "";

      const effectiveFormat =
        readable.isDocument
          ? (format && format !== "auto" ? format : "text")
          : isPartialRange && (!format || format === "auto")
            ? "text"
            : (format ?? "auto");

      const r = executeProtection(sliced, "mcp", "sanitize", {
        format: effectiveFormat,
        filePath: readable.isDocument ? undefined : full,
      });
      const blocked = r.status === "blocked" || r.status === "error";
      return text(
        {
          status: r.status,
          path: full,
          ...(readable.documentFormat
            ? { documentFormat: readable.documentFormat, units: readable.units }
            : r.resolvedFormat
              ? { format: r.resolvedFormat }
              : {}),
          ...(readable.warning ? { warning: readable.warning } : {}),
          totalLines: allLines.length,
          startLine: sLine,
          endLine: eLine,
          summary: r.summary,
          findings: r.findings.map(({ ruleId, category, label, start, end, severity, action }) => ({
            ruleId,
            category,
            label,
            start,
            end,
            severity,
            action,
          })),
          ...(r.error ? { error: r.error } : {}),
          ...(!blocked && r.output !== undefined ? { output: r.output } : {}),
        },
        blocked,
      );
    } catch (e) {
      return text({ status: "error", error: (e as Error).message }, true);
    }
  },
);

server.tool(
  "list_detection_rules",
  "List custom rule ids/labels/actions and blocked-word/allowlist counts (raw values are not shown).",
  {},
  async () => {
    try {
      const c = loadConfig();
      return text({
        builtin_pii: PII_RULES.length,
        builtin_secret: SECRET_RULES.length,
        rules: c.rules.map(({ id, label, action, severity, enabled, replacement }) => ({
          id,
          label,
          action,
          severity,
          enabled,
          ...(replacement ? { replacement } : {}),
        })),
        blocked_words: c.blocked_words.length,
        allowlist: c.allowlist.length,
      });
    } catch (e) {
      return text({ status: "error", error: (e as Error).message }, true);
    }
  },
);

server.tool("list_policies", "Show the active protection policy.", {}, async () => {
  try {
    return text({ policy: resolvedPolicy() });
  } catch (e) {
    return text({ status: "error", error: (e as Error).message }, true);
  }
});

server.tool(
  "get_sanitization_report",
  "Return aggregate scan and label counts from local audit metadata (never exposes sensitive values).",
  {},
  async () => {
    try {
      const ov = overview();
      return text({ scans: ov.scans, findings: ov.findings, byStatus: ov.byStatus, byLabel: ov.byLabel });
    } catch (e) {
      return text({ status: "error", error: (e as Error).message }, true);
    }
  },
);

server.tool(
  "test_regex_rule",
  "Check a pattern (RE2 syntax) against a sample. Returns match count and positions only.",
  { pattern: z.string().max(500), sample: z.string().max(10_000), case_insensitive: z.boolean().optional() },
  async ({ pattern, sample, case_insensitive }) => {
    try {
      const re = makeRe2(pattern, Boolean(case_insensitive));
      const matches = execAll(re, sample).map((m) => ({ start: m.index, end: (m.index ?? 0) + m[0].length }));
      return text({ valid: true, count: matches.length, matches });
    } catch (e) {
      return text({ valid: false, error: (e as Error).message }, true);
    }
  },
);

if (admin) {
  const lvl = z.enum(["low", "medium", "high", "critical"]).optional();
  const act = z.enum(["warn", "mask", "redact", "block"]).optional();
  const done = (fn: () => unknown) => {
    try {
      return text({ ok: true, ...(fn() as object) });
    } catch (e) {
      return text({ ok: false, error: (e as Error).message }, true);
    }
  };
  server.tool(
    "manage_detection_rules",
    "ADMIN. op=add (needs pattern) | update | remove | enable | disable a custom regex rule.",
    {
      op: z.enum(["add", "update", "remove", "enable", "disable"]),
      id: z.string(),
      label: z.string().optional(),
      pattern: z.string().optional(),
      case_insensitive: z.boolean().optional(),
      severity: lvl,
      action: act,
      replacement: z.string().max(80).optional(),
    },
    async ({ op, id, ...rest }) =>
      done(() => {
        const c =
          op === "add"
            ? addRule({ id, ...rest })
            : op === "update"
              ? updateRule(id, rest)
              : op === "remove"
                ? removeRule(id)
                : setRuleEnabled(id, op === "enable");
        return { rules: c.rules.length };
      }),
  );
  server.tool(
    "manage_blocked_words",
    "ADMIN. op=add | remove a blocked word/phrase.",
    {
      op: z.enum(["add", "remove"]),
      value: z.string(),
      group: z.string().optional(),
      match: z.enum(["whole_word", "phrase", "exact"]).optional(),
      action: act,
      replacement: z.string().max(80).optional(),
    },
    async ({ op, value, group, match, action, replacement }) =>
      done(() => ({
        blocked_words: (
          op === "add" ? addWord({ value, group, match, action, replacement }) : removeWord(value, match)
        ).blocked_words.length,
      })),
  );
  server.tool(
    "manage_allowlist",
    "ADMIN. op=add | remove an allowlist exclusion (literal value, @domain suffix, or RE2 regex).",
    {
      op: z.enum(["add", "remove"]),
      value: z.string().max(240),
      kind: z.enum(["literal", "regex"]).optional(),
      description: z.string().max(160).optional(),
    },
    async ({ op, value, kind, description }) =>
      done(() => ({
        allowlist: (op === "add" ? addAllowlist({ value, kind, description }) : removeAllowlist(value, kind)).allowlist
          .length,
      })),
  );
}

server.tool("get_server_status", "Server status.", {}, async () =>
  text({ name: "dont-leak", version: DONT_LEAK_VERSION, admin, config: configPath(), vault: getVaultStatus() }),
);

// ---- Safe MCP Resources (metadata only, never sensitive values) ----
const resJson = (uri: string, data: unknown) => ({
  contents: [{ uri, mimeType: "application/json", text: JSON.stringify(data, null, 2) }],
});

server.resource("status", "sanitizer://status", async (uri) =>
  resJson(uri.href, { name: "dont-leak", version: DONT_LEAK_VERSION, admin, config: configPath(), vault: getVaultStatus() }),
);

server.resource("policies", "sanitizer://policies", async (uri) =>
  resJson(uri.href, { active: resolvedPolicy() }),
);

server.resource("categories", "sanitizer://categories", async (uri) =>
  resJson(uri.href, {
    pii: PII_RULES.map((r) => ({ id: r.id, label: r.label, severity: r.severity, profiles: r.profiles })),
    secret: SECRET_RULES.map((r) => ({ id: r.id, label: r.label, severity: r.severity })),
  }),
);

server.resource("rules-summary", "sanitizer://rules/summary", async (uri) => {
  const c = loadConfig();
  return resJson(uri.href, {
    customRules: c.rules.map(({ id, label, action, severity, enabled, replacement }) => ({
      id,
      label,
      action,
      severity,
      enabled,
      ...(replacement ? { replacement } : {}),
    })),
    blockedWordsCount: c.blocked_words.length,
    allowlistCount: c.allowlist.length,
  });
});

// ---- MCP Prompts (guidance for AI clients) ----
server.prompt(
  "sanitize_before_sharing",
  "Sanitize raw logs, configs, or user snippets with sanitize_content before reasoning on or sharing them.",
  { text: z.string().describe("Raw text to sanitize first") },
  ({ text: raw }) => ({
    messages: [
      {
        role: "user",
        content: {
          type: "text",
          text: `Call the sanitize_content tool on the following input first. Only use the returned sanitized output (if status is not 'blocked' or 'error') in your answer:\n\n${raw}`,
        },
      },
    ],
  }),
);

server.prompt(
  "privacy_audit",
  "Scan a file or snippet with scan_content and summarize detected PII/secret labels without repeating raw values.",
  { text: z.string().describe("Content to audit") },
  ({ text: raw }) => ({
    messages: [
      {
        role: "user",
        content: {
          type: "text",
          text: `Run scan_content on the text below and report only the finding counts, labels, severities, and character ranges. Never repeat any raw secret or PII value:\n\n${raw}`,
        },
      },
    ],
  }),
);

// stdio: stdout is protocol only. Logs go to stderr, never content.
await server.connect(new StdioServerTransport());
console.error(`dont-leak MCP ready (stdio, admin ${admin ? "on" : "off"})`);

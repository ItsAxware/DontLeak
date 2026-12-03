import type { SanitizeResult } from "@dont-leak/core";
import { audit, executeProtection } from "@dont-leak/storage";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";

const SAFE_ENV_EXAMPLES = new Set([
  ".env.example",
  ".env.sample",
  ".env.template",
  ".env.dist",
  ".env.schema",
]);

const SENSITIVE_BASENAMES = new Set([
  ".env",
  ".npmrc",
  ".pypirc",
  ".netrc",
  "id_rsa",
  "id_ed25519",
  "id_ecdsa",
  "id_dsa",
  "auth.json",
  "vault-keys.json",
  "vault.db",
]);

const SENSITIVE_EXT_RE = /\.(?:pem|key|p12|pfx|kdbx)$/i;

export function isSensitiveSecretFilePath(rawPath: string): boolean {
  const clean = rawPath.trim().replace(/^["']|["']$/g, "").replace(/\\/g, "/");
  if (!clean) return false;
  const base = basename(clean).toLowerCase();
  if (SAFE_ENV_EXAMPLES.has(base)) return false;
  if (SENSITIVE_BASENAMES.has(base)) return true;
  if (base.startsWith(".env.") && base.length > 5) return true;
  if (SENSITIVE_EXT_RE.test(base)) return true;
  return false;
}

const SHELL_READ_VERBS =
  /\b(?:cat|type|get-content|gc|head|tail|less|more|grep|egrep|fgrep|rg|findstr|select-string)\b/i;

export function commandReadsSensitiveFile(cmd: string): string | null {
  if (!SHELL_READ_VERBS.test(cmd)) return null;
  const tokens = cmd.match(/(?:"[^"]+"|'[^']+'|[^\s;|&><]+)/g) ?? [];
  for (const tok of tokens) {
    if (isSensitiveSecretFilePath(tok)) {
      return basename(tok.replace(/^["']|["']$/g, "").replace(/\\/g, "/"));
    }
  }
  return null;
}

function formatBlockReason(r: SanitizeResult): string {
  if (r.status === "error") {
    return `Don't Leak withheld execution (engine error: ${r.error ?? "validation failed"}).`;
  }
  const labels = Object.entries(r.summary)
    .map(([k, v]) => `${k} (${v})`)
    .join(", ");
  return `Don't Leak blocked sensitive content [${labels || "policy rule"}]. Remove the secret/blocked phrase or adjust your policy.`;
}

function auditFileBlock(label: string) {
  audit("hook", {
    status: "blocked",
    summary: { [label]: 1 },
    findings: [
      {
        ruleId: "hook.sensitive_file",
        category: "secret",
        label,
        start: 0,
        end: 0,
        severity: "critical",
        confidence: 1,
        action: "block",
      },
    ],
  });
}

export interface HookEvalOptions {
  strictPrompt?: boolean;
}

export function evaluateHookPayload(
  rawStdin: string,
  opts: HookEvalOptions = {},
): { stdoutJson: Record<string, unknown>; exitCode: number } {
  const trimmed = rawStdin.trim();
  if (!trimmed) return { stdoutJson: {}, exitCode: 0 };

  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(trimmed) as Record<string, unknown>;
  } catch {
    return { stdoutJson: {}, exitCode: 0 };
  }

  // 1. Antigravity lifecycle hooks (camelCase hookEventName)
  if (typeof payload.hookEventName === "string") {
    const event = payload.hookEventName;
    if (event === "PreInvocation") {
      const prompt = typeof payload.lastUserInput === "string" ? payload.lastUserInput : "";
      if (!prompt.trim()) return { stdoutJson: {}, exitCode: 0 };
      const r = executeProtection(prompt, "hook", "sanitize");
      if (r.status === "blocked" || r.status === "error" || (opts.strictPrompt && r.findings.length > 0)) {
        return {
          stdoutJson: {
            injectSteps: [{ errorMessage: { userMessage: formatBlockReason(r) } }],
            terminationBehavior: "terminate",
          },
          exitCode: 0,
        };
      }
      if (r.status === "sanitized") {
        const labels = Object.keys(r.summary).join(", ");
        return {
          stdoutJson: {
            injectSteps: [
              {
                systemMessage: {
                  systemMessage: `Don't Leak notice: sensitive labels (${labels}) were detected in the user prompt. Never echo or repeat raw sensitive values in responses or tool calls.`,
                  metadata: {
                    user_markdown: `> **Don't Leak:** Terdeteksi \`${labels}\` pada pesan. Aktifkan aksi \`block\` atau \`--strict-prompt\` jika ingin membatalkan pengiriman otomatis.`,
                  },
                },
              },
            ],
          },
          exitCode: 0,
        };
      }
      return { stdoutJson: {}, exitCode: 0 };
    }

    if (event === "PreToolUse") {
      const tc = (payload.toolCall ?? {}) as { name?: string; args?: Record<string, unknown> };
      const name = String(tc.name ?? "").toLowerCase();
      const args = tc.args ?? {};

      if (name === "read_file" || name === "view_file" || name === "view_file_outline") {
        const target = String(args.Path ?? args.AbsolutePath ?? args.file_path ?? args.path ?? "");
        if (isSensitiveSecretFilePath(target)) {
          auditFileBlock("SENSITIVE_FILE");
          return {
            stdoutJson: {
              decision: "deny",
              reason: `Don't Leak blocked direct read of "${basename(target)}". Use the MCP tool read_sanitized_file instead so secrets are redacted locally.`,
            },
            exitCode: 0,
          };
        }
      }

      if (name === "run_command" || name === "bash" || name === "shell") {
        const cmd = String(args.CommandLine ?? args.command ?? "");
        const fileHit = commandReadsSensitiveFile(cmd);
        if (fileHit) {
          auditFileBlock("SENSITIVE_FILE");
          return {
            stdoutJson: {
              decision: "deny",
              reason: `Don't Leak blocked shell read of "${fileHit}". Use the MCP tool read_sanitized_file instead.`,
            },
            exitCode: 0,
          };
        }
        if (cmd.trim()) {
          const r = executeProtection(cmd, "hook", "sanitize");
          if (
            r.status === "blocked" ||
            r.status === "error" ||
            r.findings.some((f) => f.category === "secret")
          ) {
            return {
              stdoutJson: { decision: "deny", reason: formatBlockReason(r) },
              exitCode: 0,
            };
          }
        }
      }

      return { stdoutJson: { decision: "allow" }, exitCode: 0 };
    }

    return { stdoutJson: {}, exitCode: 0 };
  }

  // 2. Claude Code lifecycle hooks (snake_case hook_event_name)
  if (typeof payload.hook_event_name === "string") {
    const event = payload.hook_event_name;
    if (event === "UserPromptSubmit") {
      const prompt = typeof payload.prompt === "string" ? payload.prompt : "";
      if (!prompt.trim()) return { stdoutJson: {}, exitCode: 0 };
      const r = executeProtection(prompt, "hook", "sanitize");
      if (r.status === "blocked" || r.status === "error" || (opts.strictPrompt && r.findings.length > 0)) {
        return {
          stdoutJson: { decision: "block", reason: formatBlockReason(r) },
          exitCode: 0,
        };
      }
      if (r.status === "sanitized") {
        const labels = Object.keys(r.summary).join(", ");
        return {
          stdoutJson: {
            hookSpecificOutput: {
              hookEventName: "UserPromptSubmit",
              additionalContext: `Don't Leak detected sensitive labels (${labels}) in prompt; do not repeat raw values.`,
            },
          },
          exitCode: 0,
        };
      }
      return { stdoutJson: {}, exitCode: 0 };
    }

    if (event === "PreToolUse") {
      const toolName = String(payload.tool_name ?? "").toLowerCase();
      const input = (payload.tool_input ?? {}) as Record<string, unknown>;
      const filePath = String(input.file_path ?? input.path ?? "");

      if ((toolName === "read" || toolName === "view") && isSensitiveSecretFilePath(filePath)) {
        auditFileBlock("SENSITIVE_FILE");
        return {
          stdoutJson: {
            hookSpecificOutput: {
              hookEventName: "PreToolUse",
              permissionDecision: "deny",
              permissionDecisionReason: `Don't Leak blocked direct read of "${basename(filePath)}". Call MCP tool read_sanitized_file instead.`,
            },
          },
          exitCode: 0,
        };
      }

      if (toolName === "bash" || toolName === "shell") {
        const cmd = String(input.command ?? "");
        const fileHit = commandReadsSensitiveFile(cmd);
        if (fileHit) {
          auditFileBlock("SENSITIVE_FILE");
          return {
            stdoutJson: {
              hookSpecificOutput: {
                hookEventName: "PreToolUse",
                permissionDecision: "deny",
                permissionDecisionReason: `Don't Leak blocked shell read of "${fileHit}". Call MCP tool read_sanitized_file instead.`,
              },
            },
            exitCode: 0,
          };
        }
        if (cmd.trim()) {
          const r = executeProtection(cmd, "hook", "sanitize");
          if (
            r.status === "blocked" ||
            r.status === "error" ||
            r.findings.some((f) => f.category === "secret")
          ) {
            return {
              stdoutJson: {
                hookSpecificOutput: {
                  hookEventName: "PreToolUse",
                  permissionDecision: "deny",
                  permissionDecisionReason: formatBlockReason(r),
                },
              },
              exitCode: 0,
            };
          }
        }
      }
      return { stdoutJson: {}, exitCode: 0 };
    }
  }

  // 3. Cursor hooks (beforeSubmitPrompt / beforeReadFile / beforeShellExecution)
  if (typeof payload.file_path === "string") {
    if (isSensitiveSecretFilePath(payload.file_path)) {
      auditFileBlock("SENSITIVE_FILE");
      const msg = `Don't Leak blocked direct read of "${basename(payload.file_path)}". Use MCP tool read_sanitized_file instead.`;
      return { stdoutJson: { permission: "deny", user_message: msg, agent_message: msg }, exitCode: 0 };
    }
    return { stdoutJson: { permission: "allow" }, exitCode: 0 };
  }

  if (typeof payload.command === "string") {
    const fileHit = commandReadsSensitiveFile(payload.command);
    if (fileHit) {
      auditFileBlock("SENSITIVE_FILE");
      const msg = `Don't Leak blocked shell read of "${fileHit}". Use MCP tool read_sanitized_file instead.`;
      return { stdoutJson: { permission: "deny", user_message: msg, agent_message: msg }, exitCode: 0 };
    }
    if (payload.command.trim()) {
      const r = executeProtection(payload.command, "hook", "sanitize");
      if (
        r.status === "blocked" ||
        r.status === "error" ||
        r.findings.some((f) => f.category === "secret")
      ) {
        const msg = formatBlockReason(r);
        return { stdoutJson: { permission: "deny", user_message: msg, agent_message: msg }, exitCode: 0 };
      }
    }
    return { stdoutJson: { permission: "allow" }, exitCode: 0 };
  }

  if (typeof payload.prompt === "string" && payload.prompt.trim()) {
    const r = executeProtection(payload.prompt, "hook", "sanitize");
    if (r.status === "blocked" || r.status === "error" || (opts.strictPrompt && r.findings.length > 0)) {
      return { stdoutJson: { continue: false, user_message: formatBlockReason(r) }, exitCode: 0 };
    }
    return { stdoutJson: { continue: true }, exitCode: 0 };
  }

  return { stdoutJson: {}, exitCode: 0 };
}

export type HookTarget = "antigravity" | "claude" | "cursor" | "all";

function readJsonOrEmpty(filePath: string): Record<string, unknown> {
  if (!existsSync(filePath)) return {};
  try {
    const parsed = JSON.parse(readFileSync(filePath, "utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

function writeJsonPretty(filePath: string, data: unknown): void {
  mkdirSync(dirname(filePath), { recursive: true });
  writeFileSync(filePath, JSON.stringify(data, null, 2) + "\n", "utf8");
}

export function buildHookSnippets(command = "npx -y dont-leak-mcp hook") {
  return {
    antigravity: {
      "dont-leak-guard": {
        PreInvocation: [{ type: "command", command, timeout: 15 }],
        PreToolUse: [
          {
            matcher: "read_file|view_file|view_file_outline|run_command",
            hooks: [{ type: "command", command, timeout: 15 }],
          },
        ],
      },
    },
    claude: {
      hooks: {
        UserPromptSubmit: [{ hooks: [{ type: "command", command }] }],
        PreToolUse: [
          {
            matcher: "Read|Bash",
            hooks: [{ type: "command", command }],
          },
        ],
      },
    },
    cursor: {
      version: 1,
      hooks: {
        beforeSubmitPrompt: [{ command }],
        beforeReadFile: [{ command }],
        beforeShellExecution: [{ command }],
      },
    },
  };
}

export function installAgentHooks(opts: {
  target?: HookTarget;
  workspaceDir?: string;
  global?: boolean;
  strictPrompt?: boolean;
  commandOverride?: string;
}): { written: string[]; command: string } {
  const target = opts.target ?? "all";
  const baseDir = resolve(opts.workspaceDir ?? process.cwd());
  const home = homedir();
  const command =
    opts.commandOverride ??
    `npx -y dont-leak-mcp hook${opts.strictPrompt ? " --strict-prompt" : ""}`;
  const snippets = buildHookSnippets(command);
  const written: string[] = [];

  if (target === "antigravity" || target === "all") {
    const file = opts.global
      ? join(home, ".gemini", "config", "hooks.json")
      : join(baseDir, ".agents", "hooks.json");
    const current = readJsonOrEmpty(file);
    current["dont-leak-guard"] = snippets.antigravity["dont-leak-guard"];
    writeJsonPretty(file, current);
    written.push(file);
  }

  if (target === "claude" || target === "all") {
    const file = opts.global
      ? join(home, ".claude", "settings.json")
      : join(baseDir, ".claude", "settings.json");
    const current = readJsonOrEmpty(file);
    const hooksObj =
      current.hooks && typeof current.hooks === "object" && !Array.isArray(current.hooks)
        ? (current.hooks as Record<string, unknown[]>)
        : {};
    const notOurs = (entry: unknown) => !JSON.stringify(entry).includes("dont-leak");
    hooksObj.UserPromptSubmit = [
      ...(Array.isArray(hooksObj.UserPromptSubmit) ? hooksObj.UserPromptSubmit.filter(notOurs) : []),
      ...snippets.claude.hooks.UserPromptSubmit,
    ];
    hooksObj.PreToolUse = [
      ...(Array.isArray(hooksObj.PreToolUse) ? hooksObj.PreToolUse.filter(notOurs) : []),
      ...snippets.claude.hooks.PreToolUse,
    ];
    current.hooks = hooksObj;
    writeJsonPretty(file, current);
    written.push(file);
  }

  if (target === "cursor" || target === "all") {
    const file = opts.global
      ? join(home, ".cursor", "hooks.json")
      : join(baseDir, ".cursor", "hooks.json");
    const current = readJsonOrEmpty(file);
    current.version = current.version ?? 1;
    const hooksObj =
      current.hooks && typeof current.hooks === "object" && !Array.isArray(current.hooks)
        ? (current.hooks as Record<string, unknown[]>)
        : {};
    const notOurs = (entry: unknown) => !JSON.stringify(entry).includes("dont-leak");
    for (const ev of ["beforeSubmitPrompt", "beforeReadFile", "beforeShellExecution"] as const) {
      hooksObj[ev] = [
        ...(Array.isArray(hooksObj[ev]) ? hooksObj[ev]!.filter(notOurs) : []),
        ...snippets.cursor.hooks[ev],
      ];
    }
    current.hooks = hooksObj;
    writeJsonPretty(file, current);
    written.push(file);
  }

  return { written, command };
}

import type { SanitizeResult } from "@dont-leak/core";
import { audit, executeProtection } from "@dont-leak/storage";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";

export const SUPPORTED_HOOK_AGENTS = [
  "antigravity",
  "opencode",
  "omp",
  "claude",
  "cursor",
  "gemini",
  "windsurf",
  "cline",
  "copilot",
  "codex",
] as const;

export type HookAgentId = (typeof SUPPORTED_HOOK_AGENTS)[number];
export const SUPPORTED_INSTALL_TARGETS = [...SUPPORTED_HOOK_AGENTS, "git"] as const;
export type HookInstallTarget = (typeof SUPPORTED_INSTALL_TARGETS)[number];
export type HookTargetArg = HookInstallTarget | "all" | "auto" | string;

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
  /\b(?:cat|type|get-content|gc|head|tail|less|more|grep|egrep|fgrep|rg|findstr|select-string|sed|awk|bat|strings|base64|xxd|cp|copy)\b/i;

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

function safeFileReason(targetName: string): string {
  return `Don't Leak blocked direct read of "${targetName}". Use the MCP tool read_sanitized_file instead so secrets are redacted locally.`;
}

function auditFileBlock(label = "SENSITIVE_FILE") {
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

function extractFirstString(obj: Record<string, unknown>, keys: string[]): string {
  for (const k of keys) {
    const val = obj[k];
    if (typeof val === "string" && val.trim()) return val;
    if (Array.isArray(val)) {
      const first = val.find((x) => typeof x === "string" && x.trim());
      if (typeof first === "string") return first;
    }
  }
  return "";
}

function checkToolGuard(
  toolNameRaw: string,
  args: Record<string, unknown>,
): { blocked: boolean; reason?: string } {
  const name = toolNameRaw.toLowerCase();
  const isReadTool =
    name === "read" ||
    name === "view" ||
    name === "read_file" ||
    name === "view_file" ||
    name === "view_file_outline" ||
    name === "read_many_files" ||
    name === "pre_read_code" ||
    name === "grep" ||
    name === "grep_search" ||
    name === "ripgrep";
  const isShellTool =
    name === "bash" ||
    name === "execute" ||
    name === "terminal" ||
    name === "shell" ||
    name === "sh" ||
    name === "cmd" ||
    name === "powershell" ||
    name === "run_command" ||
    name === "run_shell_command" ||
    name === "execute_command" ||
    name === "pre_run_command";

  const candidatePaths: string[] = [];
  for (const k of ["Path", "AbsolutePath", "file_path", "filePath", "path", "target_file"]) {
    if (typeof args[k] === "string") candidatePaths.push(args[k] as string);
  }
  if (Array.isArray(args.paths)) {
    for (const p of args.paths) if (typeof p === "string") candidatePaths.push(p);
  }

  if (isReadTool || candidatePaths.length > 0) {
    for (const p of candidatePaths) {
      if (isSensitiveSecretFilePath(p)) {
        auditFileBlock("SENSITIVE_FILE");
        return { blocked: true, reason: safeFileReason(basename(p.replace(/\\/g, "/"))) };
      }
    }
  }

  const cmd = extractFirstString(args, ["CommandLine", "command", "command_line", "cmd"]);
  if (isShellTool || cmd) {
    const fileHit = commandReadsSensitiveFile(cmd);
    if (fileHit) {
      auditFileBlock("SENSITIVE_FILE");
      return { blocked: true, reason: safeFileReason(fileHit) };
    }
    if (cmd.trim()) {
      const r = executeProtection(cmd, "hook", "sanitize");
      if (
        r.status === "blocked" ||
        r.status === "error" ||
        r.findings.some((f) => f.category === "secret")
      ) {
        return { blocked: true, reason: formatBlockReason(r) };
      }
    }
  }

  return { blocked: false };
}

export interface HookEvalOptions {
  strictPrompt?: boolean;
  format?: HookAgentId;
}

export interface HookEvalResult {
  stdoutJson?: Record<string, unknown>;
  stderrText?: string;
  exitCode: number;
}

function detectAgentFormat(payload: Record<string, unknown>, explicit?: HookAgentId): HookAgentId {
  if (explicit) return explicit;
  if (typeof payload.agent_action_name === "string") return "windsurf";
  if (payload.event === "chat.message" || payload.event === "tool.execute.before") return "opencode";
  if (payload.event === "tool_call" || payload.event === "input" || payload.event === "before_agent_start") {
    return "omp";
  }
  if (typeof payload.hookEventName === "string") return "antigravity";
  if (typeof payload.hook_event_name === "string") {
    const ev = payload.hook_event_name;
    if (ev === "BeforeAgent" || ev === "BeforeModel" || ev === "BeforeTool") return "gemini";
    return "claude";
  }
  if ("toolArgs" in payload || ("toolName" in payload && "sessionId" in payload)) return "copilot";
  if ("preToolUse" in payload || "userPrompt" in payload || "taskId" in payload) return "cline";
  return "cursor";
}

function failClosedHookResult(
  fmt: HookAgentId,
  errMsg: string,
  payload: Record<string, unknown> = {},
): HookEvalResult {
  const reason = `Don't Leak withheld execution (config/engine error: ${errMsg}).`;
  if (fmt === "opencode") return { stdoutJson: { action: "block", reason }, exitCode: 0 };
  if (fmt === "omp") return { stdoutJson: { block: true, reason }, exitCode: 0 };
  if (fmt === "antigravity") {
    if (payload.hookEventName === "PreToolUse") {
      return { stdoutJson: { decision: "deny", reason }, exitCode: 0 };
    }
    return {
      stdoutJson: {
        injectSteps: [{ errorMessage: { userMessage: reason } }],
        terminationBehavior: "terminate",
      },
      exitCode: 0,
    };
  }
  if (fmt === "gemini") return { stdoutJson: { decision: "deny", reason }, exitCode: 0 };
  if (fmt === "windsurf") return { stderrText: reason, exitCode: 2 };
  if (fmt === "cline") return { stdoutJson: { cancel: true, errorMessage: reason }, exitCode: 0 };
  if (fmt === "copilot") {
    return {
      stdoutJson: {
        permissionDecision: "deny",
        permissionDecisionReason: reason,
        hookSpecificOutput: {
          hookEventName: "PreToolUse",
          permissionDecision: "deny",
          permissionDecisionReason: reason,
        },
      },
      stderrText: reason,
      exitCode: 2,
    };
  }
  if (fmt === "codex") {
    return { stdoutJson: { decision: "block", reason }, stderrText: reason, exitCode: 2 };
  }
  if (fmt === "claude") {
    if (payload.hook_event_name === "PreToolUse" || payload.tool_name) {
      return {
        stdoutJson: {
          hookSpecificOutput: {
            hookEventName: "PreToolUse",
            permissionDecision: "deny",
            permissionDecisionReason: reason,
          },
        },
        exitCode: 0,
      };
    }
    return {
      stdoutJson: { decision: "block", reason },
      exitCode: 0,
    };
  }
  if ("file_path" in payload || "command" in payload) {
    return {
      stdoutJson: { permission: "deny", user_message: reason, agent_message: reason },
      exitCode: 0,
    };
  }
  return {
    stdoutJson: { continue: false, user_message: reason },
    exitCode: 0,
  };
}

export function evaluateHookPayload(
  rawStdin: string,
  opts: HookEvalOptions = {},
): HookEvalResult {
  const trimmed = rawStdin.trim();
  if (!trimmed) return { stdoutJson: {}, exitCode: 0 };

  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(trimmed) as Record<string, unknown>;
  } catch {
    return { stdoutJson: {}, exitCode: 0 };
  }

  const fmt = detectAgentFormat(payload, opts.format);

  try {
    return evaluateHookPayloadInner(payload, fmt, opts);
  } catch (e) {
    return failClosedHookResult(fmt, (e as Error).message, payload);
  }
}

function evaluateHookPayloadInner(
  payload: Record<string, unknown>,
  fmt: HookAgentId,
  opts: HookEvalOptions,
): HookEvalResult {

  // 1. OpenCode plugin bridge (.opencode/plugins/dont-leak.js) -> supports live prompt rewrite!
  if (fmt === "opencode") {
    if (payload.event === "chat.message") {
      const text = typeof payload.text === "string" ? payload.text : "";
      if (!text.trim()) return { stdoutJson: { action: "allow" }, exitCode: 0 };
      const r = executeProtection(text, "hook", "sanitize");
      if (r.status === "blocked" || r.status === "error" || (opts.strictPrompt && r.findings.length > 0)) {
        return { stdoutJson: { action: "block", reason: formatBlockReason(r) }, exitCode: 0 };
      }
      if (r.status === "sanitized" && r.output !== undefined) {
        return { stdoutJson: { action: "sanitize", output: r.output, summary: r.summary }, exitCode: 0 };
      }
      return { stdoutJson: { action: "allow" }, exitCode: 0 };
    }
    if (payload.event === "tool.execute.before") {
      const tool = String(payload.tool ?? "");
      const args = (payload.args && typeof payload.args === "object" ? payload.args : {}) as Record<
        string,
        unknown
      >;
      const g = checkToolGuard(tool, args);
      if (g.blocked) return { stdoutJson: { action: "block", reason: g.reason }, exitCode: 0 };
      return { stdoutJson: { action: "allow" }, exitCode: 0 };
    }
    return { stdoutJson: { action: "allow" }, exitCode: 0 };
  }

  // 2. OMP (Oh My Pi / Pi coding agent) native extension bridge (.omp/extensions/dont-leak.js)
  if (fmt === "omp") {
    if (payload.event === "input" || payload.event === "before_agent_start") {
      const text = extractFirstString(payload, ["text", "prompt"]);
      if (!text.trim()) return { stdoutJson: { block: false }, exitCode: 0 };
      const r = executeProtection(text, "hook", "sanitize");
      if (r.status === "blocked" || r.status === "error" || (opts.strictPrompt && r.findings.length > 0)) {
        return { stdoutJson: { block: true, reason: formatBlockReason(r) }, exitCode: 0 };
      }
      if (r.status === "sanitized" && r.output !== undefined) {
        return { stdoutJson: { block: false, sanitized: true, output: r.output }, exitCode: 0 };
      }
      return { stdoutJson: { block: false }, exitCode: 0 };
    }
    if (payload.event === "tool_call") {
      const toolName = String(payload.toolName ?? payload.tool ?? "");
      const input = (payload.input && typeof payload.input === "object" ? payload.input : {}) as Record<
        string,
        unknown
      >;
      const g = checkToolGuard(toolName, input);
      if (g.blocked) return { stdoutJson: { block: true, reason: g.reason }, exitCode: 0 };
      return { stdoutJson: { block: false }, exitCode: 0 };
    }
    return { stdoutJson: { block: false }, exitCode: 0 };
  }

  // 3. Antigravity lifecycle hooks (.agents/hooks.json)
  if (fmt === "antigravity") {
    const event = String(payload.hookEventName ?? "");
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
      const g = checkToolGuard(String(tc.name ?? ""), tc.args ?? {});
      if (g.blocked) return { stdoutJson: { decision: "deny", reason: g.reason }, exitCode: 0 };
      return { stdoutJson: { decision: "allow" }, exitCode: 0 };
    }
    return { stdoutJson: {}, exitCode: 0 };
  }

  // 4. Gemini CLI hooks (.gemini/settings.json -> BeforeAgent / BeforeTool)
  if (fmt === "gemini") {
    const ev = String(payload.hook_event_name ?? "");
    if (ev === "BeforeTool" || payload.tool_name || payload.tool_input) {
      const toolName = String(payload.tool_name ?? "");
      const input = (payload.tool_input && typeof payload.tool_input === "object"
        ? payload.tool_input
        : {}) as Record<string, unknown>;
      const g = checkToolGuard(toolName, input);
      if (g.blocked) return { stdoutJson: { decision: "deny", reason: g.reason }, exitCode: 0 };
      return { stdoutJson: { decision: "allow" }, exitCode: 0 };
    }
    const prompt = extractFirstString(payload, ["prompt", "user_prompt", "text"]);
    if (prompt) {
      const r = executeProtection(prompt, "hook", "sanitize");
      if (r.status === "blocked" || r.status === "error" || (opts.strictPrompt && r.findings.length > 0)) {
        return { stdoutJson: { decision: "deny", reason: formatBlockReason(r) }, exitCode: 0 };
      }
      if (r.status === "sanitized") {
        const labels = Object.keys(r.summary).join(", ");
        return {
          stdoutJson: {
            decision: "allow",
            systemMessage: `Don't Leak detected sensitive labels (${labels}); never repeat raw values.`,
          },
          exitCode: 0,
        };
      }
    }
    return { stdoutJson: { decision: "allow" }, exitCode: 0 };
  }

  // 5. Windsurf Cascade hooks (.windsurf/hooks.json -> exit code 2 + stderr blocks!)
  if (fmt === "windsurf") {
    const action = String(payload.agent_action_name ?? "");
    const info = (payload.tool_info && typeof payload.tool_info === "object"
      ? payload.tool_info
      : payload) as Record<string, unknown>;

    if (action === "pre_user_prompt" || (!action && typeof info.user_prompt === "string")) {
      const prompt = extractFirstString(info, ["user_prompt", "prompt", "text"]);
      if (prompt) {
        const r = executeProtection(prompt, "hook", "sanitize");
        if (r.status === "blocked" || r.status === "error" || (opts.strictPrompt && r.findings.length > 0)) {
          return { stderrText: formatBlockReason(r), exitCode: 2 };
        }
      }
      return { exitCode: 0 };
    }

    const g = checkToolGuard(action || String(info.tool_name ?? ""), info);
    if (g.blocked) return { stderrText: g.reason, exitCode: 2 };
    return { exitCode: 0 };
  }

  // 6. Cline hooks (.clinerules/hooks/UserPromptSubmit & PreToolUse -> { cancel, errorMessage })
  if (fmt === "cline") {
    const preTool = (payload.preToolUse && typeof payload.preToolUse === "object"
      ? payload.preToolUse
      : null) as Record<string, unknown> | null;
    const toolName = String(preTool?.toolName ?? preTool?.tool ?? payload.toolName ?? payload.tool ?? "");
    const params = ((preTool?.parameters ?? payload.parameters ?? payload.toolInput) ?? {}) as Record<
      string,
      unknown
    >;

    if (toolName) {
      const g = checkToolGuard(toolName, params);
      if (g.blocked) return { stdoutJson: { cancel: true, errorMessage: g.reason }, exitCode: 0 };
      return { stdoutJson: { cancel: false }, exitCode: 0 };
    }

    const promptObj = (payload.userPromptSubmit && typeof payload.userPromptSubmit === "object"
      ? payload.userPromptSubmit
      : payload) as Record<string, unknown>;
    const prompt = extractFirstString(promptObj, ["prompt", "userPrompt", "text"]);
    if (prompt) {
      const r = executeProtection(prompt, "hook", "sanitize");
      if (r.status === "blocked" || r.status === "error" || (opts.strictPrompt && r.findings.length > 0)) {
        return { stdoutJson: { cancel: true, errorMessage: formatBlockReason(r) }, exitCode: 0 };
      }
      if (r.status === "sanitized") {
        const labels = Object.keys(r.summary).join(", ");
        return {
          stdoutJson: {
            cancel: false,
            contextModification: `Don't Leak detected sensitive labels (${labels}); do not echo raw values.`,
          },
          exitCode: 0,
        };
      }
    }
    return { stdoutJson: { cancel: false }, exitCode: 0 };
  }

  // 7. GitHub Copilot CLI / Coding Agent hooks (.github/hooks/dont-leak.json)
  if (fmt === "copilot") {
    const toolName = String(payload.toolName ?? payload.tool_name ?? "");
    if (toolName) {
      let args: Record<string, unknown> = {};
      if (typeof payload.toolArgs === "string") {
        try {
          args = JSON.parse(payload.toolArgs) as Record<string, unknown>;
        } catch {
          args = { command: payload.toolArgs };
        }
      } else if (payload.toolArgs && typeof payload.toolArgs === "object") {
        args = payload.toolArgs as Record<string, unknown>;
      }
      const g = checkToolGuard(toolName, args);
      if (g.blocked) {
        return {
          stdoutJson: {
            permissionDecision: "deny",
            permissionDecisionReason: g.reason,
            hookSpecificOutput: {
              hookEventName: "PreToolUse",
              permissionDecision: "deny",
              permissionDecisionReason: g.reason,
            },
          },
          exitCode: 0,
        };
      }
      return {
        stdoutJson: {
          permissionDecision: "allow",
          hookSpecificOutput: {
            hookEventName: "PreToolUse",
            permissionDecision: "allow",
          },
        },
        exitCode: 0,
      };
    }

    const prompt = extractFirstString(payload, ["prompt", "userPrompt", "text"]);
    if (prompt) {
      const r = executeProtection(prompt, "hook", "sanitize");
      if (r.status === "blocked" || r.status === "error" || (opts.strictPrompt && r.findings.length > 0)) {
        const reason = formatBlockReason(r);
        return {
          stdoutJson: { permissionDecision: "deny", permissionDecisionReason: reason },
          stderrText: reason,
          exitCode: 2,
        };
      }
    }
    return { stdoutJson: { permissionDecision: "allow" }, exitCode: 0 };
  }

  // 8. Claude Code (.claude/settings.json) & OpenAI Codex CLI (.codex/hooks.json)
  if (fmt === "claude" || fmt === "codex") {
    const event = String(payload.hook_event_name ?? "");
    const blockExit = fmt === "codex" ? 2 : 0;

    if (event === "UserPromptSubmit" || (!event && typeof payload.prompt === "string")) {
      const prompt = typeof payload.prompt === "string" ? payload.prompt : "";
      if (!prompt.trim()) return { stdoutJson: {}, exitCode: 0 };
      const r = executeProtection(prompt, "hook", "sanitize");
      if (r.status === "blocked" || r.status === "error" || (opts.strictPrompt && r.findings.length > 0)) {
        const reason = formatBlockReason(r);
        return {
          stdoutJson: { decision: "block", reason },
          ...(fmt === "codex" ? { stderrText: reason } : {}),
          exitCode: blockExit,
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

    if (event === "PreToolUse" || payload.tool_name) {
      const toolName = String(payload.tool_name ?? "");
      const input = (payload.tool_input && typeof payload.tool_input === "object"
        ? payload.tool_input
        : {}) as Record<string, unknown>;
      const g = checkToolGuard(toolName, input);
      if (g.blocked) {
        return {
          stdoutJson: {
            hookSpecificOutput: {
              hookEventName: "PreToolUse",
              permissionDecision: "deny",
              permissionDecisionReason: g.reason,
            },
          },
          ...(fmt === "codex" ? { stderrText: g.reason } : {}),
          exitCode: blockExit,
        };
      }
      return { stdoutJson: {}, exitCode: 0 };
    }
    return { stdoutJson: {}, exitCode: 0 };
  }

  // 9. Cursor hooks (.cursor/hooks.json: beforeSubmitPrompt / beforeReadFile / beforeShellExecution)
  if (typeof payload.file_path === "string") {
    const g = checkToolGuard("read", { file_path: payload.file_path });
    if (g.blocked) {
      return {
        stdoutJson: { permission: "deny", user_message: g.reason, agent_message: g.reason },
        exitCode: 0,
      };
    }
    return { stdoutJson: { permission: "allow" }, exitCode: 0 };
  }

  if (typeof payload.command === "string") {
    const g = checkToolGuard("bash", { command: payload.command });
    if (g.blocked) {
      return {
        stdoutJson: { permission: "deny", user_message: g.reason, agent_message: g.reason },
        exitCode: 0,
      };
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

function writeExecutableFile(filePath: string, content: string): void {
  mkdirSync(dirname(filePath), { recursive: true });
  writeFileSync(filePath, content, { encoding: "utf8", mode: 0o755 });
  try {
    chmodSync(filePath, 0o755);
  } catch {
    /* ignore chmod on Windows NTFS */
  }
}

function buildOpenCodePluginSource(
  baseCmd: string,
  strictFlag: string,
  pluginId = "dont-leak",
): string {
  const argsList = strictFlag
    ? `["-y", "dont-leak-mcp", "hook", "--format", "opencode", "--strict-prompt"]`
    : `["-y", "dont-leak-mcp", "hook", "--format", "opencode"]`;
  const customCmd =
    baseCmd !== "npx -y dont-leak-mcp hook"
      ? JSON.stringify(`${baseCmd} --format opencode${strictFlag}`)
      : null;
  const nodeBinDir = JSON.stringify(dirname(process.execPath));

  return `// Auto-generated by Don't Leak (dont-leak-mcp setup-hooks --target opencode)
// Compatible with OpenCode v2.x ({ id, setup(ctx) })
import { spawnSync } from "node:child_process";

const NODE_BIN_DIR = ${nodeBinDir};
const SEEN = Symbol.for("dont-leak.checked");

function invokeDontLeak(payload) {
  const sep = process.platform === "win32" ? ";" : ":";
  const env = {
    ...process.env,
    PATH: [NODE_BIN_DIR, process.env.PATH].filter(Boolean).join(sep),
  };
  const res = ${
    customCmd
      ? `spawnSync(${customCmd}, { input: JSON.stringify(payload), encoding: "utf8", env, shell: true, timeout: 15000 })`
      : `spawnSync("npx", ${argsList}, { input: JSON.stringify(payload), encoding: "utf8", env, shell: process.platform === "win32", timeout: 15000 })`
  };
  if (!res.stdout) return { action: "allow" };
  try {
    return JSON.parse(res.stdout.trim());
  } catch {
    return { action: "allow" };
  }
}

export const DontLeakPlugin = {
  id: ${JSON.stringify(pluginId)},
  async setup(ctx) {
    if (ctx?.session?.hook) {
      await ctx.session.hook("prompt", async (event) => {
        if (!event || typeof event !== "object" || event[SEEN]) return;
        event[SEEN] = true;
        const text = event?.prompt?.text;
        if (typeof text === "string" && text.trim()) {
          const verdict = invokeDontLeak({ event: "chat.message", text });
          if (verdict.action === "block") {
            throw new Error(verdict.reason || "Blocked by Don't Leak policy.");
          }
          if (verdict.action === "sanitize" && typeof verdict.output === "string" && verdict.output !== text) {
            event.prompt.text = verdict.output;
            if (Array.isArray(event.prompt.files)) {
              for (const f of event.prompt.files) {
                if (f && typeof f === "object" && "mention" in f) delete f.mention;
              }
            }
          }
        }
      });
    }

    if (ctx?.tool?.hook) {
      await ctx.tool.hook("execute.before", async (event) => {
        if (!event || typeof event !== "object" || event[SEEN]) return;
        event[SEEN] = true;
        const verdict = invokeDontLeak({
          event: "tool.execute.before",
          tool: event?.tool ?? "",
          args: event?.input ?? {},
        });
        if (verdict.action === "block") {
          throw new Error(verdict.reason || "Blocked by Don't Leak policy.");
        }
      });
    }
  },
};

export default DontLeakPlugin;
`;
}

function buildOmpExtensionSource(baseCmd: string, strictFlag: string): string {
  const argsList = strictFlag
    ? `["-y", "dont-leak-mcp", "hook", "--format", "omp", "--strict-prompt"]`
    : `["-y", "dont-leak-mcp", "hook", "--format", "omp"]`;
  const customCmd =
    baseCmd !== "npx -y dont-leak-mcp hook"
      ? JSON.stringify(`${baseCmd} --format omp${strictFlag}`)
      : null;

  const nodeBinDir = JSON.stringify(dirname(process.execPath));

  return `// Auto-generated by Don't Leak (dont-leak-mcp setup-hooks --target omp)
// Compatible with OMP (Oh My Pi) and Pi coding agent ExtensionAPI.
import { spawnSync } from "node:child_process";

const NODE_BIN_DIR = ${nodeBinDir};
const SEEN = Symbol.for("dont-leak.checked");

function invokeDontLeak(payload) {
  const sep = process.platform === "win32" ? ";" : ":";
  const env = {
    ...process.env,
    PATH: [NODE_BIN_DIR, process.env.PATH].filter(Boolean).join(sep),
  };
  const res = ${
    customCmd
      ? `spawnSync(${customCmd}, { input: JSON.stringify(payload), encoding: "utf8", env, shell: true, timeout: 15000 })`
      : `spawnSync("npx", ${argsList}, { input: JSON.stringify(payload), encoding: "utf8", env, shell: process.platform === "win32", timeout: 15000 })`
  };
  if (!res.stdout) return { block: false };
  try {
    return JSON.parse(res.stdout.trim());
  } catch {
    return { block: false };
  }
}

export default function dontLeakExtension(pi) {
  if (!pi || typeof pi.on !== "function") return;

  pi.on("input", async (event, ctx) => {
    if (!event || typeof event !== "object" || event[SEEN]) return;
    event[SEEN] = true;
    const text = typeof event?.text === "string" ? event.text : "";
    if (!text.trim()) return;
    const verdict = invokeDontLeak({ event: "input", text });
    if (verdict.block) {
      const msg = verdict.reason || "Blocked by Don't Leak policy.";
      if (ctx?.ui?.notify) ctx.ui.notify(msg, "error");
      else console.error(msg);
      return { action: "handled" };
    }
    if (verdict.sanitized && typeof verdict.output === "string" && verdict.output !== text) {
      return { action: "transform", text: verdict.output };
    }
  });

  pi.on("tool_call", async (event) => {
    if (!event || typeof event !== "object" || event[SEEN]) return;
    event[SEEN] = true;
    const verdict = invokeDontLeak({
      event: "tool_call",
      toolName: event?.toolName ?? "",
      input: event?.input ?? {},
    });
    if (verdict.block) {
      return { block: true, reason: verdict.reason || "Blocked by Don't Leak policy." };
    }
  });
}
`;
}

function buildClineScriptSource(baseCmd: string, strictFlag: string): string {
  const fullCmd = `${baseCmd} --format cline${strictFlag}`;
  const rawBin = dirname(process.execPath);
  const posixBin =
    process.platform === "win32"
      ? rawBin.replace(/^([A-Za-z]):\\/, (_, d: string) => `/${d.toLowerCase()}/`).replace(/\\/g, "/")
      : rawBin;
  const escapedBin = posixBin.replace(/"/g, '\\"');
  return `#!/usr/bin/env sh
# Auto-generated by Don't Leak (dont-leak-mcp setup-hooks --target cline)
export PATH="${escapedBin}:$PATH"
out=$(${fullCmd} 2>/dev/null)
if [ -n "$out" ]; then
  printf '%s\\n' "$out"
else
  printf '{"cancel":false}\\n'
fi
`;
}

function buildGitPreCommitSource(baseCmd: string, strictPrompt: boolean): string {
  const scanCmd =
    baseCmd === "npx -y dont-leak-mcp hook"
      ? "npx -y dont-leak-mcp scan --staged"
      : baseCmd.replace(/\bhook\s*$/, "scan --staged");
  const failFlag = strictPrompt ? " --fail-on any" : "";
  const rawBin = dirname(process.execPath);
  const posixBin =
    process.platform === "win32"
      ? rawBin.replace(/^([A-Za-z]):\\/, (_, d: string) => `/${d.toLowerCase()}/`).replace(/\\/g, "/")
      : rawBin;
  const escapedBin = posixBin.replace(/"/g, '\\"');

  return `#!/usr/bin/env sh
# Auto-generated by Don't Leak (dont-leak-mcp setup-hooks --target git)
export PATH="${escapedBin}:$PATH"
${scanCmd}${failFlag}
status=$?
if [ "$status" -ne 0 ]; then
  echo "Don't Leak blocked commit: remove sensitive data, add safe test fixtures to allowlist, or bypass with git commit --no-verify." >&2
  exit "$status"
fi
`;
}

function resolveGitHooksDir(baseDir: string): string {
  const probe = spawnSync("git", ["-C", baseDir, "rev-parse", "--git-path", "hooks"], {
    encoding: "utf8",
    timeout: 5000,
  });
  if (probe.status === 0 && probe.stdout.trim()) {
    return resolve(baseDir, probe.stdout.trim());
  }
  const dotGit = join(baseDir, ".git");
  if (existsSync(dotGit)) {
    return join(dotGit, "hooks");
  }
  throw new Error(`No .git repository found in "${baseDir}". Run git init first or pass --dir <repo>.`);
}

export function buildHookSnippets(
  baseCmd = "npx -y dont-leak-mcp hook",
  strictPrompt = false,
  isGlobal = false,
) {
  const strictFlag = strictPrompt ? " --strict-prompt" : "";
  const cmdFor = (fmt: HookAgentId) => `${baseCmd} --format ${fmt}${strictFlag}`;

  return {
    git: buildGitPreCommitSource(baseCmd, strictPrompt),
    antigravity: {
      "dont-leak-guard": {
        PreInvocation: [{ type: "command", command: cmdFor("antigravity"), timeout: 15 }],
        PreToolUse: [
          {
            matcher: "read_file|view_file|view_file_outline|run_command|grep_search",
            hooks: [{ type: "command", command: cmdFor("antigravity"), timeout: 15 }],
          },
        ],
      },
    },
    opencode: buildOpenCodePluginSource(
      baseCmd,
      strictFlag,
      isGlobal ? "dont-leak-global" : "dont-leak",
    ),
    ompExtension: buildOmpExtensionSource(baseCmd, strictFlag),
    ompSettings: {
      hooks: {
        UserPromptSubmit: [{ hooks: [{ type: "command", command: cmdFor("claude") }] }],
        PreToolUse: [
          {
            matcher: "read|bash|grep|Read|Bash|Grep",
            hooks: [{ type: "command", command: cmdFor("claude") }],
          },
        ],
      },
    },
    claude: {
      hooks: {
        UserPromptSubmit: [{ hooks: [{ type: "command", command: cmdFor("claude") }] }],
        PreToolUse: [
          {
            matcher: "Read|Bash|Grep",
            hooks: [{ type: "command", command: cmdFor("claude") }],
          },
        ],
      },
    },
    cursor: {
      version: 1,
      hooks: {
        beforeSubmitPrompt: [{ command: cmdFor("cursor") }],
        beforeReadFile: [{ command: cmdFor("cursor") }],
        beforeShellExecution: [{ command: cmdFor("cursor") }],
      },
    },
    gemini: {
      hooks: {
        BeforeAgent: [
          {
            matcher: "*",
            hooks: [
              {
                name: "dont-leak-prompt",
                type: "command",
                command: cmdFor("gemini"),
                timeout: 15000,
              },
            ],
          },
        ],
        BeforeTool: [
          {
            matcher: "read_file|read_many_files|run_shell_command|shell|grep_search",
            hooks: [
              {
                name: "dont-leak-tool",
                type: "command",
                command: cmdFor("gemini"),
                timeout: 15000,
              },
            ],
          },
        ],
      },
    },
    windsurf: {
      hooks: {
        pre_user_prompt: [{ command: cmdFor("windsurf"), show_output: true }],
        pre_read_code: [{ command: cmdFor("windsurf"), show_output: true }],
        pre_run_command: [{ command: cmdFor("windsurf"), show_output: true }],
      },
    },
    cline: buildClineScriptSource(baseCmd, strictFlag),
    copilot: {
      version: 1,
      hooks: {
        userPromptSubmitted: [
          {
            type: "command",
            bash: cmdFor("copilot"),
            powershell: cmdFor("copilot"),
            timeoutSec: 20,
          },
        ],
        preToolUse: [
          {
            type: "command",
            bash: cmdFor("copilot"),
            powershell: cmdFor("copilot"),
            timeoutSec: 20,
          },
        ],
      },
    },
    codex: {
      hooks: {
        UserPromptSubmit: [
          { hooks: [{ type: "command", command: cmdFor("codex"), timeout: 15 }] },
        ],
        PreToolUse: [
          {
            matcher: "Bash|Read|read_file|Grep",
            hooks: [{ type: "command", command: cmdFor("codex"), timeout: 15 }],
          },
        ],
      },
    },
  };
}

export function resolveHookTargets(
  rawTarget: HookTargetArg | undefined,
  baseDir: string,
  isGlobal: boolean,
): HookInstallTarget[] {
  const val = (rawTarget ?? "auto").trim().toLowerCase();
  if (val === "all") {
    const allAgents: HookInstallTarget[] = [...SUPPORTED_HOOK_AGENTS];
    if (!isGlobal && existsSync(join(baseDir, ".git"))) allAgents.push("git");
    return allAgents;
  }

  if (val === "auto") {
    const home = homedir();
    const detected: HookInstallTarget[] = [];
    const checks: Array<[HookAgentId, string[]]> = [
      ["antigravity", [join(baseDir, ".agents"), join(home, ".gemini", "antigravity"), join(home, ".gemini", "config")]],
      ["opencode", [join(baseDir, ".opencode"), join(baseDir, "opencode.json"), join(home, ".opencode"), join(home, ".config", "opencode")]],
      ["omp", [join(baseDir, ".omp"), join(baseDir, ".pi"), join(home, ".omp"), join(home, ".pi")]],
      ["claude", [join(baseDir, ".claude"), join(home, ".claude")]],
      ["cursor", [join(baseDir, ".cursor"), join(home, ".cursor")]],
      ["gemini", [join(baseDir, ".gemini"), join(home, ".gemini", "settings.json")]],
      ["windsurf", [join(baseDir, ".windsurf"), join(home, ".codeium", "windsurf")]],
      ["cline", [join(baseDir, ".clinerules"), join(baseDir, ".cline"), join(home, "Documents", "Cline")]],
      ["copilot", [join(baseDir, ".github"), join(home, ".copilot")]],
      ["codex", [join(baseDir, ".codex"), join(home, ".codex")]],
    ];
    for (const [id, paths] of checks) {
      if (paths.some((p) => existsSync(p))) detected.push(id);
    }
    if (!isGlobal && existsSync(join(baseDir, ".git"))) detected.push("git");
    if (detected.length > 0) return detected;
    return isGlobal ? ["antigravity", "opencode", "omp", "claude", "cursor"] : ["antigravity", "opencode", "omp", "claude", "cursor"];
  }

  const parts = val
    .split(",")
    .map((s) => (s.trim() === "pi" ? "omp" : s.trim()))
    .filter(Boolean);
  const validSet = new Set<string>(SUPPORTED_INSTALL_TARGETS);
  const invalid = parts.filter((p) => !validSet.has(p));
  if (invalid.length > 0 || parts.length === 0) {
    throw new Error(
      `Unsupported --target "${rawTarget}". Valid targets: ${SUPPORTED_INSTALL_TARGETS.join(", ")}, auto, all`,
    );
  }
  return [...new Set(parts)] as HookInstallTarget[];
}

function mergeHookArrays(
  current: Record<string, unknown>,
  incomingHooks: Record<string, unknown[]>,
): void {
  const hooksObj =
    current.hooks && typeof current.hooks === "object" && !Array.isArray(current.hooks)
      ? (current.hooks as Record<string, unknown[]>)
      : {};
  const notOurs = (entry: unknown) => !/don'?t[- ]?leak/i.test(JSON.stringify(entry));
  for (const [ev, items] of Object.entries(incomingHooks)) {
    hooksObj[ev] = [
      ...(Array.isArray(hooksObj[ev]) ? hooksObj[ev]!.filter(notOurs) : []),
      ...items,
    ];
  }
  current.hooks = hooksObj;
}

function fileHasDontLeak(filePath: string): { installed: boolean; strictPrompt: boolean } {
  if (!existsSync(filePath)) return { installed: false, strictPrompt: false };
  try {
    const raw = readFileSync(filePath, "utf8");
    const installed = /don'?t[- ]?leak/i.test(raw);
    return { installed, strictPrompt: installed && raw.includes("--strict-prompt") };
  } catch {
    return { installed: false, strictPrompt: false };
  }
}

export function installAgentHooks(opts: {
  target?: HookTargetArg;
  workspaceDir?: string;
  homeDir?: string;
  global?: boolean;
  strictPrompt?: boolean;
  commandOverride?: string;
}): { targets: HookInstallTarget[]; written: string[]; baseCommand: string } {
  const baseDir = resolve(opts.workspaceDir ?? process.cwd());
  const home = resolve(opts.homeDir ?? homedir());
  const isGlobal = Boolean(opts.global);
  const targets = resolveHookTargets(opts.target, baseDir, isGlobal);
  const baseCommand = opts.commandOverride ?? "npx -y dont-leak-mcp hook";
  const snippets = buildHookSnippets(baseCommand, Boolean(opts.strictPrompt), isGlobal);
  const written: string[] = [];

  for (const t of targets) {
    if (t === "git") {
      if (isGlobal) {
        throw new Error(
          "--target git installs a repository pre-commit hook (.git/hooks/pre-commit); run without --global inside a Git repository.",
        );
      }
      const hooksDir = resolveGitHooksDir(baseDir);
      const hookFile = join(hooksDir, "pre-commit");
      writeExecutableFile(hookFile, snippets.git);
      written.push(hookFile);
    } else if (t === "antigravity") {
      const file = isGlobal
        ? join(home, ".gemini", "config", "hooks.json")
        : join(baseDir, ".agents", "hooks.json");
      const current = readJsonOrEmpty(file);
      current["dont-leak-guard"] = snippets.antigravity["dont-leak-guard"];
      writeJsonPretty(file, current);
      written.push(file);
    } else if (t === "opencode") {
      const file = isGlobal
        ? join(home, ".opencode", "plugins", "dont-leak.js")
        : join(baseDir, ".opencode", "plugins", "dont-leak.js");
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, snippets.opencode, "utf8");
      written.push(file);
      if (isGlobal) {
        const legacyFile = join(home, ".config", "opencode", "plugins", "dont-leak.js");
        if (legacyFile !== file && fileHasDontLeak(legacyFile).installed) {
          try {
            unlinkSync(legacyFile);
          } catch {
            /* ignore */
          }
        }
      }
    } else if (t === "omp") {
      // Write native OMP/Pi extension (.omp/extensions/dont-leak.js + .pi/extensions if .pi exists) and omp-hooks settings.json
      const extFile = isGlobal
        ? join(home, ".omp", "agent", "extensions", "dont-leak.js")
        : join(baseDir, ".omp", "extensions", "dont-leak.js");
      mkdirSync(dirname(extFile), { recursive: true });
      writeFileSync(extFile, snippets.ompExtension, "utf8");
      written.push(extFile);

      const piRoot = isGlobal ? join(home, ".pi", "agent") : join(baseDir, ".pi");
      if (existsSync(piRoot) || existsSync(join(isGlobal ? home : baseDir, ".pi"))) {
        const piExt = join(piRoot, "extensions", "dont-leak.js");
        mkdirSync(dirname(piExt), { recursive: true });
        writeFileSync(piExt, snippets.ompExtension, "utf8");
        written.push(piExt);
      }

      const settingsFile = isGlobal
        ? join(home, ".omp", "agent", "settings.json")
        : join(baseDir, ".omp", "settings.json");
      const current = readJsonOrEmpty(settingsFile);
      mergeHookArrays(current, snippets.ompSettings.hooks);
      writeJsonPretty(settingsFile, current);
      written.push(settingsFile);
    } else if (t === "claude") {
      const file = isGlobal
        ? join(home, ".claude", "settings.json")
        : join(baseDir, ".claude", "settings.json");
      const current = readJsonOrEmpty(file);
      mergeHookArrays(current, snippets.claude.hooks);
      writeJsonPretty(file, current);
      written.push(file);
    } else if (t === "cursor") {
      const file = isGlobal
        ? join(home, ".cursor", "hooks.json")
        : join(baseDir, ".cursor", "hooks.json");
      const current = readJsonOrEmpty(file);
      current.version = current.version ?? 1;
      mergeHookArrays(current, snippets.cursor.hooks);
      writeJsonPretty(file, current);
      written.push(file);
    } else if (t === "gemini") {
      const file = isGlobal
        ? join(home, ".gemini", "settings.json")
        : join(baseDir, ".gemini", "settings.json");
      const current = readJsonOrEmpty(file);
      mergeHookArrays(current, snippets.gemini.hooks);
      writeJsonPretty(file, current);
      written.push(file);
    } else if (t === "windsurf") {
      const file = isGlobal
        ? join(home, ".codeium", "windsurf", "hooks.json")
        : join(baseDir, ".windsurf", "hooks.json");
      const current = readJsonOrEmpty(file);
      mergeHookArrays(current, snippets.windsurf.hooks);
      writeJsonPretty(file, current);
      written.push(file);
    } else if (t === "cline") {
      const primaryDir = isGlobal
        ? join(home, "Documents", "Cline", "Rules", "Hooks")
        : join(baseDir, ".clinerules", "hooks");
      const dirs = [primaryDir];
      if (isGlobal) {
        const legacyDir = join(home, "Documents", "Cline", "Hooks");
        if (existsSync(legacyDir)) dirs.push(legacyDir);
      }
      for (const dir of dirs) {
        for (const hookName of ["UserPromptSubmit", "PreToolUse"]) {
          const f = join(dir, hookName);
          writeExecutableFile(f, snippets.cline);
          written.push(f);
        }
      }
    } else if (t === "copilot") {
      const file = isGlobal
        ? join(home, ".copilot", "hooks", "dont-leak.json")
        : join(baseDir, ".github", "hooks", "dont-leak.json");
      writeJsonPretty(file, snippets.copilot);
      written.push(file);
    } else if (t === "codex") {
      const file = isGlobal
        ? join(home, ".codex", "hooks.json")
        : join(baseDir, ".codex", "hooks.json");
      const current = readJsonOrEmpty(file);
      mergeHookArrays(current, snippets.codex.hooks);
      writeJsonPretty(file, current);
      written.push(file);
    }
  }

  return { targets, written, baseCommand };
}

export interface RefreshHooksResult {
  detected: Array<{ agent: HookInstallTarget; global: boolean; files: string[]; strictPrompt: boolean }>;
  refreshed: string[];
  removedLegacy: string[];
  opencodeUpdated: boolean;
}

export function refreshInstalledHooks(opts: {
  workspaceDir?: string;
  homeDir?: string;
  checkOnly?: boolean;
  commandOverride?: string;
} = {}): RefreshHooksResult {
  const baseDir = resolve(opts.workspaceDir ?? process.cwd());
  const home = resolve(opts.homeDir ?? homedir());
  const scopes = baseDir === home ? [true] : [true, false];
  const detected: RefreshHooksResult["detected"] = [];
  const refreshedSet = new Set<string>();
  const removedLegacy: string[] = [];
  let opencodeUpdated = false;

  for (const isGlobal of scopes) {
    const candidates: Array<[HookInstallTarget, string[]]> = [
      ...(!isGlobal
        ? ([["git", [join(baseDir, ".git", "hooks", "pre-commit")]]] as Array<[HookInstallTarget, string[]]>)
        : []),
      [
        "antigravity",
        [isGlobal ? join(home, ".gemini", "config", "hooks.json") : join(baseDir, ".agents", "hooks.json")],
      ],
      [
        "opencode",
        isGlobal
          ? [
              join(home, ".opencode", "plugins", "dont-leak.js"),
              join(home, ".config", "opencode", "plugins", "dont-leak.js"),
            ]
          : [join(baseDir, ".opencode", "plugins", "dont-leak.js")],
      ],
      [
        "omp",
        isGlobal
          ? [
              join(home, ".omp", "agent", "extensions", "dont-leak.js"),
              join(home, ".pi", "agent", "extensions", "dont-leak.js"),
              join(home, ".omp", "agent", "settings.json"),
            ]
          : [
              join(baseDir, ".omp", "extensions", "dont-leak.js"),
              join(baseDir, ".pi", "extensions", "dont-leak.js"),
              join(baseDir, ".omp", "settings.json"),
            ],
      ],
      ["claude", [isGlobal ? join(home, ".claude", "settings.json") : join(baseDir, ".claude", "settings.json")]],
      ["cursor", [isGlobal ? join(home, ".cursor", "hooks.json") : join(baseDir, ".cursor", "hooks.json")]],
      ["gemini", [isGlobal ? join(home, ".gemini", "settings.json") : join(baseDir, ".gemini", "settings.json")]],
      [
        "windsurf",
        [isGlobal ? join(home, ".codeium", "windsurf", "hooks.json") : join(baseDir, ".windsurf", "hooks.json")],
      ],
      [
        "cline",
        isGlobal
          ? [
              join(home, "Documents", "Cline", "Rules", "Hooks", "PreToolUse"),
              join(home, "Documents", "Cline", "Hooks", "PreToolUse"),
            ]
          : [join(baseDir, ".clinerules", "hooks", "PreToolUse")],
      ],
      [
        "copilot",
        [
          isGlobal
            ? join(home, ".copilot", "hooks", "dont-leak.json")
            : join(baseDir, ".github", "hooks", "dont-leak.json"),
        ],
      ],
      ["codex", [isGlobal ? join(home, ".codex", "hooks.json") : join(baseDir, ".codex", "hooks.json")]],
    ];

    for (const [agent, paths] of candidates) {
      const matchedFiles: string[] = [];
      let strictPrompt = false;
      for (const p of paths) {
        const probe = fileHasDontLeak(p);
        if (probe.installed) {
          matchedFiles.push(p);
          if (probe.strictPrompt) strictPrompt = true;
        }
      }
      if (matchedFiles.length === 0) continue;

      detected.push({ agent, global: isGlobal, files: matchedFiles, strictPrompt });
      if (agent === "opencode") opencodeUpdated = true;

      if (!opts.checkOnly) {
        if (agent === "opencode" && isGlobal) {
          const legacyOc = join(home, ".config", "opencode", "plugins", "dont-leak.js");
          if (fileHasDontLeak(legacyOc).installed) {
            try {
              unlinkSync(legacyOc);
              removedLegacy.push(legacyOc);
            } catch {
              /* ignore */
            }
          }
        }
        const res = installAgentHooks({
          target: agent,
          workspaceDir: baseDir,
          homeDir: home,
          global: isGlobal,
          strictPrompt,
          commandOverride: opts.commandOverride,
        });
        for (const w of res.written) refreshedSet.add(w);
      }
    }
  }

  return {
    detected,
    refreshed: [...refreshedSet],
    removedLegacy,
    opencodeUpdated,
  };
}

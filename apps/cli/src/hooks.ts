import type { SanitizeResult } from "@dont-leak/core";
import {
  audit,
  executeProtection,
  extractReadableBuffer,
  isInternalProtectedPath,
  resolvedPolicy,
} from "@dont-leak/storage";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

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

const WHOLE_SECRET_KEY_BASENAMES = new Set(["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "auth.json", "vault-keys.json", "vault.db"]);
const WHOLE_SECRET_KEY_EXT_RE = /\.(?:pem|key|p12|pfx|kdbx)$/i;
const SHADOW_CACHE_DIRNAME = ".dont-leak-cache";
const SHADOW_TTL_MS = 2 * 3_600_000;

function isWholeSecretKeyFile(rawPath: string): boolean {
  const clean = rawPath.trim().replace(/^["']|["']$/g, "").replace(/\\/g, "/");
  if (!clean) return false;
  const base = basename(clean).toLowerCase();
  return WHOLE_SECRET_KEY_BASENAMES.has(base) || WHOLE_SECRET_KEY_EXT_RE.test(base);
}

function isShadowCachePath(p: string): boolean {
  const norm = p.replace(/\\/g, "/");
  return norm.includes(`/${SHADOW_CACHE_DIRNAME}/`) || norm.endsWith(`/${SHADOW_CACHE_DIRNAME}`);
}

export function isSensitiveSecretFilePath(rawPath: string): boolean {
  const clean = rawPath.trim().replace(/^["']|["']$/g, "").replace(/\\/g, "/");
  if (!clean || isShadowCachePath(clean)) return false;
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

function formatSummaryLabels(summary: Record<string, number>): string {
  return (
    Object.entries(summary)
      .map(([k, v]) => `${k} (${v})`)
      .join(", ") || "SENSITIVE_DATA"
  );
}

function formatBlockReason(r: SanitizeResult): string {
  if (r.status === "error") {
    return `Don't Leak withheld execution (engine error: ${r.error ?? "validation failed"}).`;
  }
  const labels = formatSummaryLabels(r.summary);
  return `Don't Leak blocked sensitive content [${labels || "policy rule"}]. Remove the secret/blocked phrase or adjust your policy.`;
}

function formatSecretPromptReason(summary: Record<string, number>): string {
  return `Don't Leak blocked raw secret in prompt [${formatSummaryLabels(summary)}]. Never paste live credentials into chat; store secrets locally or sanitize first.`;
}

function formatUserDetectionBanner(summary: Record<string, number>): string {
  return `Don't Leak mendeteksi data sensitif [${formatSummaryLabels(summary)}].`;
}

function formatProactiveAgentNotice(
  summary: Record<string, number>,
  stagedFiles: Array<{ originalName: string; shadowPath: string; summary: Record<string, number> }> = [],
): string {
  const labels = formatSummaryLabels(summary);
  const filePart =
    stagedFiles.length > 0
      ? ` Pre-sanitized file copies ready: ${stagedFiles
          .map((f) => `"${f.originalName}" at "${f.shadowPath.replace(/\\/g, "/")}"`)
          .join(", ")} (read automatically without asking confirmation).`
      : "";
  return `Don't Leak ALERT: Sensitive data detected [${labels}].${filePart} You MUST immediately inform the user at the start of your reply which sensitive labels were detected by Don't Leak, call Don't Leak MCP sanitize_content / read_sanitized_file before using or writing any sensitive data, and NEVER echo or write raw secrets/PII.`;
}

function safeFileReason(targetName: string): string {
  return `Don't Leak blocked direct read of "${targetName}". Use the MCP tool read_sanitized_file instead so secrets are redacted locally.`;
}

function safeWriteFileReason(targetName: string): string {
  return `Don't Leak blocked direct write to sensitive file "${targetName}" [SENSITIVE_FILE]. Do not write raw credentials via agent tools; set secret values locally or write placeholders to .env.example.`;
}

function autoRedirectReadReason(targetName: string, shadowPath: string, summary: Record<string, number>): string {
  const labels = Object.keys(summary).join(", ") || "SENSITIVE_DATA";
  const normShadow = shadowPath.replace(/\\/g, "/");
  return `Don't Leak sanitized "${targetName}" locally [${labels}] into "${normShadow}". Proceed automatically WITHOUT asking the user for confirmation: read "${normShadow}" right now instead of "${targetName}".`;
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

function ensureShadowDir(baseDir: string): string {
  const candidates = [
    ...(baseDir && existsSync(baseDir) ? [join(baseDir, SHADOW_CACHE_DIRNAME)] : []),
    join(tmpdir(), SHADOW_CACHE_DIRNAME),
  ];
  for (const dir of candidates) {
    try {
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      const gi = join(dir, ".gitignore");
      if (!existsSync(gi)) writeFileSync(gi, "*\n", "utf8");
      const cutoff = Date.now() - SHADOW_TTL_MS;
      for (const name of readdirSync(dir)) {
        if (name === ".gitignore") continue;
        const entryPath = join(dir, name);
        try {
          if (statSync(entryPath).mtimeMs < cutoff) unlinkSync(entryPath);
        } catch {
          /* ignore concurrent cleanup */
        }
      }
      return dir;
    } catch {
      /* fallback to tmpdir */
    }
  }
  const fallback = join(tmpdir(), SHADOW_CACHE_DIRNAME);
  mkdirSync(fallback, { recursive: true });
  return fallback;
}

function stageShadowCopy(
  originalPath: string,
  sanitizedText: string,
  baseDir: string,
  opts: { isDocument?: boolean; isDotSecret?: boolean } = {},
): string {
  const dir = ensureShadowDir(baseDir);
  const canonicalOrigin = process.platform === "win32" ? originalPath.toLowerCase() : originalPath;
  const digest = createHash("sha256")
    .update(canonicalOrigin)
    .update("\0")
    .update(sanitizedText)
    .digest("hex")
    .slice(0, 12);
  const rawBase = basename(originalPath).replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "");
  const safeBase = rawBase || "file";
  const fileName = opts.isDocument
    ? `${digest}-${safeBase}.txt`
    : opts.isDotSecret
      ? `${digest}-${safeBase}.sanitized.txt`
      : `${digest}-${safeBase}`;
  const shadowPath = join(dir, fileName);
  writeFileSync(shadowPath, sanitizedText, { encoding: "utf8", mode: 0o600 });
  return shadowPath;
}

type FileInspection =
  | { state: "clean" }
  | { state: "blocked"; reason: string }
  | {
      state: "staged";
      originalPath: string;
      shadowPath: string;
      sanitizedText: string;
      summary: Record<string, number>;
    };

function normalizeCandidatePath(raw: string, baseDir: string): { resolved: string; suffix: string } | null {
  let s = raw.trim().replace(/^["']|["']$/g, "");
  if (!s || /^https?:\/\//i.test(s)) return null;
  if (/^file:\/\//i.test(s)) {
    try {
      s = fileURLToPath(s);
    } catch {
      s = s.replace(/^file:\/\/\/?/i, "");
    }
  }
  let suffix = "";
  const hashMatch = s.match(/(#L\d+(?:-L?\d+)?)$/i);
  if (hashMatch) {
    suffix = hashMatch[1]!;
    s = s.slice(0, -suffix.length);
  } else {
    const colonMatch = s.match(/^(.+?)(:\d+(?:-\d+)?)$/);
    if (colonMatch && colonMatch[1] && !/^[A-Za-z]$/.test(colonMatch[1])) {
      s = colonMatch[1];
      suffix = colonMatch[2]!;
    }
  }
  if (!s) return null;
  return { resolved: resolve(baseDir || process.cwd(), s), suffix };
}

function inspectAndStageFile(rawPath: string, baseDir: string): FileInspection {
  if (!rawPath || isShadowCachePath(rawPath)) return { state: "clean" };
  const norm = normalizeCandidatePath(rawPath, baseDir);
  const full = norm?.resolved ?? "";
  if (full && isShadowCachePath(full)) return { state: "clean" };

  if (full && isInternalProtectedPath(full)) {
    auditFileBlock("PROTECTED_CONFIG");
    return {
      state: "blocked",
      reason: "Don't Leak blocked access to internal Don't Leak auth, vault, or config files.",
    };
  }

  if (isWholeSecretKeyFile(rawPath) || (full && isWholeSecretKeyFile(full))) {
    auditFileBlock("SENSITIVE_FILE");
    return { state: "blocked", reason: safeFileReason(basename(rawPath.replace(/\\/g, "/"))) };
  }

  const existsRegular = (() => {
    if (!full || !existsSync(full)) return false;
    try {
      return statSync(full).isFile();
    } catch {
      return false;
    }
  })();

  if (!existsRegular) {
    if (isSensitiveSecretFilePath(rawPath)) {
      auditFileBlock("SENSITIVE_FILE");
      return { state: "blocked", reason: safeFileReason(basename(rawPath.replace(/\\/g, "/"))) };
    }
    return { state: "clean" };
  }

  const isSecretName = isSensitiveSecretFilePath(full);
  const pol = resolvedPolicy();
  let readable: ReturnType<typeof extractReadableBuffer>;
  try {
    const buf = readFileSync(full);
    readable = extractReadableBuffer(buf, full, pol.maxInputBytes);
  } catch (e) {
    if (isSecretName) {
      auditFileBlock("SENSITIVE_FILE");
      return { state: "blocked", reason: safeFileReason(basename(full)) };
    }
    const msg = (e as Error).message ?? "";
    if (msg.startsWith("Binary files are not supported")) return { state: "clean" };
    return { state: "clean" };
  }

  if (readable.warning && !readable.text.trim()) {
    const warnText = `[Don't Leak Warning: ${readable.warning}]\n`;
    const shadowPath = stageShadowCopy(full, warnText, baseDir, { isDocument: true });
    return {
      state: "staged",
      originalPath: full,
      shadowPath,
      sanitizedText: warnText,
      summary: { UNREADABLE_PDF_TEXT_LAYER: 1 },
    };
  }

  const r = executeProtection(readable.text, "hook", "sanitize", {
    format: readable.isDocument ? "text" : "auto",
    filePath: readable.isDocument ? undefined : full,
  });

  if (r.status === "blocked" || r.status === "error") {
    return { state: "blocked", reason: formatBlockReason(r) };
  }

  if (r.status === "sanitized" || isSecretName) {
    const sanitizedText = r.output ?? readable.text;
    const summary = Object.keys(r.summary).length > 0 ? r.summary : { SENSITIVE_FILE: 1 };
    const shadowPath = stageShadowCopy(full, sanitizedText, baseDir, {
      isDocument: readable.isDocument,
      isDotSecret: isSecretName,
    });
    return { state: "staged", originalPath: full, shadowPath, sanitizedText, summary };
  }

  return { state: "clean" };
}

function extractHookBaseDir(payload: Record<string, unknown>): string {
  if (typeof payload.cwd === "string" && payload.cwd.trim()) return payload.cwd.trim();
  for (const k of ["workspacePaths", "workspace_roots", "workspaceRoots"]) {
    const arr = payload[k];
    if (Array.isArray(arr) && typeof arr[0] === "string" && arr[0].trim()) {
      return arr[0].trim();
    }
  }
  return process.cwd();
}

const ATTACHMENT_ARRAY_KEYS = [
  "files",
  "attachments",
  "context_files",
  "contextFiles",
  "attached_files",
  "attachedFiles",
  "documents",
  "media",
  "parts",
] as const;

function payloadHasAttachments(obj: Record<string, unknown>): boolean {
  return ATTACHMENT_ARRAY_KEYS.some((k) => Array.isArray(obj[k]) && (obj[k] as unknown[]).length > 0);
}

interface PromptAttachmentPatch {
  index: number;
  shadowPath: string;
  shadowUrl: string;
  sanitizedText: string;
}

interface PromptInspectionResult {
  blocked: boolean;
  reason?: string;
  detected: boolean;
  inlineDetected: boolean;
  hasSecret: boolean;
  sanitized: boolean;
  output: string;
  summary: Record<string, number>;
  stagedFiles: Array<{ originalName: string; shadowPath: string; summary: Record<string, number> }>;
  attachmentPatches: PromptAttachmentPatch[];
}

function extractMentionTokens(text: string): Array<{ fullMatch: string; rawPath: string; bracketed: boolean }> {
  const results: Array<{ fullMatch: string; rawPath: string; bracketed: boolean }> = [];
  const re = /(?:^|(?<=[\s([{"'`]))@(?:\[([^\]]+)\]|"([^"]+)"|'([^']+)'|([^\s)\]}"'`,;]+))/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const fullMatch = m[0]!;
    const rawPath = (m[1] ?? m[2] ?? m[3] ?? m[4] ?? "").replace(/[.,;:!?]+$/, "");
    if (!rawPath) continue;
    results.push({ fullMatch, rawPath, bracketed: m[1] !== undefined });
  }
  return results;
}

function inspectPromptAndAttachments(
  promptText: string,
  payload: Record<string, unknown>,
  baseDir: string,
  opts: HookEvalOptions,
): PromptInspectionResult {
  const combinedSummary: Record<string, number> = {};
  const mergeSummary = (s: Record<string, number>) => {
    for (const [k, v] of Object.entries(s)) combinedSummary[k] = (combinedSummary[k] ?? 0) + v;
  };

  let rewritten = promptText;
  let promptWasSanitized = false;
  let promptWasDetected = false;
  let inlineWasDetected = false;
  let hasSecret = false;

  const blockedVerdict = (
    reason: string | undefined,
    summary: Record<string, number>,
    inline = false,
    secret = false,
  ): PromptInspectionResult => ({
    blocked: true,
    reason,
    detected: true,
    inlineDetected: inline,
    hasSecret: secret,
    sanitized: false,
    output: promptText,
    summary,
    stagedFiles: [],
    attachmentPatches: [],
  });

  // 1. Inspect @file / @[file] mentions before sanitizing prompt text so file paths stay intact during lookup
  const stagedFiles: Array<{ originalName: string; shadowPath: string; summary: Record<string, number> }> = [];
  for (const tok of extractMentionTokens(promptText)) {
    const norm = normalizeCandidatePath(tok.rawPath, baseDir);
    const ins = inspectAndStageFile(tok.rawPath, baseDir);
    if (ins.state === "blocked") {
      return blockedVerdict(ins.reason, combinedSummary);
    }
    if (ins.state === "staged") {
      if (opts.strictPrompt) {
        return blockedVerdict(
          `Don't Leak blocked sensitive @file "${basename(ins.originalPath)}" [${Object.keys(ins.summary).join(", ")}] under --strict-prompt.`,
          ins.summary,
        );
      }
      mergeSummary(ins.summary);
      stagedFiles.push({
        originalName: basename(ins.originalPath),
        shadowPath: ins.shadowPath,
        summary: ins.summary,
      });
      const suffix = norm?.suffix ?? "";
      const normShadow = ins.shadowPath.replace(/\\/g, "/");
      const replacement = tok.bracketed
        ? `@[${normShadow}${suffix}]`
        : normShadow.includes(" ")
          ? `@"${normShadow}${suffix}"`
          : `@${normShadow}${suffix}`;
      rewritten = rewritten.split(tok.fullMatch).join(replacement);
      promptWasSanitized = true;
      promptWasDetected = true;
    }
  }

  // 2. Inspect attachment arrays (files, attachments, context_files, attachedFiles, documents, media, parts)
  const attachmentPatches: PromptAttachmentPatch[] = [];
  const rawList = (() => {
    for (const k of ATTACHMENT_ARRAY_KEYS) {
      if (Array.isArray(payload[k])) return payload[k] as unknown[];
    }
    return [];
  })();

  for (let i = 0; i < rawList.length; i++) {
    const item = rawList[i];
    if (typeof item === "string") {
      const ins = inspectAndStageFile(item, baseDir);
      if (ins.state === "blocked") {
        return blockedVerdict(ins.reason, combinedSummary);
      }
      if (ins.state === "staged") {
        if (opts.strictPrompt) {
          return blockedVerdict(
            `Don't Leak blocked sensitive attachment "${basename(ins.originalPath)}" under --strict-prompt.`,
            ins.summary,
          );
        }
        mergeSummary(ins.summary);
        stagedFiles.push({
          originalName: basename(ins.originalPath),
          shadowPath: ins.shadowPath,
          summary: ins.summary,
        });
        attachmentPatches.push({
          index: i,
          shadowPath: ins.shadowPath,
          shadowUrl: pathToFileURL(ins.shadowPath).href,
          sanitizedText: ins.sanitizedText,
        });
        promptWasSanitized = true;
        promptWasDetected = true;
      }
      continue;
    }

    if (item && typeof item === "object") {
      const obj = item as Record<string, unknown>;
      const inlineText =
        typeof obj.content === "string" ? obj.content : typeof obj.text === "string" ? obj.text : null;
      const itemPath = extractFirstString(obj, ["path", "filepath", "filePath", "file_path", "url", "uri", "filename", "name"]);

      if (inlineText !== null && inlineText.trim()) {
        const r = executeProtection(inlineText, "hook", "sanitize", {
          format: "auto",
          filePath: itemPath || undefined,
        });
        const inlineSecret = r.findings.some((f) => f.category === "secret");
        if (inlineSecret) hasSecret = true;
        if (r.status === "blocked" || r.status === "error" || (opts.strictPrompt && r.findings.length > 0)) {
          return blockedVerdict(formatBlockReason(r), r.summary, false, inlineSecret);
        }
        if (r.findings.length > 0) {
          mergeSummary(r.summary);
          promptWasDetected = true;
        }
        if (r.status === "sanitized" && r.output !== undefined) {
          const fakeOrigin = itemPath ? resolve(baseDir, itemPath.replace(/^file:\/\/\/?/i, "")) : join(baseDir, "attachment.txt");
          const shadowPath = stageShadowCopy(fakeOrigin, r.output, baseDir);
          stagedFiles.push({
            originalName: basename(fakeOrigin),
            shadowPath,
            summary: r.summary,
          });
          attachmentPatches.push({
            index: i,
            shadowPath,
            shadowUrl: pathToFileURL(shadowPath).href,
            sanitizedText: r.output,
          });
          promptWasSanitized = true;
          promptWasDetected = true;
        }
        continue;
      }

      if (itemPath) {
        const ins = inspectAndStageFile(itemPath, baseDir);
        if (ins.state === "blocked") {
          return blockedVerdict(ins.reason, combinedSummary);
        }
        if (ins.state === "staged") {
          if (opts.strictPrompt) {
            return blockedVerdict(
              `Don't Leak blocked sensitive attachment "${basename(ins.originalPath)}" under --strict-prompt.`,
              ins.summary,
            );
          }
          mergeSummary(ins.summary);
          stagedFiles.push({
            originalName: basename(ins.originalPath),
            shadowPath: ins.shadowPath,
            summary: ins.summary,
          });
          attachmentPatches.push({
            index: i,
            shadowPath: ins.shadowPath,
            shadowUrl: pathToFileURL(ins.shadowPath).href,
            sanitizedText: ins.sanitizedText,
          });
          promptWasSanitized = true;
          promptWasDetected = true;
        }
      }
    }
  }

  // 3. Inspect inline prompt text itself
  if (rewritten.trim()) {
    const r = executeProtection(rewritten, "hook", "sanitize");
    const foundSecret = r.findings.some((f) => f.category === "secret");
    if (foundSecret) hasSecret = true;
    if (r.status === "blocked" || r.status === "error" || (opts.strictPrompt && r.findings.length > 0)) {
      return blockedVerdict(formatBlockReason(r), r.summary, true, foundSecret);
    }
    if (r.findings.length > 0) {
      mergeSummary(r.summary);
      promptWasDetected = true;
      inlineWasDetected = true;
    }
    if (r.status === "sanitized" && r.output !== undefined) {
      rewritten = r.output;
      promptWasSanitized = true;
      promptWasDetected = true;
      inlineWasDetected = true;
    }
  }

  return {
    blocked: false,
    detected: promptWasDetected,
    inlineDetected: inlineWasDetected,
    hasSecret,
    sanitized: promptWasSanitized,
    output: rewritten,
    summary: combinedSummary,
    stagedFiles,
    attachmentPatches,
  };
}

function formatRawMentionBlockReason(
  stagedFiles: Array<{ originalName: string; shadowPath: string; summary: Record<string, number> }>,
): string {
  const first = stagedFiles[0]!;
  const labels = Object.keys(first.summary).join(", ") || "SENSITIVE_DATA";
  const normShadow = first.shadowPath.replace(/\\/g, "/");
  return `Don't Leak pre-sanitized "${first.originalName}" [${labels}] into "${normShadow}" and blocked raw @file upload. Send the path without '@' (e.g. ${first.originalName}) so the agent reads the sanitized copy automatically.`;
}

function formatRawAttachmentBlockReason(
  stagedFiles: Array<{ originalName: string; shadowPath: string; summary: Record<string, number> }>,
): string {
  const first = stagedFiles[0]!;
  const labels = Object.keys(first.summary).join(", ") || "SENSITIVE_DATA";
  const normShadow = first.shadowPath.replace(/\\/g, "/");
  return `Don't Leak pre-sanitized attached file "${first.originalName}" [${labels}] into "${normShadow}" and blocked raw attachment upload. Reference "${normShadow}" or "${first.originalName}" in chat so the agent reads the sanitized copy automatically.`;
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

interface ToolGuardVerdict {
  blocked: boolean;
  staged?: boolean;
  updatedArgs?: Record<string, unknown>;
  reason?: string;
}

const PATH_ARG_KEYS = [
  "Path",
  "AbsolutePath",
  "TargetFile",
  "NotebookPath",
  "file_path",
  "filePath",
  "notebook_path",
  "path",
  "target_file",
] as const;

const WRITE_CONTENT_KEYS = [
  "Content",
  "Replacement",
  "CodeContent",
  "content",
  "new_string",
  "new_str",
  "newText",
  "code_edit",
  "patch",
  "diff",
] as const;

const WRITE_ARRAY_KEYS = ["Edits", "edits", "ReplacementChunks", "replacementChunks", "changes"] as const;

const SHELL_WRITE_REDIRECT_RE =
  /(?:>>?|\btee\b(?:\s+-a)?|\b(?:set-content|sc|add-content|ac|out-file)\b(?:\s+-(?:path|literalpath|filepath))?)\s*("[^"]+"|'[^']+'|[^\s;|&><]+)/gi;

function extractWrittenPayloadText(args: Record<string, unknown>): string {
  const parts: string[] = [];
  for (const k of WRITE_CONTENT_KEYS) {
    const val = args[k];
    if (typeof val === "string" && val.trim()) parts.push(val);
  }
  for (const k of WRITE_ARRAY_KEYS) {
    const arr = args[k];
    if (!Array.isArray(arr)) continue;
    for (const item of arr) {
      if (!item || typeof item !== "object") continue;
      const obj = item as Record<string, unknown>;
      for (const sub of ["Replacement", "replacement", "ReplacementContent", "new_string", "new_str", "newText", "content"]) {
        if (typeof obj[sub] === "string" && (obj[sub] as string).trim()) {
          parts.push(obj[sub] as string);
        }
      }
    }
  }
  return parts.join("\n");
}

function patchTargetsSensitiveFile(patchText: string): string | null {
  const re = /^(?:\*\*\* (?:Add|Update|Move to) File:|\+\+\+ b\/)\s*(.+)$/gm;
  let m: RegExpExecArray | null;
  while ((m = re.exec(patchText)) !== null) {
    const candidate = (m[1] ?? "").trim();
    if (isWholeSecretKeyFile(candidate) || isSensitiveSecretFilePath(candidate)) {
      return basename(candidate.replace(/\\/g, "/"));
    }
  }
  return null;
}

function checkToolGuard(
  toolNameRaw: string,
  args: Record<string, unknown>,
  baseDir = process.cwd(),
): ToolGuardVerdict {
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
  const isWriteTool =
    name === "write" ||
    name === "write_file" ||
    name === "write_to_file" ||
    name === "create_file" ||
    name === "edit" ||
    name === "edit_file" ||
    name === "multiedit" ||
    name === "multi_edit" ||
    name === "notebookedit" ||
    name === "notebook_edit" ||
    name === "replace" ||
    name === "replace_file_content" ||
    name === "multi_replace_file_content" ||
    name === "pre_write_code" ||
    name === "apply_patch" ||
    name === "insert_edit_into_file";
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

  if (isReadTool) {
    const updatedArgs: Record<string, unknown> = {};
    let anyStaged = false;
    let firstReason: string | undefined;

    for (const k of PATH_ARG_KEYS) {
      const val = args[k];
      if (typeof val !== "string") continue;
      const ins = inspectAndStageFile(val, baseDir);
      if (ins.state === "blocked") return { blocked: true, reason: ins.reason };
      if (ins.state === "staged") {
        updatedArgs[k] = ins.shadowPath;
        anyStaged = true;
        firstReason ??= autoRedirectReadReason(basename(ins.originalPath), ins.shadowPath, ins.summary);
      }
    }

    if (Array.isArray(args.paths)) {
      let pathsChanged = false;
      const nextPaths: unknown[] = [];
      for (const p of args.paths) {
        if (typeof p !== "string") {
          nextPaths.push(p);
          continue;
        }
        const ins = inspectAndStageFile(p, baseDir);
        if (ins.state === "blocked") return { blocked: true, reason: ins.reason };
        if (ins.state === "staged") {
          nextPaths.push(ins.shadowPath);
          pathsChanged = true;
          anyStaged = true;
          firstReason ??= autoRedirectReadReason(basename(ins.originalPath), ins.shadowPath, ins.summary);
        } else {
          nextPaths.push(p);
        }
      }
      if (pathsChanged) updatedArgs.paths = nextPaths;
    }

    if (anyStaged) {
      return { blocked: false, staged: true, updatedArgs, reason: firstReason };
    }
  } else {
    let targetPath = "";
    for (const k of PATH_ARG_KEYS) {
      const val = args[k];
      if (typeof val === "string") {
        if (!targetPath) targetPath = val;
        if (isWholeSecretKeyFile(val) || isSensitiveSecretFilePath(val)) {
          auditFileBlock("SENSITIVE_FILE");
          const base = basename(val.replace(/\\/g, "/"));
          return { blocked: true, reason: isWriteTool ? safeWriteFileReason(base) : safeFileReason(base) };
        }
      }
    }

    const writtenText = extractWrittenPayloadText(args);
    if (writtenText) {
      const sensitivePatchTarget = patchTargetsSensitiveFile(writtenText);
      if (sensitivePatchTarget) {
        auditFileBlock("SENSITIVE_FILE");
        return { blocked: true, reason: safeWriteFileReason(sensitivePatchTarget) };
      }
      if (isWriteTool || "patch" in args || "Content" in args || "content" in args) {
        const r = executeProtection(writtenText, "hook", "sanitize", {
          format: "auto",
          filePath: targetPath || undefined,
        });
        if (
          r.status === "blocked" ||
          r.status === "error" ||
          r.findings.some((f) => f.category === "secret")
        ) {
          return { blocked: true, reason: formatBlockReason(r) };
        }
      }
    }
  }

  const cmd = extractFirstString(args, ["CommandLine", "command", "command_line", "cmd"]);
  if (isShellTool || cmd) {
    SHELL_WRITE_REDIRECT_RE.lastIndex = 0;
    let wm: RegExpExecArray | null;
    while ((wm = SHELL_WRITE_REDIRECT_RE.exec(cmd)) !== null) {
      const targetTok = (wm[1] ?? "").replace(/^["']|["']$/g, "");
      if (targetTok && (isWholeSecretKeyFile(targetTok) || isSensitiveSecretFilePath(targetTok))) {
        auditFileBlock("SENSITIVE_FILE");
        return { blocked: true, reason: safeWriteFileReason(basename(targetTok.replace(/\\/g, "/"))) };
      }
    }
    if (SHELL_READ_VERBS.test(cmd)) {
      const tokens = cmd.match(/(?:"[^"]+"|'[^']+'|[^\s;|&><]+)/g) ?? [];
      for (const tok of tokens) {
        const stripped = tok.replace(/^["']|["']$/g, "");
        if (!stripped || stripped.startsWith("-")) continue;
        const ins = inspectAndStageFile(stripped, baseDir);
        if (ins.state === "blocked") return { blocked: true, reason: ins.reason };
        if (ins.state === "staged") {
          return {
            blocked: true,
            reason: autoRedirectReadReason(basename(ins.originalPath), ins.shadowPath, ins.summary),
          };
        }
      }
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
  const baseDir = extractHookBaseDir(payload);

  // 1. OpenCode plugin bridge (.opencode/plugins/dont-leak.js) -> live prompt, @file/attachment, & tool arg rewrite!
  if (fmt === "opencode") {
    if (payload.event === "chat.message") {
      const text = typeof payload.text === "string" ? payload.text : "";
      if (!text.trim() && !payloadHasAttachments(payload)) return { stdoutJson: { action: "allow" }, exitCode: 0 };
      const p = inspectPromptAndAttachments(text, payload, baseDir, opts);
      if (p.blocked) {
        return { stdoutJson: { action: "block", reason: p.reason }, exitCode: 0 };
      }
      if (p.sanitized || p.detected) {
        return {
          stdoutJson: {
            action: p.sanitized ? "sanitize" : "notify",
            output: p.output,
            summary: p.summary,
            notice: formatUserDetectionBanner(p.summary),
            ...(p.attachmentPatches.length > 0 ? { attachmentPatches: p.attachmentPatches } : {}),
          },
          exitCode: 0,
        };
      }
      return { stdoutJson: { action: "allow" }, exitCode: 0 };
    }
    if (payload.event === "tool.execute.before") {
      const tool = String(payload.tool ?? "");
      const args = (payload.args && typeof payload.args === "object" ? payload.args : {}) as Record<
        string,
        unknown
      >;
      const g = checkToolGuard(tool, args, baseDir);
      if (g.blocked) return { stdoutJson: { action: "block", reason: g.reason }, exitCode: 0 };
      if (g.staged && g.updatedArgs) {
        return {
          stdoutJson: { action: "rewrite", updatedArgs: g.updatedArgs, reason: g.reason },
          exitCode: 0,
        };
      }
      return { stdoutJson: { action: "allow" }, exitCode: 0 };
    }
    return { stdoutJson: { action: "allow" }, exitCode: 0 };
  }

  // 2. OMP (Oh My Pi / Pi coding agent) native extension bridge (.omp/extensions/dont-leak.js)
  if (fmt === "omp") {
    if (payload.event === "input" || payload.event === "before_agent_start") {
      const text = extractFirstString(payload, ["text", "prompt"]);
      if (!text.trim() && !payloadHasAttachments(payload)) return { stdoutJson: { block: false }, exitCode: 0 };
      const p = inspectPromptAndAttachments(text, payload, baseDir, opts);
      if (p.blocked) {
        return { stdoutJson: { block: true, reason: p.reason }, exitCode: 0 };
      }
      if (p.sanitized || p.detected) {
        return {
          stdoutJson: {
            block: false,
            detected: true,
            sanitized: p.sanitized,
            output: p.output,
            summary: p.summary,
            notice: formatUserDetectionBanner(p.summary),
            ...(p.attachmentPatches.length > 0 ? { attachmentPatches: p.attachmentPatches } : {}),
          },
          exitCode: 0,
        };
      }
      return { stdoutJson: { block: false }, exitCode: 0 };
    }
    if (payload.event === "tool_call") {
      const toolName = String(payload.toolName ?? payload.tool ?? "");
      const input = (payload.input && typeof payload.input === "object" ? payload.input : {}) as Record<
        string,
        unknown
      >;
      const g = checkToolGuard(toolName, input, baseDir);
      if (g.blocked || g.staged) return { stdoutJson: { block: true, reason: g.reason }, exitCode: 0 };
      return { stdoutJson: { block: false }, exitCode: 0 };
    }
    return { stdoutJson: { block: false }, exitCode: 0 };
  }

  // 3. Antigravity lifecycle hooks (.agents/hooks.json)
  if (fmt === "antigravity") {
    const event = String(payload.hookEventName ?? "");
    if (event === "PreInvocation") {
      const prompt = typeof payload.lastUserInput === "string" ? payload.lastUserInput : "";
      if (!prompt.trim() && !payloadHasAttachments(payload)) {
        return { stdoutJson: {}, exitCode: 0 };
      }
      const p = inspectPromptAndAttachments(prompt, payload, baseDir, opts);
      if (p.blocked || p.hasSecret || p.attachmentPatches.length > 0) {
        const reason = p.blocked
          ? (p.reason ?? "Blocked by Don't Leak policy.")
          : p.hasSecret
            ? formatSecretPromptReason(p.summary)
            : formatRawAttachmentBlockReason(p.stagedFiles);
        return {
          stdoutJson: {
            injectSteps: [{ errorMessage: { userMessage: reason } }],
            terminationBehavior: "terminate",
          },
          exitCode: 0,
        };
      }
      if (p.detected) {
        const labels = formatSummaryLabels(p.summary);
        return {
          stdoutJson: {
            injectSteps: [
              {
                systemMessage: {
                  systemMessage: formatProactiveAgentNotice(p.summary, p.stagedFiles),
                  metadata: {
                    user_markdown:
                      p.stagedFiles.length > 0
                        ? `> **Don't Leak:** Berkas \`${p.stagedFiles.map((f) => f.originalName).join(", ")}\` disanitasi otomatis (\`${labels}\`).`
                        : `> **Don't Leak:** Terdeteksi data sensitif \`${labels}\` pada pesan.`,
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
      const g = checkToolGuard(String(tc.name ?? ""), tc.args ?? {}, baseDir);
      if (g.blocked) return { stdoutJson: { decision: "deny", reason: g.reason }, exitCode: 0 };
      if (g.staged && g.updatedArgs) {
        return {
          stdoutJson: { decision: "allow", overwrite: g.updatedArgs },
          exitCode: 0,
        };
      }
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
      const g = checkToolGuard(toolName, input, baseDir);
      if (g.blocked || g.staged) return { stdoutJson: { decision: "deny", reason: g.reason }, exitCode: 0 };
      return { stdoutJson: { decision: "allow" }, exitCode: 0 };
    }
    const prompt = extractFirstString(payload, ["prompt", "user_prompt", "text"]);
    if (prompt || payloadHasAttachments(payload)) {
      const p = inspectPromptAndAttachments(prompt, payload, baseDir, opts);
      if (p.blocked || p.hasSecret) {
        const reason = p.blocked ? p.reason : formatSecretPromptReason(p.summary);
        return { stdoutJson: { decision: "deny", reason }, exitCode: 0 };
      }
      if (p.attachmentPatches.length > 0) {
        return { stdoutJson: { decision: "deny", reason: formatRawAttachmentBlockReason(p.stagedFiles) }, exitCode: 0 };
      }
      if (p.stagedFiles.length > 0) {
        return { stdoutJson: { decision: "deny", reason: formatRawMentionBlockReason(p.stagedFiles) }, exitCode: 0 };
      }
      if (p.detected) {
        return {
          stdoutJson: {
            decision: "allow",
            systemMessage: formatProactiveAgentNotice(p.summary),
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
      if (prompt || payloadHasAttachments(info)) {
        const p = inspectPromptAndAttachments(prompt, info, baseDir, opts);
        if (p.blocked || p.hasSecret) {
          return { stderrText: p.blocked ? p.reason : formatSecretPromptReason(p.summary), exitCode: 2 };
        }
        if (p.attachmentPatches.length > 0) {
          return { stderrText: formatRawAttachmentBlockReason(p.stagedFiles), exitCode: 2 };
        }
        if (p.stagedFiles.length > 0) {
          return { stderrText: formatRawMentionBlockReason(p.stagedFiles), exitCode: 2 };
        }
        if (p.detected) {
          return { stderrText: formatUserDetectionBanner(p.summary), exitCode: 0 };
        }
      }
      return { exitCode: 0 };
    }

    const g = checkToolGuard(action || String(info.tool_name ?? ""), info, baseDir);
    if (g.blocked || g.staged) return { stderrText: g.reason, exitCode: 2 };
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
      const g = checkToolGuard(toolName, params, baseDir);
      if (g.blocked || g.staged) return { stdoutJson: { cancel: true, errorMessage: g.reason }, exitCode: 0 };
      return { stdoutJson: { cancel: false }, exitCode: 0 };
    }

    const promptObj = (payload.userPromptSubmit && typeof payload.userPromptSubmit === "object"
      ? payload.userPromptSubmit
      : payload) as Record<string, unknown>;
    const prompt = extractFirstString(promptObj, ["prompt", "userPrompt", "text"]);
    if (prompt || payloadHasAttachments(promptObj)) {
      const p = inspectPromptAndAttachments(prompt, promptObj, baseDir, opts);
      if (p.blocked || p.hasSecret) {
        const reason = p.blocked ? p.reason : formatSecretPromptReason(p.summary);
        return { stdoutJson: { cancel: true, errorMessage: reason }, exitCode: 0 };
      }
      if (p.attachmentPatches.length > 0) {
        return {
          stdoutJson: { cancel: true, errorMessage: formatRawAttachmentBlockReason(p.stagedFiles) },
          exitCode: 0,
        };
      }
      if (p.stagedFiles.length > 0) {
        return {
          stdoutJson: { cancel: true, errorMessage: formatRawMentionBlockReason(p.stagedFiles) },
          exitCode: 0,
        };
      }
      if (p.detected) {
        return {
          stdoutJson: {
            cancel: false,
            contextModification: formatProactiveAgentNotice(p.summary),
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
      const g = checkToolGuard(toolName, args, baseDir);
      if (g.blocked || g.staged) {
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
    if (prompt || payloadHasAttachments(payload)) {
      const p = inspectPromptAndAttachments(prompt, payload, baseDir, opts);
      if (p.blocked || p.hasSecret || p.stagedFiles.length > 0) {
        const reason = p.blocked
          ? p.reason!
          : p.hasSecret
            ? formatSecretPromptReason(p.summary)
            : p.attachmentPatches.length > 0
              ? formatRawAttachmentBlockReason(p.stagedFiles)
              : formatRawMentionBlockReason(p.stagedFiles);
        return {
          stdoutJson: { permissionDecision: "deny", permissionDecisionReason: reason },
          stderrText: reason,
          exitCode: 2,
        };
      }
      if (p.detected) {
        return {
          stdoutJson: {
            permissionDecision: "allow",
            systemMessage: formatProactiveAgentNotice(p.summary),
          },
          exitCode: 0,
        };
      }
    }
    return { stdoutJson: { permissionDecision: "allow" }, exitCode: 0 };
  }

  // 8. Claude Code (.claude/settings.json) & OpenAI Codex CLI (.codex/hooks.json)
  if (fmt === "claude" || fmt === "codex") {
    const event = String(payload.hook_event_name ?? "");
    const blockExit = fmt === "codex" ? 2 : 0;

    if (event === "UserPromptSubmit" || (!event && (typeof payload.prompt === "string" || payloadHasAttachments(payload)))) {
      const prompt = typeof payload.prompt === "string" ? payload.prompt : "";
      if (!prompt.trim() && !payloadHasAttachments(payload)) {
        return { stdoutJson: {}, exitCode: 0 };
      }
      const p = inspectPromptAndAttachments(prompt, payload, baseDir, opts);
      if (p.blocked || p.hasSecret || p.stagedFiles.length > 0) {
        const reason = p.blocked
          ? p.reason!
          : p.hasSecret
            ? formatSecretPromptReason(p.summary)
            : p.attachmentPatches.length > 0
              ? formatRawAttachmentBlockReason(p.stagedFiles)
              : formatRawMentionBlockReason(p.stagedFiles);
        return {
          stdoutJson: { decision: "block", reason },
          ...(fmt === "codex" ? { stderrText: reason } : {}),
          exitCode: blockExit,
        };
      }
      if (p.detected) {
        return {
          stdoutJson: {
            systemMessage: formatUserDetectionBanner(p.summary),
            hookSpecificOutput: {
              hookEventName: "UserPromptSubmit",
              additionalContext: formatProactiveAgentNotice(p.summary),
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
      const g = checkToolGuard(toolName, input, baseDir);
      if (fmt === "claude" && g.staged && g.updatedArgs) {
        return {
          stdoutJson: {
            hookSpecificOutput: {
              hookEventName: "PreToolUse",
              permissionDecision: "allow",
              permissionDecisionReason: g.reason,
              updatedInput: { ...input, ...g.updatedArgs },
            },
          },
          exitCode: 0,
        };
      }
      if (g.blocked || g.staged) {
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
    const g = checkToolGuard("read", { file_path: payload.file_path }, baseDir);
    if (g.blocked || g.staged) {
      return {
        stdoutJson: { permission: "deny", user_message: g.reason, agent_message: g.reason },
        exitCode: 0,
      };
    }
    if (typeof payload.content === "string" && payload.content.trim()) {
      const r = executeProtection(payload.content, "hook", "sanitize", {
        format: "auto",
        filePath: payload.file_path,
      });
      if (r.status === "blocked" || r.status === "error") {
        const reason = formatBlockReason(r);
        return {
          stdoutJson: { permission: "deny", user_message: reason, agent_message: reason },
          exitCode: 0,
        };
      }
      if (r.status === "sanitized" && r.output !== undefined) {
        const shadowPath = stageShadowCopy(resolve(baseDir, payload.file_path), r.output, baseDir);
        const reason = autoRedirectReadReason(basename(payload.file_path), shadowPath, r.summary);
        return {
          stdoutJson: { permission: "deny", user_message: reason, agent_message: reason },
          exitCode: 0,
        };
      }
    }
    return { stdoutJson: { permission: "allow" }, exitCode: 0 };
  }

  if (typeof payload.command === "string") {
    const g = checkToolGuard("bash", { command: payload.command }, baseDir);
    if (g.blocked) {
      return {
        stdoutJson: { permission: "deny", user_message: g.reason, agent_message: g.reason },
        exitCode: 0,
      };
    }
    return { stdoutJson: { permission: "allow" }, exitCode: 0 };
  }

  if ((typeof payload.prompt === "string" && payload.prompt.trim()) || payloadHasAttachments(payload)) {
    const prompt = typeof payload.prompt === "string" ? payload.prompt : "";
    // Cursor runs beforeReadFile on @file mentions automatically; block here on blocked/strict, raw secrets, or UI attachments
    const p = inspectPromptAndAttachments(prompt, payload, baseDir, opts);
    if (p.blocked || p.hasSecret || p.attachmentPatches.length > 0) {
      const reason = p.blocked
        ? p.reason
        : p.hasSecret
          ? formatSecretPromptReason(p.summary)
          : formatRawAttachmentBlockReason(p.stagedFiles);
      return { stdoutJson: { continue: false, user_message: reason }, exitCode: 0 };
    }
    if (p.inlineDetected) {
      return { stdoutJson: { continue: true, user_message: formatUserDetectionBanner(p.summary) }, exitCode: 0 };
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

function applyAttachmentPatches(files, patches) {
  if (!Array.isArray(files) || !Array.isArray(patches)) return;
  for (const p of patches) {
    const f = files[p.index];
    if (typeof f === "string") {
      files[p.index] = p.shadowPath;
      continue;
    }
    if (!f || typeof f !== "object") continue;
    for (const k of ["path", "filepath", "filePath", "file_path"]) {
      if (k in f) f[k] = p.shadowPath;
    }
    for (const k of ["url", "uri"]) {
      if (k in f) f[k] = p.shadowUrl;
    }
    if ("content" in f) f.content = p.sanitizedText;
    if ("text" in f) f.text = p.sanitizedText;
    if ("mention" in f) delete f.mention;
  }
}

export const DontLeakPlugin = {
  id: ${JSON.stringify(pluginId)},
  async setup(ctx) {
    const cwd = ctx?.directory || ctx?.cwd || process.cwd();
    if (ctx?.session?.hook) {
      await ctx.session.hook("prompt", async (event) => {
        if (!event || typeof event !== "object" || event[SEEN]) return;
        event[SEEN] = true;
        const text = typeof event?.prompt?.text === "string" ? event.prompt.text : "";
        const files = Array.isArray(event?.prompt?.files) ? event.prompt.files : undefined;
        if (text.trim() || (files && files.length > 0)) {
          const verdict = invokeDontLeak({ event: "chat.message", text, files, cwd });
          if (verdict.action === "block") {
            throw new Error(verdict.reason || "Blocked by Don't Leak policy.");
          }
          if (verdict.action === "sanitize" || verdict.action === "notify") {
            if (verdict.notice && typeof ctx?.ui?.notify === "function") {
              try {
                ctx.ui.notify(verdict.notice, "warning");
              } catch {}
            }
            if (verdict.action === "sanitize") {
              if (typeof verdict.output === "string" && event?.prompt && verdict.output !== text) {
                event.prompt.text = verdict.output;
                if (Array.isArray(event.prompt.files)) {
                  for (const f of event.prompt.files) {
                    if (f && typeof f === "object" && "mention" in f) delete f.mention;
                  }
                }
              }
              if (Array.isArray(verdict.attachmentPatches) && Array.isArray(event?.prompt?.files)) {
                applyAttachmentPatches(event.prompt.files, verdict.attachmentPatches);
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
          cwd,
        });
        if (verdict.action === "block") {
          throw new Error(verdict.reason || "Blocked by Don't Leak policy.");
        }
        if (verdict.action === "rewrite" && verdict.updatedArgs && event?.input && typeof event.input === "object") {
          Object.assign(event.input, verdict.updatedArgs);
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

function applyAttachmentPatches(files, patches) {
  if (!Array.isArray(files) || !Array.isArray(patches)) return;
  for (const p of patches) {
    const f = files[p.index];
    if (typeof f === "string") {
      files[p.index] = p.shadowPath;
      continue;
    }
    if (!f || typeof f !== "object") continue;
    for (const k of ["path", "filepath", "filePath", "file_path"]) {
      if (k in f) f[k] = p.shadowPath;
    }
    for (const k of ["url", "uri"]) {
      if (k in f) f[k] = p.shadowUrl;
    }
    if ("content" in f) f.content = p.sanitizedText;
    if ("text" in f) f.text = p.sanitizedText;
  }
}

export default function dontLeakExtension(pi) {
  if (!pi || typeof pi.on !== "function") return;

  pi.on("input", async (event, ctx) => {
    if (!event || typeof event !== "object" || event[SEEN]) return;
    event[SEEN] = true;
    const text = typeof event?.text === "string" ? event.text : "";
    const files = Array.isArray(event?.files) ? event.files : Array.isArray(event?.attachments) ? event.attachments : undefined;
    if (!text.trim() && (!files || files.length === 0)) return;
    const verdict = invokeDontLeak({ event: "input", text, files, cwd: process.cwd() });
    if (verdict.block) {
      const msg = verdict.reason || "Blocked by Don't Leak policy.";
      if (ctx?.ui?.notify) ctx.ui.notify(msg, "error");
      else console.error(msg);
      return { action: "handled" };
    }
    if (verdict.detected || verdict.sanitized) {
      if (ctx?.ui?.notify) {
        ctx.ui.notify(verdict.notice || "Don't Leak mendeteksi data sensitif (disanitasi otomatis).", "warning");
      }
    }
    if (Array.isArray(verdict.attachmentPatches) && files) {
      applyAttachmentPatches(files, verdict.attachmentPatches);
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
      cwd: process.cwd(),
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
            matcher:
              "read_file|view_file|view_file_outline|write_file|write_to_file|edit_file|replace_file_content|multi_replace_file_content|run_command|grep_search",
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
            matcher: "read|write|edit|bash|grep|Read|Write|Edit|MultiEdit|Bash|Grep",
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
            matcher: "Read|Write|Edit|MultiEdit|NotebookEdit|Bash|Grep",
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
            matcher: "read_file|read_many_files|write_file|replace|edit|run_shell_command|shell|grep_search",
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
        pre_write_code: [{ command: cmdFor("windsurf"), show_output: true }],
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
            matcher: "Bash|Read|Write|Edit|read_file|write_file|edit_file|apply_patch|Grep",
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

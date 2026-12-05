import { Scalar, isMap, isPair, isScalar, isSeq, parseDocument } from "yaml";
import type { Category, Finding, Policy, SanitizeResult } from "./types.js";
import { summarize, type SanitizeCallOptions } from "./engine.js";

export type StructuredFormat = "auto" | "text" | "json" | "yaml" | "env" | "csv";

export interface EngineLike {
  policy: Policy;
  scan: (text: string) => SanitizeResult;
  sanitize: (text: string, opts?: SanitizeCallOptions) => SanitizeResult;
}

export function detectStructuredFormat(
  content: string,
  filePath?: string,
): Exclude<StructuredFormat, "auto"> {
  if (filePath) {
    const clean = filePath.replace(/\\/g, "/").toLowerCase();
    const base = clean.slice(clean.lastIndexOf("/") + 1);
    if (base === ".env" || (base.startsWith(".env.") && !base.endsWith(".json") && !base.endsWith(".yaml"))) {
      return "env";
    }
    if (base.endsWith(".json")) return "json";
    if (base.endsWith(".yaml") || base.endsWith(".yml")) return "yaml";
    if (base.endsWith(".csv") || base.endsWith(".tsv")) return "csv";
    if (base.endsWith(".env")) return "env";
  }

  const trimmed = content.trim();
  if ((trimmed.startsWith("{") && trimmed.endsWith("}")) || (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
    try {
      JSON.parse(trimmed);
      return "json";
    } catch {
      /* treat as plain text when auto-sniffing without file extension */
    }
  }
  return "text";
}

interface Collector {
  findings: Finding[];
  redacted: Array<{ token: string; value: string; label: string; category: Category }>;
  blocked: boolean;
  error?: string;
  tokenState: { counters: Map<string, number>; seen: Map<string, string> };
}

function sanitizeFieldValue(
  engine: EngineLike,
  rawVal: string,
  keyHint: string | undefined,
  col: Collector,
  callOpts?: SanitizeCallOptions,
): string {
  if (!rawVal) return rawVal;

  const innerOpts: SanitizeCallOptions = {
    tokenState: col.tokenState,
    makeToken: callOpts?.makeToken,
    onRedacted: (entries) => col.redacted.push(...entries),
  };

  // When a field has a clean identifier key (e.g. client_secret, SUPABASE_SERVICE_ROLE_KEY, webhook_token)
  // and a single-token value, probing `${key}=${val}` lets contextual assignment & Shannon entropy rules fire
  // while keeping only the sanitized value itself so structure/syntax stays 100% intact.
  const canProbeKey =
    Boolean(keyHint) &&
    /^[A-Za-z0-9_.-]{1,64}$/.test(keyHint!) &&
    !/\s/.test(rawVal) &&
    rawVal.length >= 6 &&
    rawVal.length <= 512;

  if (canProbeKey) {
    const prefix = `${keyHint}=`;
    const r = engine.sanitize(prefix + rawVal, innerOpts);
    if (r.status === "error") {
      col.error = r.error ?? "sanitization failed";
      return rawVal;
    }
    const valueFindings = r.findings
      .filter((f) => f.end > prefix.length)
      .map((f) => ({
        ...f,
        start: Math.max(0, f.start - prefix.length),
        end: Math.max(0, f.end - prefix.length),
      }));
    col.findings.push(...valueFindings);
    if (r.status === "blocked") {
      col.blocked = true;
      return rawVal;
    }
    if (r.output !== undefined && r.output.startsWith(prefix)) {
      return r.output.slice(prefix.length);
    }
  }

  const r = engine.sanitize(rawVal, innerOpts);
  if (r.status === "error") {
    col.error = r.error ?? "sanitization failed";
    return rawVal;
  }
  col.findings.push(...r.findings);
  if (r.status === "blocked") {
    col.blocked = true;
    return rawVal;
  }
  return r.output ?? rawVal;
}

function finalizeStructured(
  engine: EngineLike,
  originalInput: string,
  formattedOutput: string,
  col: Collector,
  callOpts?: SanitizeCallOptions,
): SanitizeResult {
  if (col.error) {
    return engine.policy.failMode === "closed"
      ? { status: "error", findings: col.findings, summary: summarize(col.findings), error: col.error }
      : { status: "error", findings: col.findings, summary: summarize(col.findings), error: col.error, output: originalInput };
  }
  if (col.blocked) {
    return {
      status: "blocked",
      findings: col.findings,
      summary: summarize(col.findings),
    };
  }
  if (callOpts?.onRedacted && col.redacted.length > 0) {
    callOpts.onRedacted(col.redacted);
  }
  return {
    status: col.findings.length > 0 ? "sanitized" : "clean",
    output: formattedOutput,
    findings: col.findings,
    summary: summarize(col.findings),
  };
}

function sanitizeJsonNode(
  node: unknown,
  keyHint: string | undefined,
  engine: EngineLike,
  col: Collector,
  callOpts?: SanitizeCallOptions,
): unknown {
  if (col.blocked || col.error) return node;
  if (typeof node === "string") {
    return sanitizeFieldValue(engine, node, keyHint, col, callOpts);
  }
  if (Array.isArray(node)) {
    return node.map((item) => sanitizeJsonNode(item, keyHint, engine, col, callOpts));
  }
  if (node && typeof node === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      out[k] = sanitizeJsonNode(v, k, engine, col, callOpts);
    }
    return out;
  }
  return node;
}

function sanitizeYamlNode(
  node: unknown,
  keyHint: string | undefined,
  engine: EngineLike,
  col: Collector,
  callOpts?: SanitizeCallOptions,
): void {
  if (col.blocked || col.error || !node) return;
  if (isMap(node)) {
    for (const item of node.items) {
      if (isPair(item)) {
        const k = isScalar(item.key) && item.key.value !== null && item.key.value !== undefined
          ? String(item.key.value)
          : undefined;
        sanitizeYamlNode(item.value, k, engine, col, callOpts);
      }
    }
    return;
  }
  if (isSeq(node)) {
    for (const item of node.items) {
      sanitizeYamlNode(item, keyHint, engine, col, callOpts);
    }
    return;
  }
  if (isScalar(node) && typeof node.value === "string") {
    const before = node.value;
    const after = sanitizeFieldValue(engine, before, keyHint, col, callOpts);
    if (after !== before) {
      node.value = after;
      // Ensure values like "[EMPLOYEE_ID]" or "<EMAIL_001>" serialize as valid YAML strings, never sequences.
      if (!node.type || node.type === Scalar.PLAIN) {
        if (/^[\[{&*!|>%@`]|:\s|#/.test(after)) {
          node.type = Scalar.QUOTE_DOUBLE;
        }
      }
    }
  }
}

function sanitizeEnvContent(
  content: string,
  engine: EngineLike,
  col: Collector,
  callOpts?: SanitizeCallOptions,
): string {
  const lines = content.split(/\r?\n/);
  const eol = content.includes("\r\n") ? "\r\n" : "\n";
  const outLines: string[] = [];

  for (const line of lines) {
    if (col.blocked || col.error) break;
    const trimmed = line.trim();
    if (!trimmed) {
      outLines.push(line);
      continue;
    }
    if (trimmed.startsWith("#")) {
      const idx = line.indexOf("#");
      const commentBody = line.slice(idx + 1);
      const safeComment = sanitizeFieldValue(engine, commentBody, undefined, col, callOpts);
      outLines.push(line.slice(0, idx + 1) + safeComment);
      continue;
    }

    const m = /^(\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*)(.*)$/.exec(line);
    if (!m) {
      outLines.push(sanitizeFieldValue(engine, line, undefined, col, callOpts));
      continue;
    }

    const [, lhs, keyName, rhs] = m;
    if (!rhs) {
      outLines.push(line);
      continue;
    }

    // Quoted value ("..." or '...') with optional trailing # comment
    const dq = /^"((?:[^"\\]|\\.)*)"(\s*(?:#.*)?)$/.exec(rhs);
    if (dq) {
      const unescaped = dq[1]!.replace(/\\"/g, '"').replace(/\\n/g, "\n").replace(/\\\\/g, "\\");
      const safeVal = sanitizeFieldValue(engine, unescaped, keyName, col, callOpts);
      const reescaped = safeVal.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n");
      const tail = dq[2] ? sanitizeFieldValue(engine, dq[2], undefined, col, callOpts) : "";
      outLines.push(`${lhs}"${reescaped}"${tail}`);
      continue;
    }

    const sq = /^'([^']*)'(\s*(?:#.*)?)$/.exec(rhs);
    if (sq) {
      const safeVal = sanitizeFieldValue(engine, sq[1]!, keyName, col, callOpts);
      const tail = sq[2] ? sanitizeFieldValue(engine, sq[2], undefined, col, callOpts) : "";
      if (safeVal.includes("'")) {
        const reescaped = safeVal.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
        outLines.push(`${lhs}"${reescaped}"${tail}`);
      } else {
        outLines.push(`${lhs}'${safeVal}'${tail}`);
      }
      continue;
    }

    // Unquoted value with optional inline ` # comment`
    const commentIdx = rhs.search(/\s+#/);
    const rawValue = commentIdx >= 0 ? rhs.slice(0, commentIdx) : rhs;
    const inlineComment = commentIdx >= 0 ? rhs.slice(commentIdx) : "";
    const safeVal = sanitizeFieldValue(engine, rawValue.trim(), keyName, col, callOpts);
    const safeTail = inlineComment ? sanitizeFieldValue(engine, inlineComment, undefined, col, callOpts) : "";
    const needsQuotes = /[\s#"']/.test(safeVal);
    const formattedVal = needsQuotes ? `"${safeVal.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"` : safeVal;
    outLines.push(`${lhs}${formattedVal}${safeTail}`);
  }

  return outLines.join(eol);
}

function detectCsvDelimiter(sample: string, filePath?: string): string {
  if (filePath?.toLowerCase().endsWith(".tsv")) return "\t";
  const firstLine = sample.split(/\r?\n/, 1)[0] ?? "";
  const tabs = (firstLine.match(/\t/g) ?? []).length;
  const semis = (firstLine.match(/;/g) ?? []).length;
  const commas = (firstLine.match(/,/g) ?? []).length;
  if (tabs > commas && tabs >= semis) return "\t";
  if (semis > commas) return ";";
  return ",";
}

export function parseCsvRecords(content: string, delimiter: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQuotes = false;

  for (let i = 0; i < content.length; i++) {
    const ch = content[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (content[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"' && field.length === 0) {
      inQuotes = true;
    } else if (ch === delimiter) {
      row.push(field);
      field = "";
    } else if (ch === "\r" || ch === "\n") {
      if (ch === "\r" && content[i + 1] === "\n") i += 1;
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else {
      field += ch;
    }
  }

  if (inQuotes || field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

function formatCsvCell(val: string, delimiter: string): string {
  if (val.includes('"') || val.includes("\n") || val.includes("\r") || val.includes(delimiter)) {
    return `"${val.replace(/"/g, '""')}"`;
  }
  return val;
}

function sanitizeCsvContent(
  content: string,
  filePath: string | undefined,
  engine: EngineLike,
  col: Collector,
  callOpts?: SanitizeCallOptions,
): string {
  const delimiter = detectCsvDelimiter(content, filePath);
  const trailingNewline = /\r?\n$/.test(content);
  const eol = content.includes("\r\n") ? "\r\n" : "\n";
  const rows = parseCsvRecords(content, delimiter);
  if (rows.length === 0) return content;

  const headerLooksNamed =
    rows.length > 1 &&
    rows[0]!.every((cell) => /^[A-Za-z_][A-Za-z0-9_ .-]{0,63}$/.test(cell.trim()));
  const headers = headerLooksNamed ? rows[0]!.map((h) => h.trim().replace(/\s+/g, "_")) : [];

  const outRows: string[][] = [];
  for (let r = 0; r < rows.length; r++) {
    if (col.blocked || col.error) break;
    const cur = rows[r]!;
    if (r === 0 && headerLooksNamed) {
      // Still scan header cells without keyHint in case someone put a raw email/secret into row 0.
      outRows.push(cur.map((cell) => sanitizeFieldValue(engine, cell, undefined, col, callOpts)));
      continue;
    }
    outRows.push(
      cur.map((cell, cIdx) => sanitizeFieldValue(engine, cell, headers[cIdx], col, callOpts)),
    );
  }

  const serialized = outRows
    .map((r) => r.map((cell) => formatCsvCell(cell, delimiter)).join(delimiter))
    .join(eol);
  return trailingNewline && !serialized.endsWith(eol) ? serialized + eol : serialized;
}

export function sanitizeStructuredContent(
  engine: EngineLike,
  content: string,
  opts: {
    format?: StructuredFormat;
    filePath?: string;
    callOpts?: SanitizeCallOptions;
  } = {},
): SanitizeResult & { resolvedFormat: Exclude<StructuredFormat, "auto"> } {
  if (Buffer.byteLength(content, "utf8") > engine.policy.maxInputBytes) {
    return {
      status: "error",
      findings: [],
      summary: {},
      error: "input exceeds maxInputBytes",
      resolvedFormat: "text",
    };
  }

  const requested = opts.format ?? "auto";
  const resolvedFormat =
    requested === "auto" ? detectStructuredFormat(content, opts.filePath) : requested;

  if (resolvedFormat === "text") {
    return { ...engine.sanitize(content, opts.callOpts), resolvedFormat: "text" };
  }

  const col: Collector = {
    findings: [],
    redacted: [],
    blocked: false,
    tokenState: opts.callOpts?.tokenState ?? {
      counters: new Map<string, number>(),
      seen: new Map<string, string>(),
    },
  };

  if (resolvedFormat === "json") {
    let parsed: unknown;
    try {
      parsed = JSON.parse(content);
    } catch (e) {
      if (requested === "auto") {
        // E.g. tsconfig.json (JSONC with comments): fall back safely to plain-text sanitization.
        return { ...engine.sanitize(content, opts.callOpts), resolvedFormat: "text" };
      }
      return {
        status: "error",
        findings: [],
        summary: {},
        error: `Invalid JSON input: ${(e as Error).message}`,
        resolvedFormat: "json",
      };
    }
    const indent = /^\s*\n\s{4}/m.test(content) ? 4 : /\n/.test(content.trim()) ? 2 : 0;
    const sanitizedTree = sanitizeJsonNode(parsed, undefined, engine, col, opts.callOpts);
    const trailingNl = content.endsWith("\n") ? "\n" : "";
    const outJson =
      (indent > 0 ? JSON.stringify(sanitizedTree, null, indent) : JSON.stringify(sanitizedTree)) +
      trailingNl;
    return {
      ...finalizeStructured(engine, content, outJson, col, opts.callOpts),
      resolvedFormat: "json",
    };
  }

  if (resolvedFormat === "yaml") {
    const doc = parseDocument(content, { keepSourceTokens: false });
    if (doc.errors.length > 0) {
      if (requested === "auto") {
        return { ...engine.sanitize(content, opts.callOpts), resolvedFormat: "text" };
      }
      return {
        status: "error",
        findings: [],
        summary: {},
        error: `Invalid YAML input: ${doc.errors[0]!.message}`,
        resolvedFormat: "yaml",
      };
    }
    sanitizeYamlNode(doc.contents, undefined, engine, col, opts.callOpts);
    const outYaml = doc.toString();
    return {
      ...finalizeStructured(engine, content, outYaml, col, opts.callOpts),
      resolvedFormat: "yaml",
    };
  }

  if (resolvedFormat === "env") {
    const outEnv = sanitizeEnvContent(content, engine, col, opts.callOpts);
    return {
      ...finalizeStructured(engine, content, outEnv, col, opts.callOpts),
      resolvedFormat: "env",
    };
  }

  // resolvedFormat === "csv"
  const outCsv = sanitizeCsvContent(content, opts.filePath, engine, col, opts.callOpts);
  return {
    ...finalizeStructured(engine, content, outCsv, col, opts.callOpts),
    resolvedFormat: "csv",
  };
}

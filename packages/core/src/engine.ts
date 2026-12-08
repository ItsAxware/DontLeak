import {
  sanitizeStructuredContent,
  scanStructuredContent,
  type StructuredFormat,
} from "./structured.js";
import { NON_SECRET_KEY_PREFIX, PII_RULES, SECRET_RULES } from "./rules.js";
import {
  ALL_COUNTRY_PROFILES,
  type Action,
  type AllowlistEntry,
  type Category,
  type Finding,
  type Policy,
  type Rule,
  type SanitizeResult,
} from "./types.js";

export const DEFAULT_POLICY: Policy = {
  name: "default",
  actions: { pii: "redact", secret: "redact", custom_regex: "redact", blocked_words: "block" },
  enabled: { pii: true, secret: true, custom_regex: true, blocked_words: true },
  countryProfiles: [...ALL_COUNTRY_PROFILES],
  entropyDetection: true,
  reversibleTokenization: false,
  failMode: "closed",
  maxInputBytes: 1_000_000,
};

const RANK: Record<Action, number> = { warn: 0, mask: 1, redact: 2, block: 3 };

export interface SanitizeCallOptions {
  /** Shared per-request counter & value->placeholder cache (used by multi-message LLM proxy requests). */
  tokenState?: {
    counters: Map<string, number>;
    seen: Map<string, string>;
  };
  /** Custom token factory (e.g. <EMAIL_V8F2A1B> for reversible vault); receives label, category, and 1-based index. */
  makeToken?: (label: string, category: Category, index: number) => string;
  /** Invoked only after sanitization and output validation succeed. */
  onRedacted?: (entries: Array<{ token: string; value: string; label: string; category: Category }>) => void;
}

export interface BlockedWord {
  value: string;
  match?: "whole_word" | "phrase" | "exact";
  action?: Action;
  replacement?: string;
}

export interface CompiledAllowlist {
  isAllowed: (candidate: string) => boolean;
}

export interface EngineOptions {
  policy?: Policy;
  rules?: Rule[];
  blockedWords?: BlockedWord[];
  allowlist?: CompiledAllowlist;
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

export function compileAllowlist(
  entries: AllowlistEntry[],
  compileRegex?: (pattern: string) => Pick<RegExp, "lastIndex" | "exec">,
): CompiledAllowlist {
  const exactLiterals = new Set<string>();
  const domainSuffixes: string[] = [];
  const regexes: Pick<RegExp, "lastIndex" | "exec">[] = [];

  for (const e of entries) {
    const trimmed = e.value.trim();
    if (!trimmed) continue;
    if (e.kind === "regex") {
      if (compileRegex) regexes.push(compileRegex(trimmed));
      else regexes.push(new RegExp(trimmed, "iu"));
    } else if (trimmed.startsWith("@") && trimmed.length > 2) {
      domainSuffixes.push(trimmed.toLowerCase());
    } else {
      exactLiterals.add(trimmed.normalize("NFC").toLowerCase());
    }
  }

  return {
    isAllowed(candidate: string): boolean {
      if (exactLiterals.size === 0 && domainSuffixes.length === 0 && regexes.length === 0) return false;
      const lower = candidate.normalize("NFC").toLowerCase();
      if (exactLiterals.has(lower)) return true;
      if (domainSuffixes.some((sfx) => lower.endsWith(sfx) && lower.length > sfx.length)) return true;
      for (const re of regexes) {
        re.lastIndex = 0;
        const m = re.exec(candidate);
        if (m && m[0].length === candidate.length) return true;
      }
      return false;
    },
  };
}

function blockedWordRules(words: BlockedWord[]): Rule[] {
  return words
    .filter((w) => w.value.trim().length > 0)
    .map((w, i) => {
      const body = escapeRe(w.value.normalize("NFKC")).replace(/\s+/g, "\\s+");
      const src = w.match === "exact" ? body : `(?<![\\p{L}\\p{N}_])${body}(?![\\p{L}\\p{N}_])`;
      return {
        id: `blocked_words.${i}`,
        category: "blocked_words" as Category,
        label: "BLOCKED_WORD",
        severity: "high" as const,
        action: w.action,
        replacement: w.replacement,
        pattern: new RegExp(src, w.match === "exact" ? "gu" : "giu"),
      };
    });
}

export function execAll(re: Pick<RegExp, "lastIndex" | "exec">, text: string): RegExpExecArray[] {
  const matches: RegExpExecArray[] = [];
  // re2-wasm re-encodes text.slice(lastIndex) into UTF-8 WASM memory on every match;
  // sliding windows avoid O(N*M) copies while keeping longest match at chunk boundaries.
  if (!(re instanceof RegExp) && text.length > 32_768) {
    const step = 30_720;
    const windowSize = 32_768;
    const byStart = new Map<number, RegExpExecArray>();
    for (let offset = 0; offset < text.length; offset += step) {
      const isLast = offset + windowSize >= text.length;
      const slice = text.slice(offset, offset + windowSize);
      re.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = re.exec(slice)) !== null) {
        const localIdx = m.index ?? 0;
        if (!isLast && localIdx >= step) {
          if (m[0].length === 0) re.lastIndex++;
          continue;
        }
        const absIndex = offset + localIdx;
        const prev = byStart.get(absIndex);
        if (!prev || m[0].length > prev[0].length) {
          m.index = absIndex;
          byStart.set(absIndex, m);
        }
        if (m[0].length === 0) re.lastIndex++;
      }
    }
    return [...byStart.values()].sort((a, b) => (a.index ?? 0) - (b.index ?? 0));
  }
  re.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    matches.push(m);
    if (m[0].length === 0) re.lastIndex++;
  }
  return matches;
}

export function detect(
  text: string,
  rules: Rule[],
  policy: Policy,
  allowlist?: CompiledAllowlist,
): Finding[] {
  const out: Finding[] = [];
  const activeProfiles = new Set(policy.countryProfiles ?? ALL_COUNTRY_PROFILES);

  for (const rule of rules) {
    if (!policy.enabled[rule.category]) continue;
    if (rule.id === "secret.entropy" && policy.entropyDetection === false) continue;
    if (rule.profiles && !rule.profiles.some((p) => activeProfiles.has(p))) continue;

    const re =
      rule.pattern instanceof RegExp
        ? new RegExp(
            rule.pattern.source,
            rule.group !== undefined && !rule.pattern.flags.includes("d")
              ? rule.pattern.flags + "d"
              : rule.pattern.flags,
          )
        : rule.pattern;

    for (const m of execAll(re, text)) {
      if ((rule.id === "secret.entropy" || rule.id === "secret.assignment") && m[1] && NON_SECRET_KEY_PREFIX.test(m[1])) continue;
      let start = m.index ?? 0;
      let value = m[0];
      if (rule.group !== undefined) {
        const g = m[rule.group];
        if (g === undefined) continue;
        const idx = (m as RegExpExecArray & { indices?: [number, number][] }).indices?.[rule.group];
        start = idx ? idx[0] : start + m[0].lastIndexOf(g);
        value = g;
      }
      if (value.length === 0) continue;
      if (rule.validate && !rule.validate(value)) continue;

      const resolvedAction = rule.action ?? policy.actions[rule.category];
      // Masterplan 4.4: "Block mengalahkan redact dan allowlist biasa."
      if (resolvedAction !== "block" && allowlist?.isAllowed(value)) continue;

      out.push({
        ruleId: rule.id,
        category: rule.category,
        label: rule.label,
        start,
        end: start + value.length,
        severity: rule.severity,
        confidence: rule.validate ? 0.9 : 0.8,
        action: resolvedAction,
        ...(rule.replacement ? { replacement: rule.replacement } : {}),
      });
    }
  }
  return out;
}

/** Deterministic overlap resolution: strictest action, then longest, then earliest rule order. */
export function resolveOverlaps(findings: Finding[]): Finding[] {
  const sorted = [...findings].sort(
    (a, b) => a.start - b.start || RANK[b.action] - RANK[a.action] || b.end - a.end,
  );
  const out: Finding[] = [];
  for (const f of sorted) {
    const last = out[out.length - 1];
    if (last && f.start < last.end) {
      if (RANK[f.action] > RANK[last.action] || (RANK[f.action] === RANK[last.action] && f.end > last.end && f.start === last.start)) {
        out[out.length - 1] = { ...f, start: Math.min(f.start, last.start), end: Math.max(f.end, last.end) };
      } else if (f.end > last.end) {
        last.end = f.end;
      }
      continue;
    }
    out.push({ ...f });
  }
  return out;
}

function mask(v: string): string {
  if (v.length <= 4) return "*".repeat(v.length);
  return "*".repeat(v.length - 4) + v.slice(-4);
}

function apply(
  text: string,
  findings: Finding[],
  policy: Policy,
  callOpts?: SanitizeCallOptions,
): {
  output: string;
  emittedTokens: Set<string>;
  redacted: Array<{ token: string; value: string; label: string; category: Category }>;
} {
  const counters = callOpts?.tokenState?.counters ?? new Map<string, number>();
  const seen = callOpts?.tokenState?.seen ?? new Map<string, string>();
  const emittedTokens = new Set<string>();
  const redacted: Array<{ token: string; value: string; label: string; category: Category }> = [];
  let out = "";
  let pos = 0;
  for (const f of findings) {
    out += text.slice(pos, f.start);
    const value = text.slice(f.start, f.end);
    if (f.action === "warn") {
      out += value;
    } else if (f.action === "mask") {
      out += mask(value);
    } else if (f.replacement) {
      out += f.replacement;
      emittedTokens.add(f.replacement);
    } else {
      const key = `${f.label}\0${value}`;
      let ph = seen.get(key);
      if (!ph) {
        const n = (counters.get(f.label) ?? 0) + 1;
        counters.set(f.label, n);
        if (callOpts?.makeToken) {
          ph = callOpts.makeToken(f.label, f.category, n);
        } else if (policy.reversibleTokenization) {
          ph =
            f.category === "secret"
              ? `<SECRET_${f.label}_${String(n).padStart(3, "0")}>`
              : `<${f.label}_${String(n).padStart(3, "0")}>`;
        } else {
          ph = f.category === "secret" ? `<SECRET_${f.label}>` : `<${f.label}_${String(n).padStart(3, "0")}>`;
        }
        seen.set(key, ph);
        redacted.push({ token: ph, value, label: f.label, category: f.category });
      }
      out += ph;
      emittedTokens.add(ph);
    }
    pos = f.end;
  }
  return { output: out + text.slice(pos), emittedTokens, redacted };
}

export function summarize(findings: Finding[]): Record<string, number> {
  const s: Record<string, number> = {};
  for (const f of findings) s[f.label] = (s[f.label] ?? 0) + 1;
  return s;
}

export function createEngine(opts: EngineOptions = {}) {
  const policy = opts.policy ?? DEFAULT_POLICY;
  const rules = [...PII_RULES, ...SECRET_RULES, ...(opts.rules ?? []), ...blockedWordRules(opts.blockedWords ?? [])];
  const allowlist = opts.allowlist;

  function scan(text: string): SanitizeResult {
    try {
      if (Buffer.byteLength(text, "utf8") > policy.maxInputBytes) throw new Error("input exceeds maxInputBytes");
      const findings = resolveOverlaps(detect(text.normalize("NFC"), rules, policy, allowlist));
      return {
        status: findings.length ? "sanitized" : "clean",
        findings,
        summary: summarize(findings),
      };
    } catch (e) {
      // Never report "clean" when a check failed.
      return { status: "error", findings: [], summary: {}, error: (e as Error).message };
    }
  }

  function sanitize(input: string, callOpts?: SanitizeCallOptions): SanitizeResult {
    const text = input.normalize("NFC");
    const scanned = scan(text);
    if (scanned.status === "error") return policy.failMode === "closed" ? scanned : { ...scanned, output: input };
    if (scanned.status === "clean") return { ...scanned, output: text };
    if (scanned.findings.some((f) => f.action === "block")) return { ...scanned, status: "blocked" };

    const { output, emittedTokens, redacted } = apply(text, scanned.findings, policy, callOpts);
    // Output validation: nothing blocking/redactable may remain unless it is one of our emitted placeholders.
    const remaining = detect(output, rules, policy, allowlist).filter((f) => {
      if (f.action !== "redact" && f.action !== "block") return false;
      const span = output.slice(f.start, f.end);
      return !emittedTokens.has(span) && !/^<[A-Z0-9_]+>$/.test(span);
    });
    if (remaining.length) {
      return policy.failMode === "closed"
        ? { status: "error", findings: scanned.findings, summary: scanned.summary, error: "output validation failed" }
        : { ...scanned, output };
    }
    if (callOpts?.onRedacted && redacted.length > 0) {
      callOpts.onRedacted(redacted);
    }
    return { ...scanned, output };
  }

  function sanitizeStructured(
    input: string,
    format: StructuredFormat = "auto",
    callOpts?: SanitizeCallOptions & { filePath?: string },
  ) {
    return sanitizeStructuredContent(
      { policy, scan, sanitize },
      input,
      { format, filePath: callOpts?.filePath, callOpts },
    );
  }

  function scanStructured(
    input: string,
    format: StructuredFormat = "auto",
    opts?: { filePath?: string },
  ) {
    return scanStructuredContent({ policy, scan, sanitize }, input, {
      format,
      filePath: opts?.filePath,
    });
  }

  return { policy, scan, sanitize, sanitizeStructured, scanStructured, rules };
}

import { RE2 } from "re2-wasm";
import { parse, stringify } from "yaml";
import { z } from "zod";
import {
  DEFAULT_POLICY,
  compileAllowlist,
  type BlockedWord,
  type EngineOptions,
} from "./engine.js";
import type { AllowlistEntry, Rule } from "./types.js";

const action = z.enum(["warn", "mask", "redact", "block"]);
const category = z.enum(["pii", "secret", "custom_regex", "blocked_words"]);
const countryProfile = z.enum(["id", "us", "eu", "intl"]);

export const MAX_RULES = 200;

const safeReplacement = z
  .string()
  .min(1)
  .max(80)
  .refine((s) => !/[\r\n]/.test(s), "replacement cannot contain newlines")
  .optional();

export const ruleSchema = z.object({
  id: z.string().regex(/^[a-z0-9._-]{1,64}$/),
  label: z.string().regex(/^[A-Z0-9_]{1,32}$/).default("CUSTOM"),
  description: z.string().max(240).optional(),
  pattern: z.string().min(1).max(500),
  case_insensitive: z.boolean().default(false),
  severity: z.enum(["low", "medium", "high", "critical"]).default("medium"),
  action: action.default("redact"),
  replacement: safeReplacement,
  enabled: z.boolean().default(true),
});

export const wordSchema = z.object({
  value: z.string().min(1).max(200),
  group: z.string().regex(/^[a-z0-9._-]{1,40}$/).default("general"),
  match: z.enum(["whole_word", "phrase", "exact"]).default("whole_word"),
  action: action.default("block"),
  replacement: safeReplacement,
});

export const allowlistItemSchema = z.object({
  value: z.string().min(1).max(240),
  kind: z.enum(["literal", "regex"]).default("literal"),
  description: z.string().max(160).optional(),
});

export const policyPatchSchema = z.object({
  name: z.string().min(1).max(64).optional(),
  actions: z.record(category, action).optional(),
  enabled: z.record(category, z.boolean()).optional(),
  countryProfiles: z.array(countryProfile).min(1).max(4).optional(),
  entropyDetection: z.boolean().optional(),
  reversibleTokenization: z.boolean().optional(),
  failMode: z.enum(["closed", "open"]).optional(),
  maxInputBytes: z.number().int().min(1024).max(10_000_000).optional(),
});

export const configSchema = z.object({
  policy: policyPatchSchema.default({}),
  rules: z.array(ruleSchema).max(MAX_RULES).default([]),
  blocked_words: z.array(wordSchema).max(5000).default([]),
  allowlist: z.array(allowlistItemSchema).max(500).default([]),
});

export type Config = z.infer<typeof configSchema>;
export type CustomRule = z.infer<typeof ruleSchema>;
export type PolicyPatch = z.infer<typeof policyPatchSchema>;

/** Compile with RE2 (WASM): linear time, no native node-gyp build, no catastrophic backtracking. */
export function makeRe2(pattern: string, caseInsensitive = false): RegExp {
  return new RE2(pattern, caseInsensitive ? "giu" : "gu") as unknown as RegExp;
}

export function compileRule(r: CustomRule): Rule {
  return {
    id: `custom.${r.id}`,
    category: "custom_regex",
    label: r.label,
    severity: r.severity,
    action: r.action,
    ...(r.replacement ? { replacement: r.replacement } : {}),
    pattern: makeRe2(r.pattern, r.case_insensitive),
  };
}

/** Throws a readable Error if the YAML is invalid; callers must not fall back to "no protection". */
export function parseConfig(yamlText: string): Config {
  const res = configSchema.safeParse(parse(yamlText) ?? {});
  if (!res.success) {
    throw new Error(
      "invalid config: " + res.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; "),
    );
  }
  res.data.rules.forEach(compileRule);
  for (const a of res.data.allowlist) {
    if (a.kind === "regex") makeRe2(a.value, true);
  }
  return res.data;
}

export const serializeConfig = (c: Config) => stringify(c);

export function toEngineOptions(c: Config): EngineOptions {
  return {
    policy: {
      ...DEFAULT_POLICY,
      ...(c.policy.name && { name: c.policy.name }),
      ...(c.policy.failMode && { failMode: c.policy.failMode }),
      ...(c.policy.maxInputBytes && { maxInputBytes: c.policy.maxInputBytes }),
      ...(c.policy.countryProfiles && { countryProfiles: [...new Set(c.policy.countryProfiles)] }),
      ...(c.policy.entropyDetection !== undefined && { entropyDetection: c.policy.entropyDetection }),
      ...(c.policy.reversibleTokenization !== undefined && {
        reversibleTokenization: c.policy.reversibleTokenization,
      }),
      actions: { ...DEFAULT_POLICY.actions, ...c.policy.actions },
      enabled: { ...DEFAULT_POLICY.enabled, ...c.policy.enabled },
    },
    rules: c.rules.filter((r) => r.enabled).map(compileRule),
    blockedWords: c.blocked_words as BlockedWord[],
    allowlist: compileAllowlist(c.allowlist as AllowlistEntry[], (p) => makeRe2(p, true)),
  };
}

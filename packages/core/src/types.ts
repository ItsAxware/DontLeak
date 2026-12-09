export const DONT_LEAK_VERSION = "1.3.4";

export type Severity = "low" | "medium" | "high" | "critical";
export type Action = "warn" | "mask" | "redact" | "block";
export type Category = "pii" | "secret" | "custom_regex" | "blocked_words";
export type CountryProfile = "id" | "us" | "eu" | "intl";

export const ALL_COUNTRY_PROFILES: CountryProfile[] = ["id", "us", "eu", "intl"];

export interface Finding {
  ruleId: string;
  category: Category;
  /** Label used in placeholders, e.g. EMAIL, AWS_ACCESS_KEY */
  label: string;
  start: number;
  end: number;
  severity: Severity;
  confidence: number;
  action: Action;
  /** Optional custom placeholder when action is "redact", e.g. "[RESTRICTED]" */
  replacement?: string;
}

export interface Rule {
  id: string;
  category: Category;
  label: string;
  severity: Severity;
  action?: Action;
  replacement?: string;
  /** For PII rules, restricts rule execution to matching active country profiles. */
  profiles?: CountryProfile[];
  pattern: RegExp; // must have the "g" flag
  /** Return false to reject a candidate (false-positive reduction). */
  validate?: (match: string) => boolean;
  /** If set, only this capture group is flagged (e.g. value of password=...). */
  group?: number;
}

export interface AllowlistEntry {
  value: string;
  kind: "literal" | "regex";
  description?: string;
}

export interface Policy {
  name: string;
  /** Action per category. */
  actions: Record<Category, Action>;
  enabled: Record<Category, boolean>;
  /** Active country profiles for PII detectors. */
  countryProfiles: CountryProfile[];
  /** Contextual Shannon entropy detector for unstructured random tokens/keys. */
  entropyDetection: boolean;
  /** Emit unique reversible tokens (<LABEL_VXXXXXX>) for local encrypted vault storage. */
  reversibleTokenization: boolean;
  failMode: "closed" | "open";
  maxInputBytes: number;
}

export interface SanitizeResult {
  status: "clean" | "sanitized" | "blocked" | "error";
  /** Absent when blocked or error. */
  output?: string;
  /** Findings never contain original values. */
  findings: Finding[];
  summary: Record<string, number>;
  error?: string;
}

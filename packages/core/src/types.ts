export type Severity = "low" | "medium" | "high" | "critical";
export type Action = "warn" | "mask" | "redact" | "block";
export type Category = "pii" | "secret" | "custom_regex" | "blocked_words";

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
}

export interface Rule {
  id: string;
  category: Category;
  label: string;
  severity: Severity;
  action?: Action;
  pattern: RegExp; // must have the "g" flag
  /** Return false to reject a candidate (false-positive reduction). */
  validate?: (match: string) => boolean;
  /** If set, only this capture group is flagged (e.g. value of password=...). */
  group?: number;
}

export interface Policy {
  name: string;
  /** Action per category. */
  actions: Record<Category, Action>;
  enabled: Record<Category, boolean>;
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

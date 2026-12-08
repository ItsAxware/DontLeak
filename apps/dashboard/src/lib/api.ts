export const APP_VERSION = "1.3.3";

export type Action = "warn" | "mask" | "redact" | "block";
export type Category = "pii" | "secret" | "custom_regex" | "blocked_words";
export type Severity = "low" | "medium" | "high" | "critical";
export type CountryProfile = "id" | "us" | "eu" | "intl";

export interface CustomRule {
  id: string;
  label: string;
  description?: string;
  pattern: string;
  case_insensitive: boolean;
  severity: Severity;
  action: Action;
  replacement?: string;
  enabled: boolean;
}

export interface BlockedWordItem {
  value: string;
  group: string;
  match: "whole_word" | "phrase" | "exact";
  action: Action;
  replacement?: string;
}

export interface AllowlistItem {
  value: string;
  kind: "literal" | "regex";
  description?: string;
}

export interface Policy {
  name: string;
  actions: Record<Category, Action>;
  enabled: Record<Category, boolean>;
  countryProfiles: CountryProfile[];
  entropyDetection: boolean;
  reversibleTokenization: boolean;
  failMode: "closed" | "open";
  maxInputBytes: number;
}

export interface VaultStatus {
  initialized: boolean;
  count: number;
  createdAt?: string;
}

export interface ConfigData {
  policy: Partial<Policy>;
  rules: CustomRule[];
  blocked_words: BlockedWordItem[];
  allowlist: AllowlistItem[];
}

export interface OverviewData {
  scans: number;
  findings: number;
  byStatus: Record<string, number>;
  byLabel: Record<string, number>;
  hourly: Array<{
    hour: string;
    clean: number;
    sanitized: number;
    blocked: number;
    error: number;
  }>;
}

export interface AuditRow {
  id: number;
  ts: string;
  source: string;
  status: string;
  findings: number;
  summary: string;
}

export interface BuiltinRuleInfo {
  id: string;
  label: string;
  severity: Severity;
  profiles?: CountryProfile[];
}

export interface StatusData {
  ok: boolean;
  version: string;
  config: string;
  policy: Policy;
  vault?: VaultStatus;
  builtinRules: {
    pii: BuiltinRuleInfo[];
    secret: BuiltinRuleInfo[];
  };
}

export interface BackupInfo {
  name: string;
  createdAt: string;
  bytes: number;
}

export interface FindingItem {
  ruleId: string;
  category: Category;
  label: string;
  start: number;
  end: number;
  severity: Severity;
  action: Action;
}

export type StructuredFormat = "auto" | "text" | "json" | "jsonl" | "yaml" | "toml" | "env" | "csv";

export interface PlaygroundResult {
  status: "clean" | "sanitized" | "blocked" | "error";
  output?: string;
  resolvedFormat?: Exclude<StructuredFormat, "auto">;
  fileName?: string;
  extractedText?: string;
  documentFormat?: "pdf" | "docx" | "xlsx" | "pptx";
  units?: number;
  warning?: string;
  findings: FindingItem[];
  summary: Record<string, number>;
  error?: string;
}

let csrfToken = "";

export function setCsrfToken(token: string) {
  csrfToken = token;
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

export async function apiFetch<T>(
  path: string,
  options: { method?: string; body?: unknown } = {},
): Promise<T> {
  const method = options.method ?? "GET";
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  if (method !== "GET" && method !== "HEAD" && csrfToken) {
    headers["X-CSRF-Token"] = csrfToken;
  }
  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const data = (await res.json().catch(() => ({}))) as { error?: string } & T;
  if (!res.ok) {
    throw new ApiError(data.error ?? `Permintaan gagal (kode ${res.status}).`, res.status);
  }
  return data;
}

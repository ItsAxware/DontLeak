import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { homedir } from "node:os";
import { dirname, join, resolve, sep } from "node:path";
import { createRequire } from "node:module";
import type { DatabaseSync } from "node:sqlite";
import {
  DEFAULT_POLICY,
  createEngine,
  detectDocumentExtension,
  extractDocumentText,
  parseConfig,
  policyPatchSchema,
  serializeConfig,
  toEngineOptions,
  type Config,
  type Policy,
  type PolicyPatch,
  type SanitizeResult,
  type StructuredFormat,
} from "@dont-leak/core";
import { createVaultController, type VaultStatus } from "./vault.js";

export type { VaultStatus };

// require() because vite/esbuild strip the "node:" prefix from node:sqlite and then fail to resolve "sqlite".
const { DatabaseSync: Db } = createRequire(import.meta.url)("node:sqlite") as typeof import("node:sqlite");

export function configPath(): string {
  if (process.env.DONT_LEAK_CONFIG) return process.env.DONT_LEAK_CONFIG;
  if (process.env.CONFIG_DIR) return join(process.env.CONFIG_DIR, "config.yaml");
  if (process.env.DATA_DIR) return join(process.env.DATA_DIR, "config", "config.yaml");
  return join(homedir(), ".dont-leak", "config.yaml");
}

export const dataDir = (): string => process.env.DATA_DIR ?? dirname(configPath());
export const auditDbPath = (): string => process.env.DATABASE_PATH ?? join(dataDir(), "audit.db");
export const backupsDir = (): string => join(dataDir(), "backups");
const authPath = (): string => join(dataDir(), "auth.json");

/** Rejects access to Don't Leak's own config, password hash, encrypted vault keys, backups, and SQLite files. */
export function isInternalProtectedPath(candidatePath: string): boolean {
  const norm = (p: string) => {
    const r = resolve(p);
    return process.platform === "win32" ? r.toLowerCase() : r;
  };
  const target = norm(candidatePath);
  const protectedFiles = [
    configPath(),
    authPath(),
    auditDbPath(),
    join(dataDir(), "vault-keys.json"),
    join(dataDir(), "vault.db"),
  ];
  for (const f of protectedFiles) {
    const nf = norm(f);
    if (target === nf || target === `${nf}-wal` || target === `${nf}-shm`) return true;
  }
  const bDir = norm(backupsDir());
  if (target === bDir || target.startsWith(bDir + sep)) return true;
  return false;
}

function atomicWrite(targetPath: string, content: string): void {
  mkdirSync(dirname(targetPath), { recursive: true });
  const tmp = `${targetPath}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  writeFileSync(tmp, content, { mode: 0o600 });
  renameSync(tmp, targetPath);
}

/** Read on every call so edits from the dashboard/CLI apply without restart. Throws on invalid config (callers fail closed). */
export function loadConfig(): Config {
  return parseConfig(existsSync(configPath()) ? readFileSync(configPath(), "utf8") : "");
}

export function exportConfigYaml(): string {
  return serializeConfig(loadConfig());
}

export function saveConfig(c: Config): void {
  const yaml = serializeConfig(c);
  parseConfig(yaml);
  atomicWrite(configPath(), yaml);
}

export function resolvedPolicy(c: Config = loadConfig()): Policy {
  return {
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
  };
}

// ---- Backup & Rollback ----
const SAFE_BACKUP_NAME = /^[a-zA-Z0-9._-]{1,120}\.ya?ml$/;
const MAX_AUTO_BACKUPS = 25;

export interface BackupInfo {
  name: string;
  createdAt: string;
  bytes: number;
}

function resolveBackupFile(name: string): string {
  if (!SAFE_BACKUP_NAME.test(name) || name.includes("..")) {
    throw new Error("Invalid backup filename.");
  }
  const root = resolve(backupsDir());
  const full = resolve(root, name);
  if (!full.startsWith(root + sep)) {
    throw new Error("Backup path outside backups directory.");
  }
  return full;
}

function pruneAutoBackups(): void {
  const dir = backupsDir();
  if (!existsSync(dir)) return;
  const autos = readdirSync(dir)
    .filter((f) => f.startsWith("auto-") && SAFE_BACKUP_NAME.test(f))
    .map((f) => ({ f, mtime: statSync(join(dir, f)).mtimeMs }))
    .sort((a, b) => b.mtime - a.mtime);
  for (const old of autos.slice(MAX_AUTO_BACKUPS)) {
    try {
      unlinkSync(join(dir, old.f));
    } catch {
      /* ignore concurrent unlink */
    }
  }
}

export function createBackup(tag = "manual"): BackupInfo {
  const cleanTag = tag.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 24) || "manual";
  const yaml = serializeConfig(loadConfig());
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const name = `${cleanTag}-${stamp}-${randomBytes(2).toString("hex")}.yaml`;
  const target = resolveBackupFile(name);
  atomicWrite(target, yaml);
  if (cleanTag.startsWith("auto")) pruneAutoBackups();
  const st = statSync(target);
  return { name, createdAt: st.mtime.toISOString(), bytes: st.size };
}

export function listBackups(): BackupInfo[] {
  const dir = backupsDir();
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((f) => SAFE_BACKUP_NAME.test(f) && !f.endsWith(".tmp"))
    .map((name) => {
      const st = statSync(join(dir, name));
      return { name, createdAt: st.mtime.toISOString(), bytes: st.size, mtimeMs: st.mtimeMs };
    })
    .sort((a, b) => b.mtimeMs - a.mtimeMs || b.name.localeCompare(a.name))
    .map(({ name, createdAt, bytes }) => ({ name, createdAt, bytes }));
}

export function readBackupYaml(name: string): string {
  const full = resolveBackupFile(name);
  if (!existsSync(full)) throw new Error(`Backup "${name}" not found.`);
  const text = readFileSync(full, "utf8");
  parseConfig(text);
  return text;
}

export function restoreFromYaml(yamlText: string): { config: Config; preRestoreBackup?: BackupInfo } {
  const parsed = parseConfig(yamlText);
  let preRestoreBackup: BackupInfo | undefined;
  if (existsSync(configPath())) {
    try {
      preRestoreBackup = createBackup("auto-prerestore");
    } catch {
      /* current config unreadable; proceed with validated restore */
    }
  }
  saveConfig(parsed);
  return { config: parsed, preRestoreBackup };
}

export function restoreBackup(name: string): { config: Config; preRestoreBackup?: BackupInfo } {
  return restoreFromYaml(readBackupYaml(name));
}

/** Load, change, validate (applies schema defaults), save. Throws without writing on any error. */
export function mutateConfig(fn: (c: Config) => void): Config {
  const c = loadConfig();
  fn(c);
  const parsed = parseConfig(JSON.stringify(c));
  saveConfig(parsed);
  return parsed;
}

function cleanOptionalFields(obj: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v === undefined) continue;
    if ((k === "replacement" || k === "description") && (v === "" || v === null)) continue;
    out[k] = typeof v === "string" && (k === "replacement" || k === "description") ? v.trim() : v;
  }
  return out;
}

export const addRule = (rule: Record<string, unknown> & { id: string }) =>
  mutateConfig((c) => {
    if (c.rules.some((r) => r.id === rule.id)) throw new Error(`rule ${rule.id} already exists`);
    c.rules.push(cleanOptionalFields(rule) as never);
  });

export const updateRule = (id: string, patch: Record<string, unknown>) =>
  mutateConfig((c) => {
    const idx = c.rules.findIndex((r) => r.id === id);
    if (idx < 0) throw new Error(`rule ${id} not found`);
    const next: Record<string, unknown> = { ...c.rules[idx]! };
    for (const [k, v] of Object.entries(patch)) {
      if (v === undefined) continue;
      if ((k === "replacement" || k === "description") && (v === "" || v === null || (typeof v === "string" && !v.trim()))) {
        delete next[k];
      } else {
        next[k] = typeof v === "string" && (k === "replacement" || k === "description") ? v.trim() : v;
      }
    }
    next.id = id;
    c.rules[idx] = next as never;
  });

export const removeRule = (id: string) =>
  mutateConfig((c) => {
    const n = c.rules.length;
    c.rules = c.rules.filter((r) => r.id !== id);
    if (c.rules.length === n) throw new Error(`rule ${id} not found`);
  });

export const setRuleEnabled = (id: string, enabled: boolean) =>
  mutateConfig((c) => {
    const r = c.rules.find((x) => x.id === id);
    if (!r) throw new Error(`rule ${id} not found`);
    r.enabled = enabled;
  });

export const addWord = (w: { value: string; group?: string; match?: string; action?: string; replacement?: string }) =>
  mutateConfig((c) => {
    const norm = w.value.trim().normalize("NFKC");
    if (!norm) throw new Error("blocked word cannot be empty");
    const matchMode = w.match ?? "whole_word";
    const dup = c.blocked_words.some(
      (x) =>
        x.match === matchMode &&
        (matchMode === "exact" ? x.value === norm : x.value.toLowerCase() === norm.toLowerCase()),
    );
    if (dup) throw new Error(`blocked word "${norm}" already exists`);
    c.blocked_words.push(cleanOptionalFields({ ...w, value: norm }) as never);
  });

export const removeWord = (value: string, match?: string) =>
  mutateConfig((c) => {
    const norm = value.trim().normalize("NFKC");
    const n = c.blocked_words.length;
    c.blocked_words = c.blocked_words.filter((w) => {
      if (match && w.match !== match) return true;
      const same = w.match === "exact" ? w.value === norm : w.value.toLowerCase() === norm.toLowerCase();
      return !same;
    });
    if (c.blocked_words.length === n) throw new Error("word not found");
  });

export const addAllowlist = (entry: { value: string; kind?: "literal" | "regex"; description?: string }) =>
  mutateConfig((c) => {
    const val = entry.value.trim();
    if (!val) throw new Error("allowlist value cannot be empty");
    const kind = entry.kind ?? "literal";
    const dup = c.allowlist.some((x) => x.kind === kind && x.value.toLowerCase() === val.toLowerCase());
    if (dup) throw new Error(`allowlist entry "${val}" already exists`);
    c.allowlist.push(cleanOptionalFields({ value: val, kind, description: entry.description }) as never);
  });

export const removeAllowlist = (value: string, kind?: "literal" | "regex") =>
  mutateConfig((c) => {
    const val = value.trim().toLowerCase();
    const n = c.allowlist.length;
    c.allowlist = c.allowlist.filter((a) => !((!kind || a.kind === kind) && a.value.toLowerCase() === val));
    if (c.allowlist.length === n) throw new Error("allowlist entry not found");
  });

export const updatePolicy = (patch: PolicyPatch) => {
  if (existsSync(configPath())) {
    try {
      createBackup("auto-policy");
    } catch {
      /* ignore snapshot error if disk state is initializing */
    }
  }
  return mutateConfig((c) => {
    const valid = policyPatchSchema.parse(patch);
    c.policy = {
      ...c.policy,
      ...(valid.name !== undefined && { name: valid.name }),
      ...(valid.failMode !== undefined && { failMode: valid.failMode }),
      ...(valid.maxInputBytes !== undefined && { maxInputBytes: valid.maxInputBytes }),
      ...(valid.countryProfiles !== undefined && { countryProfiles: [...new Set(valid.countryProfiles)] }),
      ...(valid.entropyDetection !== undefined && { entropyDetection: valid.entropyDetection }),
      ...(valid.reversibleTokenization !== undefined && {
        reversibleTokenization: valid.reversibleTokenization,
      }),
      actions: { ...c.policy.actions, ...valid.actions },
      enabled: { ...c.policy.enabled, ...valid.enabled },
    };
  });
};

// ---- Admin password (scrypt, stored separately from config.yaml) ----
interface StoredAuth {
  salt: string;
  hash: string;
  updatedAt: string;
}

function readAuth(): StoredAuth | null {
  if (!existsSync(authPath())) return null;
  try {
    const raw = JSON.parse(readFileSync(authPath(), "utf8")) as Partial<StoredAuth>;
    if (typeof raw.salt !== "string" || typeof raw.hash !== "string") return null;
    return { salt: raw.salt, hash: raw.hash, updatedAt: raw.updatedAt ?? "" };
  } catch {
    return null;
  }
}

export const hasPassword = (): boolean => readAuth() !== null;

export function setPassword(plain: string): void {
  if (typeof plain !== "string" || plain.length < 8) {
    throw new Error("Password minimal 8 karakter.");
  }
  if (plain.length > 256) {
    throw new Error("Password maksimal 256 karakter.");
  }
  const salt = randomBytes(16);
  const hash = scryptSync(plain, salt, 64);
  const payload: StoredAuth = {
    salt: salt.toString("hex"),
    hash: hash.toString("hex"),
    updatedAt: new Date().toISOString(),
  };
  atomicWrite(authPath(), JSON.stringify(payload, null, 2));
}

export function verifyPassword(plain: string): boolean {
  if (typeof plain !== "string" || plain.length === 0 || plain.length > 256) return false;
  const stored = readAuth();
  if (!stored) return false;
  const salt = Buffer.from(stored.salt, "hex");
  const expected = Buffer.from(stored.hash, "hex");
  const actual = scryptSync(plain, salt, expected.length);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

const vault = createVaultController({
  getDataDir: dataDir,
  verifyAdminPassword: verifyPassword,
  hasAdminPassword: hasPassword,
});

export const isVaultInitialized = vault.isVaultInitialized;
export const getVaultStatus = vault.getVaultStatus;
export const initVault = vault.initVault;
export const sealVaultTokens = vault.sealVaultTokens;
export const detokenizeText = vault.detokenizeText;
export const purgeVault = vault.purgeVault;

export function rotatePassword(currentPlain: string, nextPlain: string): void {
  if (!verifyPassword(currentPlain)) {
    const err = new Error("Password saat ini salah.");
    (err as Error & { status?: number }).status = 401;
    throw err;
  }
  setPassword(nextPlain);
  vault.rewrapVaultKey(currentPlain, nextPlain);
}

// ---- Audit: counts and labels only. Never content, values, or hashes of values. ----
let db: DatabaseSync | undefined;
let dbPath = "";

function open(): DatabaseSync {
  const p = auditDbPath();
  if (db && dbPath === p) return db;
  if (db) {
    try {
      db.close();
    } catch {
      /* ignore */
    }
  }
  mkdirSync(dirname(p), { recursive: true });
  db = new Db(p);
  dbPath = p;
  db.exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=3000;
    CREATE TABLE IF NOT EXISTS audit(
      id INTEGER PRIMARY KEY,
      ts TEXT NOT NULL,
      source TEXT NOT NULL,
      status TEXT NOT NULL,
      findings INTEGER NOT NULL,
      summary TEXT NOT NULL
    )`);
  return db;
}

export type AuditSource = "mcp" | "dashboard" | "cli" | "hook" | "proxy";

export interface AuditRow {
  id: number;
  ts: string;
  source: string;
  status: string;
  findings: number;
  summary: string;
}

/** Never throws: an audit failure must not break or leak from sanitization. */
export function audit(source: AuditSource, r: Pick<SanitizeResult, "status" | "summary" | "findings">): void {
  try {
    open()
      .prepare("INSERT INTO audit(ts,source,status,findings,summary) VALUES(?,?,?,?,?)")
      .run(new Date().toISOString(), source, r.status, r.findings.length, JSON.stringify(r.summary));
  } catch (e) {
    console.error("audit write failed:", (e as Error).message);
  }
}

/** Shared execution pipeline across MCP, Dashboard, CLI, Hooks, and HTTP Proxy. */
export function executeProtection(
  content: string,
  source: AuditSource,
  mode: "sanitize" | "scan" = "sanitize",
  opts: {
    recordAudit?: boolean;
    format?: StructuredFormat;
    filePath?: string;
    tokenState?: { counters: Map<string, number>; seen: Map<string, string> };
  } = {},
): SanitizeResult & { resolvedFormat?: Exclude<StructuredFormat, "auto"> } {
  const shouldAudit = opts.recordAudit !== false;
  const cfg = loadConfig();
  const engineOpts = toEngineOptions(cfg);
  const engine = createEngine(engineOpts);

  if (mode === "scan") {
    const r =
      (opts.format && opts.format !== "text") || opts.filePath
        ? engine.scanStructured(content, opts.format ?? "auto", { filePath: opts.filePath })
        : engine.scan(content);
    if (shouldAudit) audit(source, r);
    return r;
  }

  const useVault = Boolean(engineOpts.policy?.reversibleTokenization && isVaultInitialized());
  const callOpts = {
    ...(opts.tokenState ? { tokenState: opts.tokenState } : {}),
    ...(opts.filePath ? { filePath: opts.filePath } : {}),
    ...(useVault
      ? {
          makeToken: (label: string, cat: "pii" | "secret" | "custom_regex" | "blocked_words") => {
            const hex = randomBytes(3).toString("hex").toUpperCase();
            return cat === "secret" ? `<SECRET_${label}_V${hex}>` : `<${label}_V${hex}>`;
          },
          onRedacted: (
            items: Array<{
              token: string;
              value: string;
              label: string;
              category: "pii" | "secret" | "custom_regex" | "blocked_words";
            }>,
          ) => {
            try {
              sealVaultTokens(items, source);
            } catch (e) {
              console.error("vault seal failed:", (e as Error).message);
            }
          },
        }
      : {}),
  };

  if (opts.format && opts.format !== "text") {
    const sr = engine.sanitizeStructured(content, opts.format, callOpts);
    if (shouldAudit) audit(source, sr);
    return sr;
  }
  if (!opts.format && opts.filePath) {
    const sr = engine.sanitizeStructured(content, "auto", callOpts);
    if (shouldAudit) audit(source, sr);
    return sr;
  }

  const r = engine.sanitize(content, callOpts);
  if (shouldAudit) audit(source, r);
  return r;
}

export interface ReadableFileContent {
  text: string;
  isDocument: boolean;
  documentFormat?: "pdf" | "docx" | "xlsx" | "pptx";
  units?: number;
  warning?: string;
}

/** Reads a text file or extracts text from a local .pdf / .docx / .xlsx / .pptx buffer safely in-process. */
export function extractReadableBuffer(
  buf: Buffer,
  filePath: string,
  maxBytes: number,
): ReadableFileContent {
  const docExt = detectDocumentExtension(filePath);
  if (docExt) {
    // Allow binary container files up to max(maxBytes * 4, 8 MB), while extracted text still obeys maxBytes.
    const maxArchiveBytes = Math.max(maxBytes * 4, 8_000_000);
    if (buf.length > maxArchiveBytes) {
      throw new Error(`Document size (${buf.length}B) exceeds limit (${maxArchiveBytes}B).`);
    }
    const extracted = extractDocumentText(buf, docExt, { maxOutputBytes: maxBytes });
    if (Buffer.byteLength(extracted.text, "utf8") > maxBytes) {
      throw new Error(`Extracted document text exceeds maxInputBytes (${maxBytes}B).`);
    }
    return {
      text: extracted.text,
      isDocument: true,
      documentFormat: extracted.format,
      units: extracted.units,
      ...(extracted.warning ? { warning: extracted.warning } : {}),
    };
  }

  if (buf.length > maxBytes) {
    throw new Error(`File size (${buf.length}B) exceeds maxInputBytes (${maxBytes}B).`);
  }
  if (buf.includes(0)) {
    throw new Error("Binary files are not supported (supported documents: .pdf, .docx, .xlsx, .pptx).");
  }
  return { text: buf.toString("utf8"), isDocument: false };
}

export function recentAudit(limit = 100, status?: string): AuditRow[] {
  const cap = Math.max(1, Math.min(limit, 500));
  if (status && status !== "all") {
    return open()
      .prepare("SELECT id,ts,source,status,findings,summary FROM audit WHERE status=? ORDER BY id DESC LIMIT ?")
      .all(status, cap) as unknown as AuditRow[];
  }
  return open()
    .prepare("SELECT id,ts,source,status,findings,summary FROM audit ORDER BY id DESC LIMIT ?")
    .all(cap) as unknown as AuditRow[];
}

export interface HourlyBucket {
  hour: string;
  clean: number;
  sanitized: number;
  blocked: number;
  error: number;
}

export function overview() {
  const d = open();
  const by = d
    .prepare("SELECT status, COUNT(*) n, SUM(findings) f FROM audit GROUP BY status")
    .all() as { status: string; n: number; f: number }[];
  const scans = by.reduce((a, b) => a + b.n, 0);
  const findings = by.reduce((a, b) => a + (b.f ?? 0), 0);
  const byStatus = Object.fromEntries(by.map((b) => [b.status, b.n]));

  // Aggregate findings per label across up to latest 2000 audit entries.
  const summaries = d
    .prepare("SELECT summary FROM audit WHERE findings > 0 ORDER BY id DESC LIMIT 2000")
    .all() as { summary: string }[];
  const byLabel: Record<string, number> = {};
  for (const row of summaries) {
    try {
      const parsed = JSON.parse(row.summary) as Record<string, number>;
      for (const [k, v] of Object.entries(parsed)) {
        if (typeof v === "number") byLabel[k] = (byLabel[k] ?? 0) + v;
      }
    } catch {
      /* skip malformed */
    }
  }

  // Last 24 hours bucketed by UTC hour so the chart answers a real question with real rows.
  const now = new Date();
  now.setUTCMinutes(0, 0, 0);
  const since = new Date(now.getTime() - 23 * 3_600_000).toISOString();
  const rawHourly = d
    .prepare("SELECT substr(ts, 1, 13) h, status, COUNT(*) n FROM audit WHERE ts >= ? GROUP BY h, status")
    .all(since) as { h: string; status: string; n: number }[];

  const map = new Map<string, HourlyBucket>();
  for (let i = 23; i >= 0; i--) {
    const dt = new Date(now.getTime() - i * 3_600_000);
    const key = dt.toISOString().slice(0, 13);
    const label = `${String(dt.getHours()).padStart(2, "0")}:00`;
    map.set(key, { hour: label, clean: 0, sanitized: 0, blocked: 0, error: 0 });
  }
  for (const r of rawHourly) {
    const b = map.get(r.h);
    if (b && (r.status === "clean" || r.status === "sanitized" || r.status === "blocked" || r.status === "error")) {
      b[r.status] += r.n;
    }
  }

  return { scans, findings, byStatus, byLabel, hourly: [...map.values()] };
}

import {
  createEngine,
  summarize,
  toEngineOptions,
  type Action,
  type Category,
  type Finding,
  type Severity,
} from "@dont-leak/core";
import {
  audit,
  extractReadableBuffer,
  isInternalProtectedPath,
  loadConfig,
  resolvedPolicy,
} from "@dont-leak/storage";
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { basename, extname, join, relative, resolve } from "node:path";
import { isSensitiveSecretFilePath } from "./hooks.js";

const IGNORED_DIR_NAMES = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "out",
  ".next",
  ".nuxt",
  ".turbo",
  ".cache",
  ".dont-leak-cache",
  "coverage",
  "vendor",
  ".venv",
  "venv",
  "__pycache__",
  "backups",
]);

const SKIPPED_BINARY_EXTS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".avif",
  ".bmp",
  ".ico",
  ".woff",
  ".woff2",
  ".ttf",
  ".otf",
  ".eot",
  ".mp3",
  ".mp4",
  ".mov",
  ".webm",
  ".wav",
  ".zip",
  ".tar",
  ".gz",
  ".tgz",
  ".7z",
  ".rar",
  ".wasm",
  ".db",
  ".sqlite",
  ".sqlite3",
  ".exe",
  ".dll",
  ".so",
  ".dylib",
  ".pyc",
  ".class",
  ".jar",
]);

const SKIPPED_LOCKFILES = new Set([
  "pnpm-lock.yaml",
  "package-lock.json",
  "npm-shrinkwrap.json",
  "yarn.lock",
  "bun.lock",
  "bun.lockb",
  "cargo.lock",
  "poetry.lock",
  "composer.lock",
  "go.sum",
]);

export type ScanFailMode = "any" | "secret" | "block";

export interface ScanLocationFinding {
  line: number;
  column: number;
  ruleId: string;
  category: Category;
  label: string;
  severity: Severity;
  action: Action;
}

export interface ScannedFileReport {
  path: string;
  relativePath: string;
  documentFormat?: "pdf" | "docx" | "xlsx" | "pptx";
  findings: ScanLocationFinding[];
}

export interface ScanSummaryReport {
  ok: boolean;
  exitCode: number;
  mode: "paths" | "staged" | "diff";
  failOn: ScanFailMode;
  scannedFiles: number;
  flaggedFiles: number;
  totalFindings: number;
  summary: Record<string, number>;
  warnings: string[];
  files: ScannedFileReport[];
}

function buildLineStarts(text: string): number[] {
  const starts = [0];
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

function offsetToLineCol(starts: number[], offset: number): { line: number; column: number } {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (starts[mid]! <= offset) lo = mid + 1;
    else hi = mid - 1;
  }
  const lineIdx = Math.max(0, hi);
  return {
    line: lineIdx + 1,
    column: offset - starts[lineIdx]! + 1,
  };
}

function shouldSkipAutoPath(filePath: string): boolean {
  const base = basename(filePath).toLowerCase();
  if (SKIPPED_LOCKFILES.has(base)) return true;
  if (base.endsWith(".min.js") || base.endsWith(".min.css") || base.endsWith(".map")) return true;
  const ext = extname(base);
  if (SKIPPED_BINARY_EXTS.has(ext)) return true;
  return false;
}

function walkDirectory(dir: string, out: string[]): void {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (entry.name.startsWith(".git") && entry.isDirectory()) continue;
    if (entry.isDirectory()) {
      if (IGNORED_DIR_NAMES.has(entry.name)) continue;
      walkDirectory(join(dir, entry.name), out);
    } else if (entry.isFile()) {
      const full = join(dir, entry.name);
      if (!shouldSkipAutoPath(full)) out.push(full);
    }
  }
}

function listDirectoryFiles(dir: string, respectGitignore: boolean): string[] {
  if (respectGitignore) {
    const gitProbe = spawnSync(
      "git",
      ["-C", dir, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
      { encoding: "buffer", maxBuffer: 16 * 1024 * 1024, timeout: 10000 },
    );
    if (gitProbe.status === 0 && gitProbe.stdout) {
      const rels = gitProbe.stdout
        .toString("utf8")
        .split("\0")
        .filter(Boolean);
      const out: string[] = [];
      for (const rel of rels) {
        const parts = rel.split("/");
        if (parts.some((p) => IGNORED_DIR_NAMES.has(p))) continue;
        const full = resolve(dir, rel);
        if (!shouldSkipAutoPath(full) && existsSync(full)) {
          try {
            if (statSync(full).isFile()) out.push(full);
          } catch {
            /* skip vanished file */
          }
        }
      }
      return out;
    }
  }

  const out: string[] = [];
  walkDirectory(dir, out);
  return out;
}

function getGitRepoRoot(cwd: string): string | null {
  const r = spawnSync("git", ["-C", cwd, "rev-parse", "--show-toplevel"], {
    encoding: "utf8",
    timeout: 5000,
  });
  if (r.status !== 0 || !r.stdout.trim()) return null;
  return resolve(r.stdout.trim());
}

function listDiffGitFiles(repoRoot: string, diffRef: string): Array<{ fullPath: string; relPosix: string }> {
  const cleanRef = diffRef.trim();
  if (!cleanRef || cleanRef.startsWith("-")) {
    throw new Error(`Invalid --diff reference: "${diffRef}"`);
  }
  const r = spawnSync(
    "git",
    ["-C", repoRoot, "diff", "--name-only", "--diff-filter=ACMR", "-z", cleanRef, "--"],
    { encoding: "buffer", maxBuffer: 16 * 1024 * 1024, timeout: 10000 },
  );
  if (r.status !== 0) {
    throw new Error(`git diff failed for "${cleanRef}": ${(r.stderr?.toString("utf8") ?? "").trim()}`);
  }
  if (!r.stdout) return [];
  return r.stdout
    .toString("utf8")
    .split("\0")
    .filter(Boolean)
    .map((relPosix) => ({
      relPosix,
      fullPath: resolve(repoRoot, relPosix),
    }));
}

function globToRegExp(pattern: string): { re: RegExp; dirOnly: boolean; hasSlash: boolean } {
  let p = pattern.trim().replace(/\\/g, "/");
  const dirOnly = p.endsWith("/");
  if (dirOnly) p = p.replace(/\/+$/, "");
  p = p.replace(/^\/+/, "");
  const hasSlash = p.includes("/");
  let regexStr = "^";
  for (let i = 0; i < p.length; i++) {
    const ch = p[i]!;
    if (ch === "*" && p[i + 1] === "*") {
      if (p[i + 2] === "/") {
        regexStr += "(?:.*/)?";
        i += 2;
      } else {
        regexStr += ".*";
        i += 1;
      }
    } else if (ch === "*") {
      regexStr += "[^/]*";
    } else if (ch === "?") {
      regexStr += "[^/]";
    } else if ("+.^$|()[]{}".includes(ch)) {
      regexStr += "\\" + ch;
    } else {
      regexStr += ch;
    }
  }
  regexStr += dirOnly ? "(?:/.*)?$" : "$";
  return { re: new RegExp(regexStr, "i"), dirOnly, hasSlash };
}

function loadDontLeakIgnore(roots: string[]): (relPosix: string) => boolean {
  const rules: Array<{ re: RegExp; dirOnly: boolean; hasSlash: boolean }> = [];
  const seenFiles = new Set<string>();
  for (const r of roots) {
    if (!r) continue;
    const f = join(r, ".dontleakignore");
    if (seenFiles.has(f) || !existsSync(f)) continue;
    seenFiles.add(f);
    try {
      const lines = readFileSync(f, "utf8").split(/\r?\n/);
      for (const raw of lines) {
        const trimmed = raw.trim();
        if (!trimmed || trimmed.startsWith("#")) continue;
        rules.push(globToRegExp(trimmed));
      }
    } catch {
      /* ignore unreadable .dontleakignore */
    }
  }
  if (rules.length === 0) return () => false;
  return (relPosix: string) => {
    const clean = relPosix.replace(/\\/g, "/").replace(/^\.\//, "");
    const base = basename(clean);
    const segments = clean.split("/");
    for (const rule of rules) {
      if (rule.hasSlash) {
        if (rule.re.test(clean)) return true;
      } else if (rule.dirOnly) {
        if (segments.some((seg) => rule.re.test(seg))) return true;
      } else if (rule.re.test(base) || rule.re.test(clean)) {
        return true;
      }
    }
    return false;
  };
}

const INLINE_IGNORE_LINE_RE = /dont-leak(?::\s*|-)?ignore-line\b/i;
const INLINE_IGNORE_NEXT_RE = /dont-leak(?::\s*|-)?ignore-next-line\b/i;

function isSuppressedByInlineComment(lines: string[], oneBasedLine: number): boolean {
  const cur = lines[oneBasedLine - 1] ?? "";
  if (INLINE_IGNORE_LINE_RE.test(cur)) return true;
  if (oneBasedLine >= 2 && INLINE_IGNORE_NEXT_RE.test(lines[oneBasedLine - 2] ?? "")) return true;
  return false;
}

function listStagedGitFiles(repoRoot: string): Array<{ fullPath: string; relPosix: string }> {
  const r = spawnSync(
    "git",
    ["-C", repoRoot, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"],
    { encoding: "buffer", maxBuffer: 16 * 1024 * 1024, timeout: 10000 },
  );
  if (r.status !== 0 || !r.stdout) return [];
  return r.stdout
    .toString("utf8")
    .split("\0")
    .filter(Boolean)
    .map((relPosix) => ({
      relPosix,
      fullPath: resolve(repoRoot, relPosix),
    }));
}

function readStagedGitBlob(repoRoot: string, relPosix: string, fullPath: string): Buffer | null {
  const r = spawnSync("git", ["-C", repoRoot, "show", `:${relPosix}`], {
    encoding: "buffer",
    maxBuffer: 32 * 1024 * 1024,
    timeout: 10000,
  });
  if (r.status === 0 && r.stdout) return r.stdout;
  if (existsSync(fullPath)) {
    try {
      return readFileSync(fullPath);
    } catch {
      return null;
    }
  }
  return null;
}

function findingTriggersFailure(f: ScanLocationFinding, failOn: ScanFailMode): boolean {
  if (failOn === "block") return f.action === "block";
  if (failOn === "secret") return f.action === "block" || f.category === "secret";
  // failOn === "any": any actionable match (block, redact, mask) fails the scan; warn-only passes.
  return f.action !== "warn";
}

export function runScan(opts: {
  paths?: string[];
  cwd?: string;
  staged?: boolean;
  diffRef?: string;
  failOn?: ScanFailMode;
  respectGitignore?: boolean;
} = {}): ScanSummaryReport {
  const baseCwd = resolve(opts.cwd ?? process.cwd());
  const failOn: ScanFailMode = opts.failOn ?? "any";
  const respectGitignore = opts.respectGitignore !== false;
  const repoRoot = getGitRepoRoot(baseCwd);
  const isIgnoredByRuleFile = loadDontLeakIgnore([repoRoot ?? "", baseCwd]);

  const cfg = loadConfig();
  const pol = resolvedPolicy(cfg);
  const engine = createEngine(toEngineOptions(cfg));

  const allFindings: Finding[] = [];
  const fileReports: ScannedFileReport[] = [];
  const warnings: string[] = [];
  let scannedFiles = 0;

  const scanExtractedContent = (
    readable: ReturnType<typeof extractReadableBuffer>,
    fullPath: string,
    relPosix: string,
  ): ScanLocationFinding[] => {
    if (readable.warning) {
      warnings.push(`${relPosix}: ${readable.warning}`);
      if (!readable.text.trim()) return [];
    }
    const res = engine.scanStructured(readable.text, readable.isDocument ? "text" : "auto", {
      filePath: readable.isDocument ? undefined : fullPath,
    });
    if (res.status === "error") {
      throw new Error(`Scan engine error on ${relPosix}: ${res.error}`);
    }
    if (res.findings.length === 0) return [];
    const nfc = readable.text.normalize("NFC");
    const starts = buildLineStarts(nfc);
    const lines = readable.isDocument ? [] : nfc.split(/\r?\n/);
    const locs: ScanLocationFinding[] = [];
    for (const f of res.findings) {
      const loc = offsetToLineCol(starts, f.start);
      if (!readable.isDocument && isSuppressedByInlineComment(lines, loc.line)) {
        continue;
      }
      allFindings.push(f);
      locs.push({
        line: loc.line,
        column: loc.column,
        ruleId: f.ruleId,
        category: f.category,
        label: f.label,
        severity: f.severity,
        action: f.action,
      });
    }
    return locs;
  };

  if (opts.staged || opts.diffRef) {
    if (!repoRoot) {
      throw new Error(`Not inside a Git repository: ${baseCwd}`);
    }
    const gitItems = opts.staged
      ? listStagedGitFiles(repoRoot)
      : listDiffGitFiles(repoRoot, opts.diffRef!);

    for (const item of gitItems) {
      if (isInternalProtectedPath(item.fullPath) || isIgnoredByRuleFile(item.relPosix)) continue;
      const fileFindings: ScanLocationFinding[] = [];

      // Block staging/committing raw .env, .pem, .key, id_rsa, etc. directly into Git history.
      if (isSensitiveSecretFilePath(item.relPosix)) {
        const sf: Finding = {
          ruleId: "git.sensitive_file",
          category: "secret",
          label: "SENSITIVE_FILE",
          start: 0,
          end: 0,
          severity: "critical",
          confidence: 1,
          action: "block",
        };
        allFindings.push(sf);
        fileFindings.push({
          line: 1,
          column: 1,
          ruleId: sf.ruleId,
          category: sf.category,
          label: sf.label,
          severity: sf.severity,
          action: sf.action,
        });
      }

      if (!shouldSkipAutoPath(item.fullPath)) {
        const buf = opts.staged
          ? readStagedGitBlob(repoRoot, item.relPosix, item.fullPath)
          : existsSync(item.fullPath)
            ? readFileSync(item.fullPath)
            : null;
        if (buf) {
          let readable: ReturnType<typeof extractReadableBuffer> | null = null;
          try {
            readable = extractReadableBuffer(buf, item.fullPath, pol.maxInputBytes);
          } catch {
            readable = null;
          }
          if (readable) {
            scannedFiles += 1;
            const extractedFindings = scanExtractedContent(readable, item.fullPath, item.relPosix);
            fileFindings.push(...extractedFindings);
            if (fileFindings.length > 0) {
              fileReports.push({
                path: item.fullPath,
                relativePath: item.relPosix,
                ...(readable.documentFormat ? { documentFormat: readable.documentFormat } : {}),
                findings: fileFindings,
              });
              continue;
            }
          }
        }
      }

      if (fileFindings.length > 0) {
        scannedFiles += 1;
        fileReports.push({
          path: item.fullPath,
          relativePath: item.relPosix,
          findings: fileFindings,
        });
      }
    }
  } else {
    const rawTargets = opts.paths && opts.paths.length > 0 ? opts.paths : ["."];
    const candidateFiles: Array<{ path: string; explicit: boolean }> = [];
    const seenPaths = new Set<string>();

    for (const raw of rawTargets) {
      const target = resolve(baseCwd, raw);
      if (!existsSync(target)) {
        throw new Error(`Path not found: ${raw}`);
      }
      const st = statSync(target);
      if (st.isFile()) {
        if (!seenPaths.has(target)) {
          seenPaths.add(target);
          candidateFiles.push({ path: target, explicit: true });
        }
      } else if (st.isDirectory()) {
        for (const f of listDirectoryFiles(target, respectGitignore)) {
          if (!seenPaths.has(f)) {
            seenPaths.add(f);
            candidateFiles.push({ path: f, explicit: false });
          }
        }
      }
    }

    for (const item of candidateFiles) {
      if (isInternalProtectedPath(item.path)) {
        if (item.explicit) {
          throw new Error("Scanning Don't Leak internal config, auth, and vault files is denied.");
        }
        continue;
      }

      const relRoot = repoRoot && item.path.startsWith(repoRoot) ? repoRoot : baseCwd;
      const relCheck = relative(relRoot, item.path).replace(/\\/g, "/");
      if (!item.explicit && isIgnoredByRuleFile(relCheck)) continue;

      let buf: Buffer;
      try {
        buf = readFileSync(item.path);
      } catch (e) {
        if (item.explicit) throw e;
        continue;
      }

      let readable: ReturnType<typeof extractReadableBuffer>;
      try {
        readable = extractReadableBuffer(buf, item.path, pol.maxInputBytes);
      } catch (e) {
        if (item.explicit) throw e;
        continue;
      }

      scannedFiles += 1;
      const rel = relative(baseCwd, item.path).replace(/\\/g, "/") || basename(item.path);
      const locs = scanExtractedContent(readable, item.path, rel);
      if (locs.length > 0) {
        fileReports.push({
          path: item.path,
          relativePath: rel,
          ...(readable.documentFormat ? { documentFormat: readable.documentFormat } : {}),
          findings: locs,
        });
      }
    }
  }

  const shouldFail = fileReports.some((fr) =>
    fr.findings.some((f) => findingTriggersFailure(f, failOn)),
  );
  const aggSummary = summarize(allFindings);
  audit("cli", {
    status: shouldFail
      ? allFindings.some((f) => f.action === "block")
        ? "blocked"
        : "sanitized"
      : allFindings.length > 0
        ? "sanitized"
        : "clean",
    findings: allFindings,
    summary: aggSummary,
  });

  return {
    ok: !shouldFail,
    exitCode: shouldFail ? 1 : 0,
    mode: opts.staged ? "staged" : opts.diffRef ? "diff" : "paths",
    failOn,
    scannedFiles,
    flaggedFiles: fileReports.length,
    totalFindings: allFindings.length,
    summary: aggSummary,
    warnings,
    files: fileReports,
  };
}

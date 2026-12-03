import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const tempRoot = mkdtempSync(join(tmpdir(), "dls-"));
process.env.DONT_LEAK_CONFIG = join(tempRoot, "config.yaml");
const s = await import("../src/index.js");

describe("storage", () => {
  it("rule + word + policy lifecycle persists, validates, and auto-snapshots policy changes", () => {
    s.addRule({ id: "emp", label: "EMP", pattern: "EMP-[0-9]+" });
    expect(() => s.addRule({ id: "emp", pattern: "x" })).toThrow(/exists/);
    expect(() => s.addRule({ id: "bad", pattern: "(?=x)" })).toThrow();
    expect(s.loadConfig().rules.map((r) => r.id)).toEqual(["emp"]);
    s.updateRule("emp", { action: "block", severity: "high" });
    expect(s.loadConfig().rules[0]!.action).toBe("block");
    s.setRuleEnabled("emp", false);
    expect(s.loadConfig().rules[0]!.enabled).toBe(false);

    s.addWord({ value: "secret project" });
    expect(() => s.addWord({ value: "Secret Project" })).toThrow(/exists/);
    s.removeWord("  secret project  ");
    s.removeRule("emp");
    expect(s.loadConfig().rules).toEqual([]);

    s.updatePolicy({
      failMode: "open",
      countryProfiles: ["id", "intl"],
      actions: { pii: "mask", secret: "block", custom_regex: "redact", blocked_words: "block" },
    });
    expect(s.resolvedPolicy().failMode).toBe("open");
    expect(s.resolvedPolicy().countryProfiles).toEqual(["id", "intl"]);
    expect(s.resolvedPolicy().actions.pii).toBe("mask");
    expect(s.listBackups().some((b) => b.name.startsWith("auto-policy-"))).toBe(true);
  });

  it("allowlist CRUD, custom replacement clearing, and match-scoped word deletion", () => {
    s.addRule({ id: "tkt", label: "TICKET", pattern: "TKT-[0-9]+", replacement: "[TICKET]" });
    expect(s.loadConfig().rules[0]!.replacement).toBe("[TICKET]");
    s.updateRule("tkt", { replacement: "" });
    expect(s.loadConfig().rules[0]!.replacement).toBeUndefined();
    s.removeRule("tkt");

    s.addWord({ value: "ProjectX", match: "whole_word", action: "redact", replacement: "[INTERNAL]" });
    s.addWord({ value: "ProjectX", match: "exact", action: "block" });
    expect(s.loadConfig().blocked_words).toHaveLength(2);
    s.removeWord("projectx", "whole_word");
    expect(s.loadConfig().blocked_words).toHaveLength(1);
    expect(s.loadConfig().blocked_words[0]!.match).toBe("exact");
    s.removeWord("ProjectX", "exact");

    s.addAllowlist({ value: "@example.com", kind: "literal", description: "test domain" });
    s.addAllowlist({ value: "EMP-000[0-9]{3}", kind: "regex" });
    expect(() => s.addAllowlist({ value: "@EXAMPLE.COM", kind: "literal" })).toThrow(/exists/);
    expect(() => s.addAllowlist({ value: "(?=bad)", kind: "regex" })).toThrow();
    expect(s.loadConfig().allowlist).toHaveLength(2);
    s.removeAllowlist("@example.com", "literal");
    expect(s.loadConfig().allowlist).toHaveLength(1);
    s.removeAllowlist("emp-000[0-9]{3}", "regex");
    expect(s.loadConfig().allowlist).toHaveLength(0);
  });

  it("manual backup, rollback restore, invalid YAML rejection, and path-traversal guard", () => {
    s.addWord({ value: "codename-alpha", action: "block" });
    const snap = s.createBackup("manual");
    expect(s.listBackups().some((b) => b.name === snap.name)).toBe(true);

    s.removeWord("codename-alpha");
    expect(s.loadConfig().blocked_words).toHaveLength(0);

    expect(() => s.restoreFromYaml("rules:\n  - { id: bad, pattern: '(?=x)' }")).toThrow();
    expect(() => s.restoreBackup("../config.yaml")).toThrow(/Invalid backup/);

    const restored = s.restoreBackup(snap.name);
    expect(restored.config.blocked_words.map((w) => w.value)).toEqual(["codename-alpha"]);
    expect(restored.preRestoreBackup?.name).toMatch(/^auto-prerestore-/);
  });

  it("password hash scrypt lifecycle and resilience to corrupt auth.json", () => {
    writeFileSync(join(tempRoot, "auth.json"), "{not-valid-json");
    expect(s.hasPassword()).toBe(false);
    expect(() => s.setPassword("short")).toThrow(/minimal 8/);
    s.setPassword("correct-horse-battery");
    expect(s.hasPassword()).toBe(true);
    expect(s.verifyPassword("wrong-password")).toBe(false);
    expect(s.verifyPassword("correct-horse-battery")).toBe(true);
  });

  it("supports CONFIG_DIR, DATA_DIR, and DATABASE_PATH environment variables", () => {
    const dir2 = mkdtempSync(join(tmpdir(), "dls-env-"));
    const prevCfg = process.env.DONT_LEAK_CONFIG;
    delete process.env.DONT_LEAK_CONFIG;
    process.env.CONFIG_DIR = join(dir2, "etc");
    process.env.DATA_DIR = join(dir2, "var");
    process.env.DATABASE_PATH = join(dir2, "var", "privacy.db");
    try {
      expect(s.configPath()).toBe(join(dir2, "etc", "config.yaml"));
      expect(s.auditDbPath()).toBe(join(dir2, "var", "privacy.db"));
      s.audit("cli", { status: "clean", summary: {}, findings: [] });
      expect(s.overview().scans).toBe(1);
    } finally {
      delete process.env.CONFIG_DIR;
      delete process.env.DATA_DIR;
      delete process.env.DATABASE_PATH;
      process.env.DONT_LEAK_CONFIG = prevCfg;
    }
  });

  it("audit stores counts only and aggregates with hourly series", () => {
    s.audit("mcp", { status: "sanitized", summary: { EMAIL: 2 }, findings: [{}, {}] as never });
    s.audit("dashboard", { status: "clean", summary: {}, findings: [] });
    const ov = s.overview();
    expect(ov.scans).toBe(2);
    expect(ov.findings).toBe(2);
    expect(ov.byStatus).toEqual({ sanitized: 1, clean: 1 });
    expect(ov.byLabel).toEqual({ EMAIL: 2 });
    expect(ov.hourly).toHaveLength(24);
    expect(s.recentAudit(1)[0]).toMatchObject({ source: "dashboard", status: "clean" });
  });
});

import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

process.env.DONT_LEAK_CONFIG = join(mkdtempSync(join(tmpdir(), "dlcli-")), "config.yaml");
const { addAllowlist, addRule, listBackups, loadConfig } = await import("@dont-leak/storage");
const { runCli, runDiagnostics } = await import("../src/index.js");

describe("cli commands", () => {
  it("non-interactive setup preserves existing rules & allowlist and doctor succeeds", async () => {
    addRule({ id: "keep-me", label: "KEEP", pattern: "KEEP-[0-9]+" });
    addAllowlist({ value: "@example.com", kind: "literal" });
    expect(await runCli(["setup", "--yes"])).toBe(0);
    expect(loadConfig().rules.map((r) => r.id)).toEqual(["keep-me"]);
    expect(loadConfig().allowlist.map((a) => a.value)).toEqual(["@example.com"]);
    expect(runDiagnostics().ok).toBe(true);
    expect(await runCli(["doctor"])).toBe(0);
  });

  it("backup and restore round-trip via CLI", async () => {
    expect(await runCli(["backup", "release-check"])).toBe(0);
    const snap = listBackups().find((b) => b.name.startsWith("release-check-"));
    expect(snap).toBeDefined();
    expect(await runCli(["restore", snap!.name])).toBe(0);
    expect(await runCli(["restore", "../outside.yaml"])).toBe(1);
  });
});

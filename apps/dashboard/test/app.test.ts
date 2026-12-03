import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

process.env.DONT_LEAK_CONFIG = join(mkdtempSync(join(tmpdir(), "dld-")), "config.yaml");
const { createApp } = await import("../server/app.js");

const BOOT = "init-secret-code";
const app = createApp({ allowedHosts: ["localhost:3000"], bootstrapCode: BOOT });

let cookie = "";
let csrf = "";

async function req(
  path: string,
  init: RequestInit = {},
  opts: { host?: string; origin?: string; withCsrf?: boolean; withCookie?: boolean } = {},
) {
  const host = opts.host ?? "localhost:3000";
  const headers: Record<string, string> = {
    host,
    "content-type": "application/json",
    ...(opts.origin ? { origin: opts.origin } : {}),
    ...(opts.withCookie !== false && cookie ? { cookie } : {}),
    ...(opts.withCsrf !== false && csrf ? { "x-csrf-token": csrf } : {}),
    ...((init.headers as Record<string, string>) ?? {}),
  };
  const res = await app.request("http://x" + path, { ...init, headers });
  const setCookieHeader = res.headers.get("set-cookie");
  if (setCookieHeader) {
    cookie = setCookieHeader.split(";")[0]!;
  }
  return res;
}

const post = (path: string, body: unknown, opts?: Parameters<typeof req>[2]) =>
  req(path, { method: "POST", body: JSON.stringify(body) }, opts);

describe("dashboard api with scrypt session + CSRF", () => {
  it("blocks unauthenticated access, bad hosts, and cross-site origins, while /api/health is public", async () => {
    expect((await req("/api/health")).status).toBe(200);
    expect((await req("/api/status")).status).toBe(401);
    expect((await req("/api/auth/session", {}, { host: "evil.com" })).status).toBe(403);
    expect((await post("/api/auth/setup", { bootstrapCode: BOOT, password: "valid-password-123" }, { origin: "http://evil.com" })).status).toBe(403);

    const s0 = await (await req("/api/auth/session")).json();
    expect(s0).toEqual({ authenticated: false, setupRequired: true });
  });

  it("initializes admin password with bootstrap code, enforces CSRF, and supports logout/login", async () => {
    expect((await post("/api/auth/setup", { bootstrapCode: "wrong", password: "valid-password-123" })).status).toBe(401);

    const setupRes = await post("/api/auth/setup", { bootstrapCode: BOOT, password: "valid-password-123" });
    expect(setupRes.status).toBe(200);
    csrf = (await setupRes.json()).csrf;
    expect(csrf).toBeTruthy();

    // Setup cannot be run a second time.
    expect((await post("/api/auth/setup", { bootstrapCode: BOOT, password: "another-password" })).status).toBe(403);

    // Mutating call without CSRF fails with 403.
    expect((await post("/api/playground", { content: "test" }, { withCsrf: false })).status).toBe(403);

    // Logout + re-login with scrypt password.
    expect((await post("/api/auth/logout", {})).status).toBe(200);
    expect((await req("/api/status")).status).toBe(401);
    expect((await post("/api/auth/login", { password: "wrong-password" })).status).toBe(401);

    const loginRes = await post("/api/auth/login", { password: "valid-password-123" });
    expect(loginRes.status).toBe(200);
    csrf = (await loginRes.json()).csrf;
    expect((await req("/api/status")).status).toBe(200);
  });

  it("playground uses shared engine and audits without storing sensitive content", async () => {
    const r = await (await post("/api/playground", { content: "mail a@b.co" })).json();
    expect(r.output).toBe("mail <EMAIL_001>");
    const a = JSON.stringify(await (await req("/api/audit")).json());
    expect(a).toContain("dashboard");
    expect(a).not.toContain("a@b.co");
    expect((await (await req("/api/overview")).json()).scans).toBe(1);
  });

  it("rules CRUD, RE2 live test, blocked words, and policy update work end-to-end", async () => {
    expect((await post("/api/rules", { id: "emp", label: "EMP", pattern: "EMP-[0-9]{6}" })).status).toBe(200);
    expect((await (await post("/api/rules/test", { pattern: "EMP-[0-9]{6}", sample: "id EMP-123456" })).json()).count).toBe(1);
    expect((await (await post("/api/playground", { content: "EMP-123456" })).json()).output).toBe("<EMP_001>");
    expect((await post("/api/rules", { id: "bad", pattern: "(?=x)" })).status).toBe(400);
    expect((await req("/api/rules/emp", { method: "DELETE" })).status).toBe(200);

    const polRes = await req("/api/policy", { method: "PUT", body: JSON.stringify({ failMode: "closed", actions: { pii: "mask", secret: "redact", custom_regex: "redact", blocked_words: "block" } }) });
    expect(polRes.status).toBe(200);
    expect((await (await post("/api/playground", { content: "a@b.co" })).json()).output).toBe("**b.co");

    const snapRes = await post("/api/config/backup", { tag: "ui" });
    expect(snapRes.status).toBe(200);
    const snapName = (await snapRes.json()).backup.name as string;

    await req("/api/policy", { method: "PUT", body: JSON.stringify({ actions: { pii: "redact", secret: "redact", custom_regex: "redact", blocked_words: "block" } }) });
    expect((await (await post("/api/playground", { content: "a@b.co" })).json()).output).toBe("<EMAIL_001>");

    expect((await post("/api/config/restore", { name: "../bad.yaml" })).status).toBe(400);
    expect((await post("/api/config/restore", { name: snapName })).status).toBe(200);
    expect((await (await post("/api/playground", { content: "a@b.co" })).json()).output).toBe("**b.co");
  });

  it("supports allowlist CRUD, countryProfiles filtering, and custom replacement placeholders", async () => {
    await req("/api/policy", {
      method: "PUT",
      body: JSON.stringify({
        countryProfiles: ["id", "intl"],
        actions: { pii: "redact", secret: "redact", custom_regex: "redact", blocked_words: "block" },
      }),
    });

    // EU IBAN skipped when only id+intl profiles are active; ID NIK still redacted.
    const noEu = await (await post("/api/playground", { content: "IBAN DE89370400440532013000 NIK 3171014507900003" })).json();
    expect(noEu.output).toBe("IBAN DE89370400440532013000 NIK <NIK_001>");

    // Allowlist skips redact on @example.com, while custom replacement applies on rules & redact words.
    expect((await post("/api/allowlist", { value: "@example.com", kind: "literal", description: "test domain" })).status).toBe(200);
    expect((await post("/api/rules", { id: "tkt", label: "TICKET", pattern: "TKT-[0-9]{4}", replacement: "[TICKET]" })).status).toBe(200);
    expect((await post("/api/blocked-words", { value: "ProjectGaruda", match: "whole_word", action: "redact", replacement: "[CODENAME]" })).status).toBe(200);
    expect((await post("/api/blocked-words", { value: "ProjectGaruda", match: "exact", action: "block" })).status).toBe(200);

    const mixed = await (await post("/api/playground", { content: "dev@example.com real@corp.id TKT-1024 projectgaruda" })).json();
    expect(mixed.output).toBe("dev@example.com <EMAIL_001> [TICKET] [CODENAME]");

    // Block always overrides allowlist (exact case match triggers block).
    expect((await post("/api/allowlist", { value: "ProjectGaruda", kind: "literal" })).status).toBe(200);
    const blocked = await (await post("/api/playground", { content: "ProjectGaruda" })).json();
    expect(blocked.status).toBe("blocked");

    // Match-scoped word delete + allowlist delete.
    expect((await post("/api/blocked-words/delete", { value: "ProjectGaruda", match: "exact" })).status).toBe(200);
    const afterDelete = await (await post("/api/playground", { content: "ProjectGaruda" })).json();
    expect(afterDelete.status).toBe("clean"); // now redact word remains, and allowlist skips non-block!
    expect((await post("/api/allowlist/delete", { value: "ProjectGaruda", kind: "literal" })).status).toBe(200);
  });

  it("initializes encrypted vault, seals reversible tokens in playground, rejects wrong password, and detokenizes", async () => {
    expect((await post("/api/vault/init", { password: "wrong-password" })).status).toBe(401);
    const initRes = await post("/api/vault/init", { password: "valid-password-123" });
    expect(initRes.status).toBe(200);

    const pg = await (
      await post("/api/playground", {
        content: "Send report to finance@corp.id using TOKEN=9fK3mPq8Rw2Lx7Nz4Vb6Cd1Fg5Hj0Kl3",
      })
    ).json();
    expect(pg.output).toMatch(/<EMAIL_V[0-9A-F]{6}>/);
    expect(pg.output).toMatch(/<SECRET_HIGH_ENTROPY_SECRET_V[0-9A-F]{6}>/);

    expect((await post("/api/vault/detokenize", { text: pg.output, password: "bad" })).status).toBe(401);
    const detok = await (
      await post("/api/vault/detokenize", { text: pg.output, password: "valid-password-123" })
    ).json();
    expect(detok.output).toBe("Send report to finance@corp.id using TOKEN=9fK3mPq8Rw2Lx7Nz4Vb6Cd1Fg5Hj0Kl3");
    expect(detok.restoredCount).toBe(2);

    const purgeRes = await (await post("/api/vault/purge", { password: "valid-password-123" })).json();
    expect(purgeRes.deleted).toBe(2);
  });
});

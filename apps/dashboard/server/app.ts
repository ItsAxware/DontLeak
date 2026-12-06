import {
  DONT_LEAK_VERSION,
  PII_RULES,
  SECRET_RULES,
  execAll,
  makeRe2,
} from "@dont-leak/core";
import {
  addAllowlist,
  addRule,
  addWord,
  configPath,
  createBackup,
  detokenizeText,
  executeProtection,
  exportConfigYaml,
  extractReadableBuffer,
  getVaultStatus,
  hasPassword,
  initVault,
  listBackups,
  loadConfig,
  overview,
  purgeVault,
  recentAudit,
  removeAllowlist,
  removeRule,
  removeWord,
  resolvedPolicy,
  restoreBackup,
  restoreFromYaml,
  rotatePassword,
  setPassword,
  setRuleEnabled,
  updatePolicy,
  updateRule,
  verifyPassword,
} from "@dont-leak/storage";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, statSync } from "node:fs";
import { extname, join, resolve, sep } from "node:path";
import { Hono, type Context } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import { z } from "zod";

const same = (a: string, b: string) =>
  a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));

interface Session {
  csrf: string;
  expiresAt: number;
}

const SESSION_COOKIE = "dl_session";
const SESSION_TTL_MS = 12 * 3_600_000;
const RATE_WINDOW_MS = 5 * 60_000;
const MAX_AUTH_FAILS = 8;

const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".woff2": "font/woff2",
  ".woff": "font/woff",
  ".svg": "image/svg+xml",
  ".json": "application/json; charset=utf-8",
};

export interface AppOptions {
  allowedHosts: string[];
  bootstrapCode?: string;
  clientDir?: string;
}

export function createApp(opts: AppOptions) {
  const app = new Hono();
  const sessions = new Map<string, Session>();
  const failures = new Map<string, { count: number; resetAt: number }>();

  function getValidSession(sid: string | undefined): Session | null {
    if (!sid) return null;
    const s = sessions.get(sid);
    if (!s) return null;
    if (Date.now() > s.expiresAt) {
      sessions.delete(sid);
      return null;
    }
    return s;
  }

  function checkRateLimit(key: string): void {
    const now = Date.now();
    const rec = failures.get(key);
    if (rec && now < rec.resetAt && rec.count >= MAX_AUTH_FAILS) {
      const err = new Error("Terlalu banyak percobaan gagal. Coba lagi dalam beberapa menit.");
      (err as Error & { status?: number }).status = 429;
      throw err;
    }
  }

  function recordFailure(key: string): void {
    const now = Date.now();
    const rec = failures.get(key);
    if (!rec || now >= rec.resetAt) {
      failures.set(key, { count: 1, resetAt: now + RATE_WINDOW_MS });
    } else {
      rec.count += 1;
    }
  }

  function issueSession(c: Context): string {
    // Prune expired sessions opportunistically.
    const now = Date.now();
    for (const [k, v] of sessions) {
      if (now > v.expiresAt) sessions.delete(k);
    }
    const sid = randomBytes(32).toString("hex");
    const csrf = randomBytes(24).toString("hex");
    sessions.set(sid, { csrf, expiresAt: now + SESSION_TTL_MS });
    const isSecure = (c.req.header("x-forwarded-proto") ?? "") === "https";
    setCookie(c, SESSION_COOKIE, sid, {
      httpOnly: true,
      sameSite: "Strict",
      secure: isSecure,
      path: "/",
      maxAge: SESSION_TTL_MS / 1000,
    });
    return csrf;
  }

  // DNS-rebinding & Origin guard + security headers.
  app.use("*", async (c, next) => {
    const host = c.req.header("host") ?? "";
    if (!opts.allowedHosts.includes(host)) return c.text("Host tidak diizinkan.", 403);

    const method = c.req.method;
    if (method !== "GET" && method !== "HEAD") {
      const origin = c.req.header("origin");
      if (origin) {
        let originHost = "";
        try {
          originHost = new URL(origin).host;
        } catch {
          return c.json({ error: "Origin tidak valid." }, 403);
        }
        if (!opts.allowedHosts.includes(originHost)) {
          return c.json({ error: "Origin lintas situs ditolak." }, 403);
        }
      }
    }

    c.header("X-Content-Type-Options", "nosniff");
    c.header("X-Frame-Options", "DENY");
    c.header(
      "Content-Security-Policy",
      "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; font-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'",
    );
    await next();
  });

  app.onError((e, c) => {
    const status = ((e as Error & { status?: number }).status ?? 400) as 400 | 401 | 403 | 429;
    return c.json({ error: e.message }, status);
  });

  // Minimal unauthenticated liveness probe for Docker HEALTHCHECK and systemd installer.
  app.get("/api/health", (c) => c.json({ ok: true }));

  // ---- Auth endpoints (public / session-aware) ----
  app.get("/api/auth/session", (c) => {
    const setupRequired = !hasPassword();
    const sess = getValidSession(getCookie(c, SESSION_COOKIE));
    if (!sess || setupRequired) {
      return c.json({ authenticated: false, setupRequired });
    }
    return c.json({ authenticated: true, setupRequired: false, csrf: sess.csrf });
  });

  app.post("/api/auth/setup", async (c) => {
    if (hasPassword()) return c.json({ error: "Password admin sudah diatur." }, 403);
    const clientKey = c.req.header("x-forwarded-for") ?? "local";
    checkRateLimit(clientKey);
    const body = z
      .object({
        bootstrapCode: z.string().min(1),
        password: z.string().min(8, "Password minimal 8 karakter.").max(256),
      })
      .parse(await c.req.json());

    if (!opts.bootstrapCode || !same(body.bootstrapCode.trim(), opts.bootstrapCode)) {
      recordFailure(clientKey);
      return c.json({ error: "Kode inisialisasi dari terminal tidak cocok." }, 401);
    }
    setPassword(body.password);
    failures.delete(clientKey);
    const csrf = issueSession(c);
    return c.json({ ok: true, csrf });
  });

  app.post("/api/auth/login", async (c) => {
    if (!hasPassword()) return c.json({ error: "Password admin belum diatur." }, 400);
    const clientKey = c.req.header("x-forwarded-for") ?? "local";
    checkRateLimit(clientKey);
    const body = z.object({ password: z.string().min(1).max(256) }).parse(await c.req.json());
    if (!verifyPassword(body.password)) {
      recordFailure(clientKey);
      return c.json({ error: "Password salah." }, 401);
    }
    failures.delete(clientKey);
    const csrf = issueSession(c);
    return c.json({ ok: true, csrf });
  });

  app.post("/api/auth/logout", (c) => {
    const sid = getCookie(c, SESSION_COOKIE);
    const sess = getValidSession(sid);
    if (sess) {
      const hdr = c.req.header("x-csrf-token") ?? "";
      if (!same(hdr, sess.csrf)) return c.json({ error: "Token CSRF tidak valid." }, 403);
      if (sid) sessions.delete(sid);
    }
    deleteCookie(c, SESSION_COOKIE, { path: "/" });
    return c.json({ ok: true });
  });

  // ---- Protected API middleware: requires valid session cookie + X-CSRF-Token on writes ----
  app.use("/api/*", async (c, next) => {
    if (c.req.path.startsWith("/api/auth/")) return next();
    const sess = getValidSession(getCookie(c, SESSION_COOKIE));
    if (!sess) return c.json({ error: "Sesi berakhir atau belum masuk." }, 401);
    if (c.req.method !== "GET" && c.req.method !== "HEAD") {
      const hdr = c.req.header("x-csrf-token") ?? "";
      if (!same(hdr, sess.csrf)) return c.json({ error: "Token CSRF tidak valid." }, 403);
    }
    await next();
  });

  app.post("/api/auth/password", async (c) => {
    const sess = getValidSession(getCookie(c, SESSION_COOKIE));
    if (!sess) return c.json({ error: "Belum masuk." }, 401);
    const hdr = c.req.header("x-csrf-token") ?? "";
    if (!same(hdr, sess.csrf)) return c.json({ error: "Token CSRF tidak valid." }, 403);
    const body = z
      .object({
        currentPassword: z.string().min(1),
        newPassword: z.string().min(8, "Password baru minimal 8 karakter.").max(256),
      })
      .parse(await c.req.json());
    rotatePassword(body.currentPassword, body.newPassword);
    return c.json({ ok: true });
  });

  // ---- Core dashboard endpoints ----
  app.get("/api/status", (c) =>
    c.json({
      ok: true,
      version: DONT_LEAK_VERSION,
      config: configPath(),
      policy: resolvedPolicy(),
      vault: getVaultStatus(),
      builtinRules: {
        pii: PII_RULES.map((r) => ({ id: r.id, label: r.label, severity: r.severity, profiles: r.profiles })),
        secret: SECRET_RULES.map((r) => ({ id: r.id, label: r.label, severity: r.severity })),
      },
    }),
  );

  app.get("/api/overview", (c) => c.json(overview()));

  app.get("/api/audit", (c) => {
    const limit = Number(c.req.query("limit") ?? 100) || 100;
    const status = c.req.query("status");
    return c.json(recentAudit(limit, status));
  });

  app.get("/api/config", (c) => {
    const config = loadConfig();
    return c.json({ config, policy: resolvedPolicy(config) });
  });

  app.get("/api/config/backups", (c) =>
    c.json({ backups: listBackups(), yaml: exportConfigYaml() }),
  );

  app.post("/api/config/backup", async (c) => {
    const body = z.object({ tag: z.string().max(24).optional() }).parse(await c.req.json().catch(() => ({})));
    return c.json({ ok: true, backup: createBackup(body.tag ?? "manual"), backups: listBackups() });
  });

  app.post("/api/config/restore", async (c) => {
    const body = z
      .object({
        name: z.string().min(1).max(120).optional(),
        yaml: z.string().min(1).max(1_000_000).optional(),
      })
      .refine((v) => Boolean(v.name || v.yaml), "Specify backup name or yaml text.")
      .parse(await c.req.json());
    const res = body.name ? restoreBackup(body.name) : restoreFromYaml(body.yaml!);
    return c.json({
      ok: true,
      config: res.config,
      policy: resolvedPolicy(res.config),
      preRestoreBackup: res.preRestoreBackup,
      backups: listBackups(),
    });
  });

  app.put("/api/policy", async (c) => {
    const config = updatePolicy(await c.req.json());
    return c.json({ config, policy: resolvedPolicy(config) });
  });

  app.post("/api/rules", async (c) => c.json(addRule(await c.req.json())));
  app.put("/api/rules/:id", async (c) => c.json(updateRule(c.req.param("id"), await c.req.json())));
  app.delete("/api/rules/:id", (c) => c.json(removeRule(c.req.param("id"))));
  app.post("/api/rules/:id/enabled", async (c) => {
    const body = z.object({ enabled: z.boolean() }).parse(await c.req.json());
    return c.json(setRuleEnabled(c.req.param("id"), body.enabled));
  });

  app.post("/api/rules/test", async (c) => {
    const body = z
      .object({
        pattern: z.string().min(1).max(500),
        sample: z.string().max(20_000),
        case_insensitive: z.boolean().optional(),
      })
      .parse(await c.req.json());
    try {
      const re = makeRe2(body.pattern, Boolean(body.case_insensitive));
      const matches = execAll(re, body.sample).map((m) => ({
        start: m.index ?? 0,
        end: (m.index ?? 0) + m[0].length,
      }));
      return c.json({ valid: true, count: matches.length, matches });
    } catch (e) {
      return c.json({ valid: false, error: (e as Error).message }, 400);
    }
  });

  app.post("/api/blocked-words", async (c) => c.json(addWord(await c.req.json())));
  app.post("/api/blocked-words/delete", async (c) => {
    const body = z
      .object({
        value: z.string().min(1),
        match: z.enum(["whole_word", "phrase", "exact"]).optional(),
      })
      .parse(await c.req.json());
    return c.json(removeWord(body.value, body.match));
  });

  app.post("/api/allowlist", async (c) => c.json(addAllowlist(await c.req.json())));
  app.post("/api/allowlist/delete", async (c) => {
    const body = z
      .object({
        value: z.string().min(1),
        kind: z.enum(["literal", "regex"]).optional(),
      })
      .parse(await c.req.json());
    return c.json(removeAllowlist(body.value, body.kind));
  });

  const structuredFormatSchema = z
    .enum(["auto", "text", "json", "jsonl", "yaml", "toml", "env", "csv"])
    .default("auto");

  app.post("/api/playground", async (c) => {
    const body = z
      .object({
        content: z.string().max(1_000_000),
        mode: z.enum(["sanitize", "scan"]).default("sanitize"),
        format: structuredFormatSchema,
      })
      .parse(await c.req.json());
    return c.json(executeProtection(body.content, "dashboard", body.mode, { format: body.format }));
  });

  app.post("/api/playground/file", async (c) => {
    const body = z
      .object({
        fileName: z.string().min(1).max(255),
        dataBase64: z.string().max(12_000_000),
        mode: z.enum(["sanitize", "scan"]).default("sanitize"),
        format: structuredFormatSchema,
      })
      .parse(await c.req.json());
    const pol = resolvedPolicy();
    const buf = Buffer.from(body.dataBase64, "base64");
    const safeName = body.fileName.replace(/[\\/]/g, "_");
    const readable = extractReadableBuffer(buf, safeName, pol.maxInputBytes);
    const effectiveFormat = readable.isDocument
      ? body.format !== "auto"
        ? body.format
        : "text"
      : body.format;
    const r = executeProtection(readable.text, "dashboard", body.mode, {
      format: effectiveFormat,
      filePath: readable.isDocument ? undefined : safeName,
    });
    return c.json({
      ...r,
      fileName: safeName,
      extractedText: readable.text,
      ...(readable.documentFormat ? { documentFormat: readable.documentFormat, units: readable.units } : {}),
      ...(readable.warning ? { warning: readable.warning } : {}),
    });
  });

  // ---- Human-only Encrypted Token Vault endpoints (Masterplan 4.3) ----
  app.get("/api/vault/status", (c) =>
    c.json({ ...getVaultStatus(), enabled: Boolean(resolvedPolicy().reversibleTokenization) }),
  );

  app.post("/api/vault/init", async (c) => {
    const body = z.object({ password: z.string().min(1).max(256) }).parse(await c.req.json());
    const vault = initVault(body.password);
    const config = updatePolicy({ reversibleTokenization: true });
    return c.json({ ok: true, vault, policy: resolvedPolicy(config) });
  });

  app.post("/api/vault/detokenize", async (c) => {
    const body = z
      .object({
        text: z.string().min(1).max(1_000_000),
        password: z.string().min(1).max(256),
      })
      .parse(await c.req.json());
    return c.json({ ok: true, ...detokenizeText(body.text, body.password) });
  });

  app.post("/api/vault/purge", async (c) => {
    const body = z.object({ password: z.string().min(1).max(256) }).parse(await c.req.json());
    const res = purgeVault(body.password);
    return c.json({ ok: true, ...res, vault: getVaultStatus() });
  });

  // ---- Static Vite SPA serving (with strict path-traversal protection) ----
  if (opts.clientDir) {
    const root = resolve(opts.clientDir);
    app.get("*", (c) => {
      if (c.req.path.startsWith("/api/")) return c.json({ error: "Endpoint tidak ditemukan." }, 404);
      const reqPath = c.req.path === "/" ? "index.html" : c.req.path.replace(/^\/+/, "");
      const candidate = resolve(root, reqPath);
      if (candidate !== root && !candidate.startsWith(root + sep)) {
        return c.text("Akses ditolak.", 403);
      }
      const target =
        existsSync(candidate) && statSync(candidate).isFile() ? candidate : join(root, "index.html");
      if (!existsSync(target)) {
        return c.text("Build klien belum tersedia. Jalankan pnpm --filter dont-leak-dashboard build.", 503);
      }
      const ext = extname(target).toLowerCase();
      c.header("Content-Type", MIME[ext] ?? "application/octet-stream");
      if (c.req.path.startsWith("/assets/")) {
        c.header("Cache-Control", "public, max-age=31536000, immutable");
      }
      return c.body(readFileSync(target));
    });
  }

  return app;
}

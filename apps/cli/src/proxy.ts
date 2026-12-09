import type { Finding, SanitizeResult } from "@dont-leak/core";
import { audit, executeProtection, resolvedPolicy } from "@dont-leak/storage";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { Readable } from "node:stream";

export interface ProxyOptions {
  host?: string;
  port?: number;
  /** Default upstream URL when request path does not start with /openai, /anthropic, or /gemini. */
  upstream?: string;
  fetchImpl?: typeof fetch;
}

const ROUTE_PREFIXES: Array<{ prefix: string; target: string }> = [
  { prefix: "/openai/", target: "https://api.openai.com/" },
  { prefix: "/anthropic/", target: "https://api.anthropic.com/" },
  { prefix: "/gemini/", target: "https://generativelanguage.googleapis.com/" },
];

export function resolveUpstreamUrl(
  reqUrl: string,
  defaultUpstream: string,
  customExplicit: boolean,
): string {
  if (!customExplicit) {
    for (const { prefix, target } of ROUTE_PREFIXES) {
      if (reqUrl.startsWith(prefix)) {
        return target.replace(/\/+$/, "") + "/" + reqUrl.slice(prefix.length);
      }
    }
  }
  const base = defaultUpstream.replace(/\/+$/, "");
  const suffix = reqUrl.startsWith("/") ? reqUrl : "/" + reqUrl;
  return base + suffix;
}

interface PayloadScanState {
  scannedSegments: number;
  blocked: boolean;
  error?: string;
  findings: Finding[];
  summary: Record<string, number>;
  tokenState: {
    counters: Map<string, number>;
    seen: Map<string, string>;
  };
}

function sanitizeTextSegment(text: string, state: PayloadScanState): string {
  if (!text) return text;
  state.scannedSegments += 1;
  const r: SanitizeResult = executeProtection(text, "proxy", "sanitize", {
    recordAudit: false,
    tokenState: state.tokenState,
  });
  for (const f of r.findings) state.findings.push(f);
  for (const [k, v] of Object.entries(r.summary)) {
    state.summary[k] = (state.summary[k] ?? 0) + v;
  }
  if (r.status === "blocked" || r.status === "error") {
    state.blocked = true;
    if (r.error) state.error = r.error;
    return "";
  }
  return r.output ?? text;
}

function sanitizeContentBlocks(blocks: unknown[], state: PayloadScanState): unknown[] {
  return blocks.map((b) => {
    if (!b || typeof b !== "object") return b;
    const rec = { ...(b as Record<string, unknown>) };
    if (typeof rec.text === "string") {
      rec.text = sanitizeTextSegment(rec.text, state);
    }
    if (typeof rec.content === "string") {
      rec.content = sanitizeTextSegment(rec.content, state);
    } else if (Array.isArray(rec.content)) {
      rec.content = sanitizeContentBlocks(rec.content, state);
    }
    if (typeof rec.output === "string") {
      rec.output = sanitizeTextSegment(rec.output, state);
    }
    return rec;
  });
}

/** Sanitizes OpenAI, Anthropic, and Gemini JSON request payloads without mutating model/tool schemas. */
export function sanitizeLlmJsonBody(
  body: Record<string, unknown>,
): { sanitizedBody: Record<string, unknown>; state: PayloadScanState } {
  const state: PayloadScanState = {
    scannedSegments: 0,
    blocked: false,
    findings: [],
    summary: {},
    tokenState: {
      counters: new Map<string, number>(),
      seen: new Map<string, string>(),
    },
  };
  const next: Record<string, unknown> = { ...body };

  if (typeof next.prompt === "string") {
    next.prompt = sanitizeTextSegment(next.prompt, state);
  } else if (Array.isArray(next.prompt)) {
    next.prompt = next.prompt.map((p) => (typeof p === "string" ? sanitizeTextSegment(p, state) : p));
  }

  if (typeof next.system === "string") {
    next.system = sanitizeTextSegment(next.system, state);
  } else if (Array.isArray(next.system)) {
    next.system = sanitizeContentBlocks(next.system, state);
  }

  if (typeof next.instructions === "string") {
    next.instructions = sanitizeTextSegment(next.instructions, state);
  }

  if (typeof next.input === "string") {
    next.input = sanitizeTextSegment(next.input, state);
  } else if (Array.isArray(next.input)) {
    next.input = sanitizeContentBlocks(next.input, state);
  }

  if (Array.isArray(next.messages)) {
    next.messages = next.messages.map((msg) => {
      if (!msg || typeof msg !== "object") return msg;
      const m = { ...(msg as Record<string, unknown>) };
      if (typeof m.content === "string") {
        m.content = sanitizeTextSegment(m.content, state);
      } else if (Array.isArray(m.content)) {
        m.content = sanitizeContentBlocks(m.content, state);
      }
      return m;
    });
  }

  // Gemini generateContent / streamGenerateContent format
  if (Array.isArray(next.contents)) {
    next.contents = next.contents.map((item) => {
      if (!item || typeof item !== "object") return item;
      const c = { ...(item as Record<string, unknown>) };
      if (Array.isArray(c.parts)) {
        c.parts = sanitizeContentBlocks(c.parts, state);
      }
      return c;
    });
  }
  if (next.systemInstruction && typeof next.systemInstruction === "object") {
    const si = { ...(next.systemInstruction as Record<string, unknown>) };
    if (Array.isArray(si.parts)) {
      si.parts = sanitizeContentBlocks(si.parts, state);
    }
    next.systemInstruction = si;
  }

  return { sanitizedBody: next, state };
}

function jsonResponse(status: number, payload: unknown): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

export async function handleProxyRequest(
  input: {
    method: string;
    url: string;
    headers: Record<string, string | string[] | undefined>;
    rawBody: Buffer;
  },
  opts: ProxyOptions = {},
): Promise<Response> {
  const customExplicit = Boolean(opts.upstream);
  const defaultUpstream = opts.upstream ?? process.env.PROXY_UPSTREAM ?? "https://api.openai.com";
  const fetchFn = opts.fetchImpl ?? fetch;

  if (input.method === "GET" && (input.url === "/health" || input.url === "/_dont_leak/health")) {
    return jsonResponse(200, { ok: true, mode: "proxy", upstream: defaultUpstream });
  }

  let outgoingBody: Buffer = input.rawBody;
  const contentType = String(input.headers["content-type"] ?? input.headers["Content-Type"] ?? "");

  if (input.rawBody.length > 0 && contentType.includes("application/json")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(input.rawBody.toString("utf8"));
    } catch {
      return jsonResponse(400, { error: { message: "Invalid JSON payload.", type: "invalid_request_error" } });
    }
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const { sanitizedBody, state } = sanitizeLlmJsonBody(parsed as Record<string, unknown>);
      if (state.scannedSegments > 0) {
        audit("proxy", {
          status: state.blocked
            ? state.error
              ? "error"
              : "blocked"
            : state.findings.length > 0
              ? "sanitized"
              : "clean",
          summary: state.summary,
          findings: state.findings,
        });
      }
      if (state.blocked) {
        const labels = Object.keys(state.summary).join(", ");
        return jsonResponse(422, {
          error: {
            message: state.error
              ? `Blocked by Don't Leak (${state.error}).`
              : `Blocked by Don't Leak policy [${labels || "sensitive_content"}].`,
            type: "dont_leak_blocked",
            code: "content_blocked",
          },
        });
      }
      outgoingBody = Buffer.from(JSON.stringify(sanitizedBody), "utf8");
    }
  } else if (input.rawBody.length > 0 && contentType.startsWith("text/")) {
    const r = executeProtection(input.rawBody.toString("utf8"), "proxy", "sanitize");
    if (r.status === "blocked" || r.status === "error") {
      return jsonResponse(422, {
        error: {
          message: "Blocked by Don't Leak policy.",
          type: "dont_leak_blocked",
          code: "content_blocked",
        },
      });
    }
    outgoingBody = Buffer.from(r.output ?? "", "utf8");
  }

  const targetUrl = resolveUpstreamUrl(input.url, defaultUpstream, customExplicit);
  const forwardHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(input.headers)) {
    const lk = k.toLowerCase();
    if (lk === "host" || lk === "content-length" || lk === "connection" || lk === "transfer-encoding") {
      continue;
    }
    if (typeof v === "string") forwardHeaders[k] = v;
    else if (Array.isArray(v)) forwardHeaders[k] = v.join(", ");
  }

  return fetchFn(targetUrl, {
    method: input.method,
    headers: forwardHeaders,
    body: input.method === "GET" || input.method === "HEAD" ? undefined : new Uint8Array(outgoingBody),
  });
}

function readRequestBody(req: IncomingMessage, maxBytes: number): Promise<Buffer> {
  return new Promise((resolveBuf, rejectBuf) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        rejectBuf(new Error("request body exceeds maxInputBytes"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolveBuf(Buffer.concat(chunks)));
    req.on("error", rejectBuf);
  });
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const raw = JSON.stringify(payload);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(raw),
  });
  res.end(raw);
}

export function createProxyServer(opts: ProxyOptions = {}): Server {
  return createServer(async (req, res) => {
    try {
      const policy = resolvedPolicy();
      const maxBodyBytes = Math.max(policy.maxInputBytes * 2, 2_000_000);
      const rawBody =
        req.method === "GET" || req.method === "HEAD"
          ? Buffer.alloc(0)
          : await readRequestBody(req, maxBodyBytes);

      const upstreamRes = await handleProxyRequest(
        {
          method: req.method ?? "POST",
          url: req.url ?? "/",
          headers: req.headers,
          rawBody,
        },
        opts,
      );

      const resHeaders: Record<string, string> = {};
      upstreamRes.headers.forEach((val, key) => {
        const lk = key.toLowerCase();
        if (lk === "content-encoding" || lk === "content-length" || lk === "transfer-encoding") return;
        resHeaders[key] = val;
      });
      res.writeHead(upstreamRes.status, resHeaders);

      if (!upstreamRes.body) {
        res.end();
        return;
      }
      Readable.fromWeb(upstreamRes.body as never).pipe(res);
    } catch (e) {
      audit("proxy", { status: "error", summary: {}, findings: [] });
      if (!res.headersSent) {
        sendJson(res, 502, {
          error: { message: (e as Error).message, type: "dont_leak_proxy_error" },
        });
      } else {
        res.end();
      }
    }
  });
}

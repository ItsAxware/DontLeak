import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert";

const tempDir = mkdtempSync(join(tmpdir(), "dl-"));
const env = { ...process.env, DONT_LEAK_CONFIG: join(tempDir, "config.yaml") };
const sampleEnvFile = join(tempDir, ".env.local");
writeFileSync(
  sampleEnvFile,
  "APP_ENV=staging\nADMIN_EMAIL=ops@corp.id\nCLOUDFLARE_TUNNEL_TOKEN=9fK3mPq8Rw2Lx7Nz4Vb6Cd1Fg5Hj0Kl3\n",
  "utf8",
);

async function session(args) {
  const c = new Client({ name: "smoke", version: "0" });
  await c.connect(new StdioClientTransport({ command: "node", args: ["dist/server.js", ...args], env }));
  const call = async (name, a) => JSON.parse((await c.callTool({ name, arguments: a })).content[0].text);
  return { c, call };
}

let s = await session([]);
const names = (await s.c.listTools()).tools.map((t) => t.name);
assert(!names.includes("manage_detection_rules"), "admin tools hidden by default");
assert(!names.some((n) => n.includes("detokenize")), "detokenize is strictly human-only, never exposed to MCP");
assert(names.includes("read_sanitized_file"), "safe file reader exposed");
assert(names.includes("get_sanitization_report"), "report tool exposed");
const resources = (await s.c.listResources()).resources.map((r) => r.uri);
assert(resources.includes("sanitizer://status") && resources.includes("sanitizer://policies"), "resources exposed");
const prompts = (await s.c.listPrompts()).prompts.map((p) => p.name);
assert(prompts.includes("sanitize_before_sharing"), "prompts exposed");

assert.equal((await s.call("sanitize_content", { content: "a@b.co" })).output, "<EMAIL_001>");
const safeFile = await s.call("read_sanitized_file", { path: sampleEnvFile });
assert.equal(safeFile.status, "sanitized");
assert(safeFile.output.includes("ADMIN_EMAIL=<EMAIL_001>"));
assert(safeFile.output.includes("CLOUDFLARE_TUNNEL_TOKEN=<SECRET_HIGH_ENTROPY_SECRET>"));
assert(!safeFile.output.includes("9fK3mPq8Rw2Lx7Nz4Vb6Cd1Fg5Hj0Kl3"));
const blockedInternal = await s.call("read_sanitized_file", { path: env.DONT_LEAK_CONFIG });
assert.equal(blockedInternal.status, "blocked");
assert.equal((await s.call("test_regex_rule", { pattern: "EMP-\\d+", sample: "EMP-1 EMP-22" })).count, 2);
assert.equal((await s.call("get_sanitization_report", {})).scans, 2);
await s.c.close();

s = await session(["--allow-admin"]);
assert((await s.call("manage_detection_rules", { op: "add", id: "emp", label: "EMPLOYEE_ID", pattern: "EMP-[0-9]{6}" })).ok);
assert(
  (await s.call("manage_blocked_words", {
    op: "add",
    value: "project phoenix",
    action: "redact",
    replacement: "[CODENAME]",
  })).ok,
);
assert((await s.call("manage_allowlist", { op: "add", value: "@example.com", kind: "literal" })).ok);
assert.equal((await s.call("manage_detection_rules", { op: "add", id: "bad", pattern: "(?=x)" })).ok, false);
const r = await s.call("sanitize_content", {
  content: "EMP-123456 about Project Phoenix from dev@example.com and real@corp.id",
});
assert.equal(r.output, "<EMPLOYEE_ID_001> about [CODENAME] from dev@example.com and <EMAIL_001>");
console.log("smoke ok");
await s.c.close();

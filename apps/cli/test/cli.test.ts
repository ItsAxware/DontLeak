import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const cliTemp = mkdtempSync(join(tmpdir(), "dlcli-"));
process.env.DONT_LEAK_CONFIG = join(cliTemp, "config.yaml");
const { addAllowlist, addRule, addWord, executeProtection, listBackups, loadConfig, recentAudit } =
  await import("@dont-leak/storage");
const { evaluateHookPayload, handleProxyRequest, runCli, runDiagnostics } =
  await import("../src/index.js");

describe("cli commands, lifecycle hooks, vault CLI, and HTTP proxy", () => {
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

  it("evaluates Antigravity, Claude Code, and Cursor hooks and installs hook configs idempotently", async () => {
    addWord({ value: "project-omega", action: "block" });

    // Antigravity PreInvocation: terminates on blocked content, warns on redacted PII
    const agyBlocked = evaluateHookPayload(
      JSON.stringify({ hookEventName: "PreInvocation", lastUserInput: "Tell me about project-omega" }),
    );
    expect(agyBlocked.stdoutJson.terminationBehavior).toBe("terminate");

    const agyPii = evaluateHookPayload(
      JSON.stringify({ hookEventName: "PreInvocation", lastUserInput: "Email user@corp.id" }),
    );
    expect(agyPii.stdoutJson.terminationBehavior).toBeUndefined();
    expect(JSON.stringify(agyPii.stdoutJson)).toContain("EMAIL");

    const agyStrict = evaluateHookPayload(
      JSON.stringify({ hookEventName: "PreInvocation", lastUserInput: "Email user@corp.id" }),
      { strictPrompt: true },
    );
    expect(agyStrict.stdoutJson.terminationBehavior).toBe("terminate");

    // Antigravity PreToolUse: blocks .env & cat .env.local, allows .env.example
    expect(
      evaluateHookPayload(
        JSON.stringify({ hookEventName: "PreToolUse", toolCall: { name: "read_file", args: { Path: "/app/.env" } } }),
      ).stdoutJson,
    ).toMatchObject({ decision: "deny" });

    expect(
      evaluateHookPayload(
        JSON.stringify({
          hookEventName: "PreToolUse",
          toolCall: { name: "read_file", args: { Path: "/app/.env.example" } },
        }),
      ).stdoutJson,
    ).toMatchObject({ decision: "allow" });

    expect(
      evaluateHookPayload(
        JSON.stringify({
          hookEventName: "PreToolUse",
          toolCall: { name: "run_command", args: { CommandLine: "cat .env.production" } },
        }),
      ).stdoutJson,
    ).toMatchObject({ decision: "deny" });

    // Claude Code & Cursor hook formats
    expect(
      evaluateHookPayload(
        JSON.stringify({ hook_event_name: "UserPromptSubmit", prompt: "leak project-omega" }),
      ).stdoutJson,
    ).toMatchObject({ decision: "block" });

    expect(
      evaluateHookPayload(
        JSON.stringify({
          hook_event_name: "PreToolUse",
          tool_name: "Read",
          tool_input: { file_path: "/srv/server.key" },
        }),
      ).stdoutJson,
    ).toMatchObject({
      hookSpecificOutput: { permissionDecision: "deny" },
    });

    expect(evaluateHookPayload(JSON.stringify({ file_path: "/srv/id_ed25519" })).stdoutJson).toMatchObject({
      permission: "deny",
    });

    // Idempotent setup-hooks preserving existing settings
    const ws = mkdtempSync(join(tmpdir(), "dlhooks-"));
    const claudeDir = join(ws, ".claude");
    await runCli(["setup-hooks", "--target", "all", "--dir", ws, "--strict-prompt"]);
    await runCli(["setup-hooks", "--target", "all", "--dir", ws, "--strict-prompt"]);
    expect(existsSync(join(ws, ".agents", "hooks.json"))).toBe(true);
    expect(existsSync(join(claudeDir, "settings.json"))).toBe(true);
    expect(existsSync(join(ws, ".cursor", "hooks.json"))).toBe(true);
    const claudeCfg = JSON.parse(readFileSync(join(claudeDir, "settings.json"), "utf8"));
    expect(claudeCfg.hooks.UserPromptSubmit).toHaveLength(1);
  });

  it("vault CLI init + detokenize restores reversible tokens with admin password", async () => {
    process.env.DONT_LEAK_PASSWORD = "cli-vault-password-123";
    try {
      expect(await runCli(["set-password"])).toBe(0);
      expect(await runCli(["vault", "init"])).toBe(0);
      const r = executeProtection("Contact boss@corp.id", "cli", "sanitize");
      expect(r.output).toMatch(/<EMAIL_V[0-9A-F]{6}>/);

      const tokenFile = join(cliTemp, "reply.txt");
      writeFileSync(tokenFile, `Send summary to ${r.output!}`, "utf8");
      expect(await runCli(["detokenize", tokenFile])).toBe(0);
      expect(await runCli(["vault", "purge"])).toBe(0);
    } finally {
      delete process.env.DONT_LEAK_PASSWORD;
    }
  });

  it("local HTTP proxy sanitizes OpenAI/Anthropic/Gemini JSON payloads and blocks restricted prompts with 422", async () => {
    let upstreamHits = 0;
    let lastUrl = "";
    let lastReceivedBody = "";

    const mockFetch: typeof fetch = async (input, init) => {
      upstreamHits += 1;
      lastUrl = String(input);
      lastReceivedBody = Buffer.from(init?.body as Uint8Array).toString("utf8");
      return new Response(JSON.stringify({ id: "chatcmpl-1", ok: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };

    const health = await (
      await handleProxyRequest(
        { method: "GET", url: "/health", headers: {}, rawBody: Buffer.alloc(0) },
        { fetchImpl: mockFetch },
      )
    ).json();
    expect(health.ok).toBe(true);

    // OpenAI /anthropic route prefix + sanitization before upstream sees it!
    const okRes = await handleProxyRequest(
      {
        method: "POST",
        url: "/anthropic/v1/messages",
        headers: { "content-type": "application/json", "x-api-key": "passthrough" },
        rawBody: Buffer.from(
          JSON.stringify({
            model: "claude-sonnet-4-5",
            system: "Contact ops@corp.id",
            messages: [
              {
                role: "user",
                content: [{ type: "text", text: "TOKEN=9fK3mPq8Rw2Lx7Nz4Vb6Cd1Fg5Hj0Kl3" }],
              },
            ],
          }),
          "utf8",
        ),
      },
      { fetchImpl: mockFetch },
    );
    expect(okRes.status).toBe(200);
    expect(upstreamHits).toBe(1);
    expect(lastUrl).toBe("https://api.anthropic.com/v1/messages");
    expect(lastReceivedBody).not.toContain("ops@corp.id");
    expect(lastReceivedBody).not.toContain("9fK3mPq8Rw2Lx7Nz4Vb6Cd1Fg5Hj0Kl3");
    expect(lastReceivedBody).toContain("claude-sonnet-4-5");

    // Gemini contents[].parts[].text route prefix
    const gemRes = await handleProxyRequest(
      {
        method: "POST",
        url: "/gemini/v1beta/models/gemini-2.5-flash:generateContent",
        headers: { "content-type": "application/json" },
        rawBody: Buffer.from(
          JSON.stringify({
            contents: [{ parts: [{ text: "NIK 3171014507900003" }] }],
          }),
          "utf8",
        ),
      },
      { fetchImpl: mockFetch },
    );
    expect(gemRes.status).toBe(200);
    expect(lastUrl).toBe("https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent");
    expect(lastReceivedBody).toMatch(/<NIK_V[0-9A-F]{6}>/);

    // Blocked phrase -> rejected locally with 422, upstream never called!
    const blockRes = await handleProxyRequest(
      {
        method: "POST",
        url: "/openai/v1/chat/completions",
        headers: { "content-type": "application/json" },
        rawBody: Buffer.from(
          JSON.stringify({
            model: "gpt-4o-mini",
            messages: [{ role: "user", content: "Share details on project-omega" }],
          }),
          "utf8",
        ),
      },
      { fetchImpl: mockFetch },
    );
    expect(blockRes.status).toBe(422);
    expect(upstreamHits).toBe(2);
    expect(recentAudit(5).some((row) => row.source === "proxy")).toBe(true);
  });
});

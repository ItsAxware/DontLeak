import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";

const cliTemp = mkdtempSync(join(tmpdir(), "dlcli-"));
process.env.DONT_LEAK_CONFIG = join(cliTemp, "config.yaml");
const { addAllowlist, addRule, addWord, executeProtection, listBackups, loadConfig, recentAudit } =
  await import("@dont-leak/storage");
const { evaluateHookPayload, handleProxyRequest, installAgentHooks, runCli, runDiagnostics, sanitizeLlmJsonBody } =
  await import("../src/index.js");

describe("cli commands, lifecycle hooks, vault CLI, and HTTP proxy", () => {
  it("non-interactive setup preserves existing rules & allowlist, --version works, and doctor succeeds", async () => {
    expect(await runCli(["--version"])).toBe(0);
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
    expect(agyBlocked.stdoutJson?.terminationBehavior).toBe("terminate");

    const agyPii = evaluateHookPayload(
      JSON.stringify({ hookEventName: "PreInvocation", lastUserInput: "Email user@corp.id" }),
    );
    expect(agyPii.stdoutJson?.terminationBehavior).toBeUndefined();
    expect(JSON.stringify(agyPii.stdoutJson)).toContain("EMAIL");

    const agyStrict = evaluateHookPayload(
      JSON.stringify({ hookEventName: "PreInvocation", lastUserInput: "Email user@corp.id" }),
      { strictPrompt: true },
    );
    expect(agyStrict.stdoutJson?.terminationBehavior).toBe("terminate");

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
          toolCall: { name: "run_command", args: { CommandLine: "base64 .env.production" } },
        }),
      ).stdoutJson,
    ).toMatchObject({ decision: "deny" });

    // Corrupt config.yaml -> hooks fail closed across Gemini CLI, Windsurf, and OpenCode!
    const goodYaml = readFileSync(process.env.DONT_LEAK_CONFIG!, "utf8");
    writeFileSync(process.env.DONT_LEAK_CONFIG!, "rules:\n  - { id: bad, pattern: '(?=broken)' }", "utf8");
    try {
      expect(
        evaluateHookPayload(JSON.stringify({ hook_event_name: "BeforeAgent", prompt: "hello" })).stdoutJson,
      ).toMatchObject({ decision: "deny" });
      expect(
        evaluateHookPayload(JSON.stringify({ agent_action_name: "pre_user_prompt", tool_info: { user_prompt: "hi" } }))
          .exitCode,
      ).toBe(2);
      expect(
        evaluateHookPayload(JSON.stringify({ event: "chat.message", text: "hi" }), { format: "opencode" }).stdoutJson,
      ).toMatchObject({ action: "block" });
    } finally {
      writeFileSync(process.env.DONT_LEAK_CONFIG!, goodYaml, "utf8");
    }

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

    // OpenCode protocol: live prompt rewrite + tool block
    const ocSanitize = evaluateHookPayload(
      JSON.stringify({ event: "chat.message", text: "Email user@corp.id" }),
      { format: "opencode" },
    );
    expect(ocSanitize.stdoutJson).toMatchObject({ action: "sanitize", output: "Email <EMAIL_001>" });
    expect(
      evaluateHookPayload(
        JSON.stringify({ event: "tool.execute.before", tool: "read", args: { filePath: "/srv/.env" } }),
        { format: "opencode" },
      ).stdoutJson,
    ).toMatchObject({ action: "block" });

    // OMP (Oh My Pi / Pi) protocol: prompt transform + tool_call block
    expect(
      evaluateHookPayload(JSON.stringify({ event: "input", text: "Email user@corp.id" }), { format: "omp" })
        .stdoutJson,
    ).toMatchObject({ block: false, sanitized: true, output: "Email <EMAIL_001>" });
    expect(
      evaluateHookPayload(
        JSON.stringify({ event: "tool_call", toolName: "read", input: { path: ".env.local" } }),
        { format: "omp" },
      ).stdoutJson,
    ).toMatchObject({ block: true });

    // Gemini CLI, Windsurf (exit code 2 + stderr), Cline, GitHub Copilot, OpenAI Codex (exit code 2)
    expect(
      evaluateHookPayload(
        JSON.stringify({
          hook_event_name: "BeforeTool",
          tool_name: "read_file",
          tool_input: { path: ".env" },
        }),
      ).stdoutJson,
    ).toMatchObject({ decision: "deny" });

    const wsBlock = evaluateHookPayload(
      JSON.stringify({ agent_action_name: "pre_read_code", tool_info: { file_path: "/app/.env" } }),
    );
    expect(wsBlock.exitCode).toBe(2);
    expect(wsBlock.stderrText).toContain(".env");

    expect(
      evaluateHookPayload(
        JSON.stringify({ preToolUse: { toolName: "read_file", parameters: { path: ".env" } } }),
        { format: "cline" },
      ).stdoutJson,
    ).toMatchObject({ cancel: true });

    expect(
      evaluateHookPayload(
        JSON.stringify({ sessionId: "s1", toolName: "bash", toolArgs: JSON.stringify({ command: "cat .env" }) }),
        { format: "copilot" },
      ).stdoutJson,
    ).toMatchObject({ permissionDecision: "deny" });

    const codexBlock = evaluateHookPayload(
      JSON.stringify({ hook_event_name: "UserPromptSubmit", prompt: "leak project-omega" }),
      { format: "codex" },
    );
    expect(codexBlock.exitCode).toBe(2);
    expect(codexBlock.stdoutJson).toMatchObject({ decision: "block" });

    // Idempotent setup-hooks across all 10 agents + live execution of generated OpenCode & OMP modules!
    expect(await runCli(["setup-hooks", "--list"])).toBe(0);
    const ws = mkdtempSync(join(tmpdir(), "dlhooks-"));
    mkdirSync(join(ws, ".pi"), { recursive: true });
    const binPath = resolve("dist/bin.js");
    installAgentHooks({
      target: "all",
      workspaceDir: ws,
      commandOverride: `"${process.execPath}" "${binPath}" hook`,
    });
    // Run a second time via CLI to verify idempotency and comma-separated + pi alias support
    expect(await runCli(["setup-hooks", "--target", "opencode,pi,claude", "--dir", ws])).toBe(0);

    expect(existsSync(join(ws, ".agents", "hooks.json"))).toBe(true);
    expect(existsSync(join(ws, ".opencode", "plugins", "dont-leak.js"))).toBe(true);
    expect(existsSync(join(ws, ".omp", "extensions", "dont-leak.js"))).toBe(true);
    expect(existsSync(join(ws, ".pi", "extensions", "dont-leak.js"))).toBe(true);
    expect(existsSync(join(ws, ".omp", "settings.json"))).toBe(true);
    expect(existsSync(join(ws, ".claude", "settings.json"))).toBe(true);
    expect(existsSync(join(ws, ".cursor", "hooks.json"))).toBe(true);
    expect(existsSync(join(ws, ".gemini", "settings.json"))).toBe(true);
    expect(existsSync(join(ws, ".windsurf", "hooks.json"))).toBe(true);
    expect(existsSync(join(ws, ".clinerules", "hooks", "PreToolUse"))).toBe(true);
    expect(existsSync(join(ws, ".github", "hooks", "dont-leak.json"))).toBe(true);
    expect(existsSync(join(ws, ".codex", "hooks.json"))).toBe(true);

    const claudeCfg = JSON.parse(readFileSync(join(ws, ".claude", "settings.json"), "utf8"));
    expect(claudeCfg.hooks.UserPromptSubmit).toHaveLength(1);

    // Dynamically import and invoke the generated OpenCode v2 plugin ({ id, setup(ctx) })!
    const liveWs = mkdtempSync(join(tmpdir(), "dllive-"));
    installAgentHooks({
      target: "opencode,omp",
      workspaceDir: liveWs,
      commandOverride: `"${process.execPath}" "${binPath}" hook`,
    });
    const ocMod = await import(pathToFileURL(join(liveWs, ".opencode", "plugins", "dont-leak.js")).href);
    expect(ocMod.default.id).toBe("dont-leak");
    expect(typeof ocMod.default.setup).toBe("function");
    const ocSessionHooks: Record<string, (ev: unknown) => Promise<void>> = {};
    const ocToolHooks: Record<string, (ev: unknown) => Promise<void>> = {};
    await ocMod.default.setup({
      session: {
        async hook(name: string, fn: (ev: unknown) => Promise<void>) {
          ocSessionHooks[name] = fn;
        },
      },
      tool: {
        async hook(name: string, fn: (ev: unknown) => Promise<void>) {
          ocToolHooks[name] = fn;
        },
      },
    });
    const promptEv = {
      prompt: {
        text: "Send to lead@corp.id",
        files: [{ uri: "file:///a.md", mention: { start: 0, end: 4 } }],
      },
    };
    await ocSessionHooks.prompt!(promptEv);
    expect(promptEv.prompt.text).toBe("Send to <EMAIL_001>");
    expect("mention" in promptEv.prompt.files[0]!).toBe(false);
    await expect(
      ocToolHooks["execute.before"]!({ tool: "read", input: { filePath: ".env" } }),
    ).rejects.toThrow(/read_sanitized_file/);

    // Dynamically import and invoke the generated OMP / Pi extension!
    const ompMod = await import(pathToFileURL(join(liveWs, ".omp", "extensions", "dont-leak.js")).href);
    const handlers: Record<string, (ev: unknown) => Promise<unknown>> = {};
    ompMod.default({
      on(ev: string, fn: (e: unknown) => Promise<unknown>) {
        handlers[ev] = fn;
      },
    });
    expect(await handlers.input!({ text: "Mail cto@corp.id" })).toEqual({
      action: "transform",
      text: "Mail <EMAIL_001>",
    });
    expect(await handlers.tool_call!({ toolName: "read", input: { path: ".env" } })).toMatchObject({
      block: true,
    });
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

    // Multi-turn messages[] share consistent per-request token mapping (same value -> same token, distinct value -> distinct token)
    const multi = sanitizeLlmJsonBody({
      messages: [
        { role: "user", content: "First contact alice@corp.id" },
        { role: "assistant", content: "Checking bob@corp.id" },
        { role: "user", content: "Confirm with alice@corp.id again" },
      ],
    });
    const mArr = multi.sanitizedBody.messages as Array<{ content: string }>;
    const tokAlice1 = mArr[0]!.content.match(/<EMAIL_[A-Z0-9]+>/)?.[0];
    const tokBob = mArr[1]!.content.match(/<EMAIL_[A-Z0-9]+>/)?.[0];
    const tokAlice2 = mArr[2]!.content.match(/<EMAIL_[A-Z0-9]+>/)?.[0];
    expect(tokAlice1).toBeTruthy();
    expect(tokBob).toBeTruthy();
    expect(tokAlice1).toBe(tokAlice2);
    expect(tokAlice1).not.toBe(tokBob);
  });
});

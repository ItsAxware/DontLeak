import { describe, expect, it } from "vitest";
import { DEFAULT_POLICY, createEngine, luhn, validNik } from "../src/index.js";

const eng = createEngine({
  blockedWords: [
    { value: "project phoenix", action: "redact" },
    { value: "classified", match: "whole_word" },
  ],
});

describe("sanitize", () => {
  it("redacts email and secrets, no leftovers", () => {
    const r = eng.sanitize("Email: john@example.com\nAPI_KEY=sk_live_abcdef123456");
    expect(r.status).toBe("sanitized");
    expect(r.output).toContain("<EMAIL_001>");
    expect(r.output).not.toContain("abcdef123456");
    expect(r.output).not.toContain("john@example.com");
  });
  it("same value gets same placeholder", () => {
    const r = eng.sanitize("a@b.co and a@b.co and c@d.co");
    expect(r.output).toBe("<EMAIL_001> and <EMAIL_001> and <EMAIL_002>");
  });
  it("luhn rejects invalid card, accepts valid", () => {
    expect(luhn("4111 1111 1111 1111")).toBe(true);
    expect(eng.sanitize("order 1234567890123456").findings.length).toBe(0);
  });
  it("validates NIK, ignores random 16 digits, and prefers NIK over Luhn card when both match", () => {
    expect(eng.sanitize("NIK 3171014507900003").output).toContain("<NIK_001>");
    expect(eng.sanitize("id 9999999999999999").status).toBe("clean");
    // 3578010101900008: East Java (35), Surabaya (78), 01 Jan 90, serial 0008 -> both validNik and Luhn!
    let nikLuhn = "";
    for (let d = 1; d <= 9; d++) {
      const cand = `357801010190000${d}`;
      if (validNik(cand) && luhn(cand)) nikLuhn = cand;
    }
    expect(nikLuhn).not.toBe("");
    expect(eng.sanitize(`KTP ${nikLuhn}`).output).toBe("KTP <NIK_001>");
  });
  it("detects private key blocks", () => {
    const k = "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----";
    expect(eng.sanitize(`x\n${k}\ny`).output).toBe("x\n<SECRET_PRIVATE_KEY>\ny");
  });
  it("blocked word with block action rejects without output", () => {
    const r = eng.sanitize("this is Classified material");
    expect(r.status).toBe("blocked");
    expect(r.output).toBeUndefined();
  });
  it("blocked phrase redact", () => {
    expect(eng.sanitize("see Project  Phoenix now").output).toBe("see <BLOCKED_WORD_001> now");
  });
  it("whole word does not match substrings", () => {
    expect(eng.sanitize("declassifieds").status).toBe("clean");
  });
  it("fails closed on oversize input", () => {
    const e = createEngine({
      policy: { ...DEFAULT_POLICY, name: "t", maxInputBytes: 5 },
    });
    const r = e.sanitize("hello world");
    expect(r.status).toBe("error");
    expect(r.output).toBeUndefined();
  });
  it("db url password, bearer, and exact group span when value repeats key", () => {
    const r = eng.sanitize(
      'postgres://secret:secret123@h/db secret="secret12" Authorization: Bearer abcdefghijklmnopqrstuvwxyz123',
    );
    expect(r.output).not.toContain("secret123");
    expect(r.output).not.toContain("secret12");
    expect(r.output).toContain('secret="<SECRET_PASSWORD>"');
    expect(r.output).not.toContain("abcdefghijklmnopqrstuvwxyz123");
  });

  it("contextual Shannon entropy catches random env/header secrets while ignoring UUIDs, paths, and public keys", () => {
    const hit = eng.sanitize(
      "CLOUDFLARE_TUNNEL_TOKEN=9fK3mPq8Rw2Lx7Nz4Vb6Cd1Fg5Hj0Kl3\nWEBHOOK_SIGNING_KEY=550e8400-e29b-41d4-a716-446655440000\nPUBLIC_KEY=9fK3mPq8Rw2Lx7Nz4Vb6Cd1Fg5Hj0Kl3",
    );
    expect(hit.status).toBe("sanitized");
    expect(hit.output).toContain("CLOUDFLARE_TUNNEL_TOKEN=<SECRET_HIGH_ENTROPY_SECRET>");
    expect(hit.output).toContain("WEBHOOK_SIGNING_KEY=550e8400-e29b-41d4-a716-446655440000");
    expect(hit.output).toContain("PUBLIC_KEY=9fK3mPq8Rw2Lx7Nz4Vb6Cd1Fg5Hj0Kl3");

    const disabled = createEngine({ policy: { ...DEFAULT_POLICY, entropyDetection: false } });
    expect(disabled.sanitize("CLOUDFLARE_TUNNEL_TOKEN=9fK3mPq8Rw2Lx7Nz4Vb6Cd1Fg5Hj0Kl3").status).toBe("clean");
  });

  it("supports custom reversible token factory and onRedacted callback only when output is clean", () => {
    const captured: Array<{ token: string; value: string; label: string }> = [];
    const r = eng.sanitize("Email a@b.co and key sk_test_1234567890abcdef", {
      makeToken: (label, cat, idx) =>
        cat === "secret" ? `<SECRET_${label}_VA0000${idx}>` : `<${label}_VA0000${idx}>`,
      onRedacted: (items) => captured.push(...items),
    });
    expect(r.status).toBe("sanitized");
    expect(r.output).toBe("Email <EMAIL_VA00001> and key <SECRET_STRIPE_KEY_VA00001>");
    expect(captured).toHaveLength(2);
    expect(captured[0]).toMatchObject({ token: "<EMAIL_VA00001>", value: "a@b.co", label: "EMAIL" });
  });
});

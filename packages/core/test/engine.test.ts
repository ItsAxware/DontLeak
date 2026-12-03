import { describe, expect, it } from "vitest";
import { createEngine, luhn, validNik } from "../src/index.js";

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
      policy: {
        name: "t",
        actions: { pii: "redact", secret: "redact", custom_regex: "redact", blocked_words: "block" },
        enabled: { pii: true, secret: true, custom_regex: true, blocked_words: true },
        failMode: "closed",
        maxInputBytes: 5,
      },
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
});

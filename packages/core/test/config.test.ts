import { describe, expect, it } from "vitest";
import { createEngine, parseConfig, toEngineOptions } from "../src/index.js";

const eng = (y: string) => createEngine(toEngineOptions(parseConfig(y)));

describe("config & slice 6 features", () => {
  it("custom regex redacts, supports custom replacement, and block wins", () => {
    const e = eng(`
rules:
  - { id: emp, label: EMPLOYEE_ID, pattern: '\\bEMP-[0-9]{6}\\b', replacement: '[EMPLOYEE_ID]' }
  - { id: prj, pattern: '\\bPRJ-[A-Z]{3}-[0-9]{4}\\b', action: block }
blocked_words:
  - { value: 'internal memo', match: phrase, action: redact, replacement: '[RESTRICTED]' }
`);
    expect(e.sanitize("hi EMP-123456 in Internal Memo").output).toBe("hi [EMPLOYEE_ID] in [RESTRICTED]");
    expect(e.sanitize("EMP-123456 PRJ-ABC-1234").status).toBe("blocked");
  });

  it("preserves space after payment cards and never truncates RE2 matches across 32KB chunk boundary", () => {
    const e = eng("rules:\n  - { id: emp, label: EMP, pattern: 'EMP-[0-9]{6}' }");
    expect(e.sanitize("Card 4111 1111 1111 1111 charged").output).toBe("Card <CARD_001> charged");

    const pad = "x".repeat(32_764);
    const boundaryInput = `${pad}EMP-123456 tail`;
    expect(e.sanitize(boundaryInput).output).toBe(`${pad}<EMP_001> tail`);
  });

  it("allowlist skips literal, @domain, and RE2 regex on redact/mask/warn, while block always overrides allowlist", () => {
    const e = eng(`
allowlist:
  - { value: '127.0.0.1', kind: literal }
  - { value: '@example.com', kind: literal }
  - { value: 'EMP-000[0-9]{3}', kind: regex }
rules:
  - { id: emp, label: EMP, pattern: '\\bEMP-[0-9]{6}\\b', action: redact }
blocked_words:
  - { value: 'secret-codename', action: block }
`);
    expect(e.sanitize("local 127.0.0.1 and prod 10.0.0.5").output).toBe("local 127.0.0.1 and prod <IP_001>");
    expect(e.sanitize("dev@example.com vs real@corp.id").output).toBe("dev@example.com vs <EMAIL_001>");
    expect(e.sanitize("test EMP-000123 vs real EMP-987654").output).toBe("test EMP-000123 vs real <EMP_001>");

    // Even if someone puts a blocked word into allowlist, action=block still blocks (Masterplan 4.4)
    const eBlock = eng(`
allowlist:
  - { value: 'secret-codename', kind: literal }
blocked_words:
  - { value: 'secret-codename', action: block }
`);
    expect(eBlock.sanitize("contains secret-codename here").status).toBe("blocked");
  });

  it("countryProfiles filters regional PII detectors cleanly", () => {
    const usOnly = eng("policy:\n  countryProfiles: [us]");
    // US SSN + email match, while Indonesian NIK & EU IBAN are skipped under [us]
    const sample = "SSN 123-45-6789 NIK 3171014507900003 IBAN DE89370400440532013000 mail a@b.co";
    const rUs = usOnly.sanitize(sample);
    expect(rUs.output).toContain("<SSN_001>");
    expect(rUs.output).toContain("<EMAIL_001>");
    expect(rUs.output).toContain("3171014507900003");
    expect(rUs.output).toContain("DE89370400440532013000");

    const euAndId = eng("policy:\n  countryProfiles: [id, eu]");
    const rEuId = euAndId.sanitize(sample);
    expect(rEuId.output).toContain("<NIK_001>");
    expect(rEuId.output).toContain("<IBAN_001>");
    expect(rEuId.output).toContain("123-45-6789");
  });

  it("disabled rule is ignored", () => {
    expect(eng("rules:\n  - { id: x, pattern: 'foo', enabled: false }").sanitize("foo").status).toBe("clean");
  });

  it("ReDoS pattern runs in linear time", () => {
    const e = eng("rules:\n  - { id: r, pattern: '(a+)+$' }");
    const t = Date.now();
    e.scan("a".repeat(50_000) + "!");
    expect(Date.now() - t).toBeLessThan(2000);
  });

  it("rejects invalid, unsupported (lookahead) and oversize patterns in rules and allowlist", () => {
    expect(() => parseConfig("rules:\n  - { id: a, pattern: '(' }")).toThrow();
    expect(() => parseConfig("rules:\n  - { id: a, pattern: '(?=x)' }")).toThrow();
    expect(() => parseConfig("allowlist:\n  - { value: '(?=x)', kind: regex }")).toThrow();
    expect(() => parseConfig(`rules:\n  - { id: a, pattern: '${"a".repeat(501)}' }`)).toThrow(/invalid config/);
    expect(() => parseConfig("rules:\n  - { id: BAD ID, pattern: a }")).toThrow();
  });

  it("policy override: pii to block", () => {
    const e = eng("policy:\n  actions: { pii: block }");
    expect(e.sanitize("a@b.co").status).toBe("blocked");
  });

  it("blocked words from config, empty config ok", () => {
    expect(eng("blocked_words:\n  - { value: 'internal only', action: redact }").sanitize("x Internal  Only y").output).toBe(
      "x <BLOCKED_WORD_001> y",
    );
    expect(eng("").sanitize("hello").status).toBe("clean");
  });
});

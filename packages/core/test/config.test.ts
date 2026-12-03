import { describe, expect, it } from "vitest";
import { createEngine, parseConfig, toEngineOptions } from "../src/index.js";

const eng = (y: string) => createEngine(toEngineOptions(parseConfig(y)));

describe("config", () => {
  it("custom regex redacts and block wins", () => {
    const e = eng(`
rules:
  - { id: emp, label: EMPLOYEE_ID, pattern: '\\bEMP-[0-9]{6}\\b' }
  - { id: prj, pattern: '\\bPRJ-[A-Z]{3}-[0-9]{4}\\b', action: block }
`);
    expect(e.sanitize("hi EMP-123456").output).toBe("hi <EMPLOYEE_ID_001>");
    expect(e.sanitize("EMP-123456 PRJ-ABC-1234").status).toBe("blocked");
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
  it("rejects invalid, unsupported (lookahead) and oversize patterns", () => {
    expect(() => parseConfig("rules:\n  - { id: a, pattern: '(' }")).toThrow();
    expect(() => parseConfig("rules:\n  - { id: a, pattern: '(?=x)' }")).toThrow();
    expect(() => parseConfig(`rules:\n  - { id: a, pattern: '${"a".repeat(501)}' }`)).toThrow(/invalid config/);
    expect(() => parseConfig("rules:\n  - { id: BAD ID, pattern: a }")).toThrow();
  });
  it("policy override: pii to block", () => {
    const e = eng("policy:\n  actions: { pii: block }");
    expect(e.sanitize("a@b.co").status).toBe("blocked");
  });
  it("blocked words from config, empty config ok", () => {
    expect(eng("blocked_words:\n  - { value: 'internal only', action: redact }").sanitize("x Internal  Only y").output).toBe("x <BLOCKED_WORD_001> y");
    expect(eng("").sanitize("hello").status).toBe("clean");
  });
});

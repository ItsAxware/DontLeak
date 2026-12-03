import { describe, expect, it } from "vitest";
import { BENCHMARK_CASES, createEngine, parseConfig, runBenchmark, toEngineOptions } from "../src/index.js";

describe("measured accuracy and throughput benchmark", () => {
  it("achieves high precision/recall, zero false positives on lookalike corpus, and processes 1 MB cleanly", () => {
    const cfg = parseConfig("rules:\n  - { id: employee-id, label: EMPLOYEE_ID, pattern: '\\bEMP-[0-9]{6}\\b' }\nblocked_words:\n  - { value: project garuda, match: phrase, action: redact }");
    const e = createEngine(toEngineOptions(cfg));
    for (const c of BENCHMARK_CASES) {
      const got = e.scan(c.input).findings.map((f) => f.label);
      if (JSON.stringify(got) !== JSON.stringify(c.expectedLabels)) {
        console.log("CASE_MISMATCH:", c.id, "got=", got, "want=", c.expectedLabels);
      }
    }
    const m = runBenchmark();
    console.log("BENCHMARK_METRICS:", JSON.stringify(m));
    expect(m.precision).toBe(1);
    expect(m.recall).toBe(1);
    expect(m.falsePositiveRate).toBe(0);
    expect(m.throughputMbPerSec).toBeGreaterThan(1);
  });
});

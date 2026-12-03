import { performance } from "node:perf_hooks";
import { createEngine, parseConfig, toEngineOptions } from "./index.js";

export interface BenchmarkCase {
  id: string;
  group: string;
  input: string;
  expectedLabels: string[];
}

export const BENCHMARK_CASES: BenchmarkCase[] = [
  // Positive PII: Indonesia
  { id: "id-email", group: "pii-id", input: "Hubungi dukungan di admin.ops@perusahaan.co.id segera.", expectedLabels: ["EMAIL"] },
  { id: "id-phone-plus62", group: "pii-id", input: "WA kurir: +6281298765432 untuk konfirmasi.", expectedLabels: ["PHONE"] },
  { id: "id-phone-08", group: "pii-id", input: "Telepon kantor cabang 085712345678 aktif.", expectedLabels: ["PHONE"] },
  { id: "id-nik-male", group: "pii-id", input: "NIK pemohon 3273011508920004 sudah diverifikasi.", expectedLabels: ["NIK"] },
  { id: "id-nik-female", group: "pii-id", input: "Data KTP: 3171014507900003 atas nama pemohon.", expectedLabels: ["NIK"] },
  { id: "id-npwp", group: "pii-id", input: "NPWP wajib pajak: 01.234.567.8-901.000 terdaftar.", expectedLabels: ["NPWP"] },

  // Positive PII: US, EU & International
  { id: "us-ssn", group: "pii-intl", input: "Applicant SSN 123-45-6789 on file.", expectedLabels: ["SSN"] },
  { id: "us-phone", group: "pii-intl", input: "US support line +14155552671 active.", expectedLabels: ["PHONE"] },
  { id: "eu-iban", group: "pii-eu", input: "Wire transfer IBAN DE89 3704 0044 0532 0130 00 settled.", expectedLabels: ["IBAN"] },
  { id: "intl-card-visa", group: "pii-intl", input: "Card 4111 1111 1111 1111 charged.", expectedLabels: ["CARD"] },
  { id: "intl-card-mc", group: "pii-intl", input: "Backup card 5555-5555-5555-4444 active.", expectedLabels: ["CARD"] },
  { id: "intl-ipv4", group: "pii-intl", input: "Client connected from 192.168.10.45 port 443.", expectedLabels: ["IP"] },
  { id: "intl-ipv6", group: "pii-intl", input: "Upstream node 2001:0db8:85a3::8a2e:0370:7334 healthy.", expectedLabels: ["IP"] },

  // Positive Secrets (prefixes concatenated so GitHub Push Protection does not flag synthetic test fixtures)
  { id: "sec-aws", group: "secret", input: "AWS_ACCESS_KEY_ID=AKIA" + "IOSFODNN7EXAMPLE", expectedLabels: ["AWS_ACCESS_KEY"] },
  { id: "sec-github", group: "secret", input: "token ghp" + "_1234567890abcdefghijklmnopqrstuvwxyzABCD", expectedLabels: ["GITHUB_TOKEN"] },
  { id: "sec-gitlab", group: "secret", input: "header glpat" + "-abcdefghijklmnopqrst12", expectedLabels: ["GITLAB_TOKEN"] },
  { id: "sec-slack", group: "secret", input: "bot xox" + "b-123456789012-1234567890123-abcdefGHIJKLmnop", expectedLabels: ["SLACK_TOKEN"] },
  { id: "sec-stripe", group: "secret", input: "key sk_" + "live_51Habcdef1234567890", expectedLabels: ["STRIPE_KEY"] },
  { id: "sec-openai", group: "secret", input: "OPENAI=sk-" + "proj-abcdefghijklmnopqrstuvwxyz123456", expectedLabels: ["API_KEY"] },
  { id: "sec-google", group: "secret", input: "maps AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe", expectedLabels: ["GOOGLE_API_KEY"] },
  { id: "sec-jwt", group: "secret", input: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", expectedLabels: ["JWT"] },
  { id: "sec-privkey", group: "secret", input: "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----", expectedLabels: ["PRIVATE_KEY"] },
  { id: "sec-bearer", group: "secret", input: "Authorization: Bearer tok_9876543210abcdefghijklmnop", expectedLabels: ["BEARER_TOKEN"] },
  { id: "sec-db", group: "secret", input: "DATABASE_URL=postgresql://svc_app:Sup3rS3cretDbPass@db.internal:5432/core", expectedLabels: ["DB_CREDENTIAL"] },
  { id: "sec-pwd", group: "secret", input: 'client_secret = "prodSecretValue991"', expectedLabels: ["PASSWORD"] },
  { id: "sec-entropy-env", group: "secret", input: "SUPABASE_SERVICE_ROLE_KEY=sbp_v1_8f9K2mPqR7xLw4nZt6vBc3dFgH1jKlMn", expectedLabels: ["HIGH_ENTROPY_SECRET"] },
  { id: "sec-entropy-hdr", group: "secret", input: "Authorization: ApiKey k9Xm2Qp7Lw4Nz8Vb3Cf6Gh1Jk5Mn0Pr2", expectedLabels: ["HIGH_ENTROPY_SECRET"] },

  // Positive Custom Regex & Blocked Words
  { id: "custom-emp", group: "custom", input: "Assigned to badge EMP-482910 today.", expectedLabels: ["EMPLOYEE_ID"] },
  { id: "blocked-phrase", group: "blocked", input: "Memo about Project Garuda phase two.", expectedLabels: ["BLOCKED_WORD"] },

  // Negative / Lookalike Cases (False-Positive Stress Corpus)
  { id: "neg-order-16d", group: "negative", input: "Order reference 9912345678901232 shipped.", expectedLabels: [] },
  { id: "neg-nik-bad-prov", group: "negative", input: "Tracking number 9971011507900003 in transit.", expectedLabels: [] },
  { id: "neg-nik-bad-day", group: "negative", input: "Serial 3171017507900002 scanned.", expectedLabels: [] },
  { id: "neg-ssn-000", group: "negative", input: "Part code 000-45-6789 and 666-12-3456 in catalog.", expectedLabels: [] },
  { id: "neg-ipv4-out-of-range", group: "negative", input: "Metric ratio 312.45.12.8 recorded.", expectedLabels: [] },
  { id: "neg-semver-4part", group: "negative", input: "Upgraded agent package to v1.4.2.9 yesterday.", expectedLabels: [] },
  { id: "neg-uuid", group: "negative", input: "Request ID 550e8400-e29b-41d4-a716-446655440000 completed.", expectedLabels: [] },
  { id: "neg-pwd-placeholder", group: "negative", input: "password=changeme secret=example api_key=<YOUR_KEY>", expectedLabels: [] },
  { id: "neg-blocked-substring", group: "negative", input: "Declassified public archive from 1998.", expectedLabels: [] },
  { id: "neg-code-snippet", group: "negative", input: "function add(a: number, b: number) { return a + b; }", expectedLabels: [] },
  { id: "neg-sha256", group: "negative", input: "sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", expectedLabels: [] },
  { id: "neg-entropy-uuid-key", group: "negative", input: "WEBHOOK_SIGNING_KEY=550e8400-e29b-41d4-a716-446655440000", expectedLabels: [] },
  { id: "neg-entropy-public-key", group: "negative", input: "PUBLIC_KEY=k9Xm2Qp7Lw4Nz8Vb3Cf6Gh1Jk5Mn0Pr2", expectedLabels: [] },
  { id: "neg-entropy-filepath", group: "negative", input: "PRIVATE_KEY_PATH=/etc/ssl/private/server_prod_2026.pem", expectedLabels: [] },
  { id: "neg-iban-bad-mod97", group: "negative", input: "Invalid account DE00 3704 0044 0532 0130 00 rejected.", expectedLabels: [] },
  { id: "neg-time-colons", group: "negative", input: "Window scheduled at 14:30:05 UTC.", expectedLabels: [] },
  { id: "neg-prose-id", group: "negative", input: "Rapat evaluasi triwulan ketiga dilaksanakan pada pukul 14.30 WIB di ruang utama.", expectedLabels: [] },
];

export interface BenchmarkMetrics {
  totalCases: number;
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  precision: number;
  recall: number;
  falsePositiveRate: number;
  throughputPayloadBytes: number;
  throughputMs: number;
  throughputMbPerSec: number;
  heapDeltaMb: number;
}

export function runBenchmark(): BenchmarkMetrics {
  const cfg = parseConfig(`
rules:
  - id: employee-id
    label: EMPLOYEE_ID
    pattern: '\\bEMP-[0-9]{6}\\b'
    action: redact
blocked_words:
  - value: project garuda
    match: phrase
    action: redact
  - value: classified
    match: whole_word
    action: block
`);
  const engine = createEngine({
    ...toEngineOptions(cfg),
    policy: {
      ...toEngineOptions(cfg).policy!,
      maxInputBytes: 5_000_000,
    },
  });

  let tp = 0;
  let fp = 0;
  let fn = 0;
  let tn = 0;

  for (const c of BENCHMARK_CASES) {
    const res = engine.scan(c.input);
    const actual = res.findings.map((f) => f.label);

    if (c.expectedLabels.length === 0) {
      if (actual.length === 0) tn += 1;
      else fp += actual.length;
      continue;
    }

    const remainingActual = [...actual];
    for (const exp of c.expectedLabels) {
      const idx = remainingActual.indexOf(exp);
      if (idx >= 0) {
        tp += 1;
        remainingActual.splice(idx, 1);
      } else {
        fn += 1;
      }
    }
    fp += remainingActual.length;
  }

  const precision = tp + fp === 0 ? 1 : tp / (tp + fp);
  const recall = tp + fn === 0 ? 1 : tp / (tp + fn);
  const falsePositiveRate = fp + tn === 0 ? 0 : fp / (fp + tn);

  // Throughput & memory test on ~1 MB mixed document
  const unitBlock = BENCHMARK_CASES.map((c) => c.input).join("\n") + "\n";
  const repeats = Math.ceil(1_048_576 / Buffer.byteLength(unitBlock, "utf8"));
  const payload = unitBlock.repeat(repeats);
  const payloadBytes = Buffer.byteLength(payload, "utf8");

  engine.sanitize("warmup@example.com");
  const heapBefore = process.memoryUsage().heapUsed;
  const t0 = performance.now();
  const largeRes = engine.sanitize(payload);
  const elapsedMs = performance.now() - t0;
  const heapAfter = process.memoryUsage().heapUsed;
  if (largeRes.status === "error") {
    throw new Error(`Throughput benchmark failed: ${largeRes.error}`);
  }

  const mb = payloadBytes / (1024 * 1024);
  const throughputMbPerSec = mb / (elapsedMs / 1000);
  const heapDeltaMb = Math.max(0, (heapAfter - heapBefore) / (1024 * 1024));

  return {
    totalCases: BENCHMARK_CASES.length,
    tp,
    fp,
    fn,
    tn,
    precision: Number(precision.toFixed(4)),
    recall: Number(recall.toFixed(4)),
    falsePositiveRate: Number(falsePositiveRate.toFixed(4)),
    throughputPayloadBytes: payloadBytes,
    throughputMs: Number(elapsedMs.toFixed(2)),
    throughputMbPerSec: Number(throughputMbPerSec.toFixed(2)),
    heapDeltaMb: Number(heapDeltaMb.toFixed(2)),
  };
}

import { Check, Copy, RefreshCw, Upload } from "lucide-react";
import * as React from "react";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import {
  ApiError,
  apiFetch,
  type OverviewData,
  type PlaygroundResult,
  type StructuredFormat,
} from "../lib/api.js";
import { useI18n } from "../lib/i18n.js";
import { Button, Label, Select, StatusTag, Textarea } from "./ui/primitives.js";

export function OverviewSection({
  onNavigate,
}: {
  onNavigate: (tab: string) => void;
}) {
  const { t } = useI18n();
  const [data, setData] = React.useState<OverviewData | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);

  const load = React.useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await apiFetch<OverviewData>("/api/overview"));
    } catch (e) {
      setError(e instanceof ApiError ? e.message : t.shell.apiUnreachable);
    } finally {
      setLoading(false);
    }
  }, [t.shell.apiUnreachable]);

  React.useEffect(() => {
    void load();
  }, [load]);

  if (loading) {
    return (
      <div
        role="status"
        className="rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-6 text-sm text-[var(--ink-muted)]"
      >
        {t.overview.loading}
      </div>
    );
  }

  if (error || !data) {
    return (
      <div
        role="alert"
        className="rounded-[8px] border border-[var(--status-danger)] bg-[#2b1715] p-6 space-y-3"
      >
        <p className="text-sm text-[var(--status-danger)]">{error ?? t.shell.apiUnreachable}</p>
        <Button variant="secondary" onClick={load}>
          {t.shell.retry}
        </Button>
      </div>
    );
  }

  const labelEntries = Object.entries(data.byLabel).sort((a, b) => b[1] - a[1]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-subtle)] pb-4">
        <h1
          className="font-display font-semibold tracking-tight"
          style={{ fontSize: "clamp(1.45rem, 2.2vw, 1.85rem)" }}
        >
          {t.overview.title}
        </h1>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="secondary" size="sm" onClick={load}>
            <RefreshCw aria-hidden="true" className="h-3.5 w-3.5" strokeWidth={1.75} />
            <span>{t.overview.refresh}</span>
          </Button>
          <Button variant="primary" size="sm" onClick={() => onNavigate("playground")}>
            {t.overview.openPlayground}
          </Button>
        </div>
      </div>

      {/* Unified metric ledger: 2 columns on mobile, 3 on tablet, 5 on wide desktop */}
      <section
        aria-label={t.overview.title}
        className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-5 gap-3"
      >
        <div className="col-span-2 sm:col-span-1 rounded-[8px] border border-[var(--border-control)] bg-[var(--bg-surface)] p-4 flex flex-col justify-between">
          <span className="text-xs text-[var(--ink-muted)]">{t.overview.totalScans}</span>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="font-display text-3xl font-semibold">{data.scans}</span>
            <span className="font-mono-tech text-xs text-[var(--ink-muted)]">
              {data.findings} {t.overview.totalFindings.toLowerCase()}
            </span>
          </div>
        </div>

        {[
          { key: "clean", label: t.overview.clean, tone: "clean" as const },
          { key: "sanitized", label: t.overview.sanitized, tone: "sanitized" as const },
          { key: "blocked", label: t.overview.blocked, tone: "blocked" as const },
          { key: "error", label: t.overview.error, tone: "error" as const },
        ].map((item) => (
          <div
            key={item.key}
            className="rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 flex flex-col justify-between gap-2"
          >
            <div>
              <StatusTag tone={item.tone}>{item.label}</StatusTag>
            </div>
            <span className="font-mono-tech text-2xl font-semibold">
              {data.byStatus[item.key] ?? 0}
            </span>
          </div>
        ))}
      </section>

      {/* Asymmetric 8:4 split: 24h chart on left, detected label ranking on right */}
      <div className="grid gap-5 lg:grid-cols-12 items-start">
        <section className="min-w-0 lg:col-span-8 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-4">
          <h2 className="font-display text-lg font-semibold">{t.overview.chartTitle}</h2>

          {data.scans === 0 ? (
            <div className="rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-6 space-y-3">
              <p className="text-sm font-medium text-[var(--ink-primary)]">
                {t.overview.emptyTitle}
              </p>
              <p className="text-sm text-[var(--ink-muted)]">{t.overview.emptyHint}</p>
              <Button variant="secondary" size="sm" onClick={() => onNavigate("playground")}>
                {t.overview.tryNow}
              </Button>
            </div>
          ) : (
            <div className="h-60 w-full" role="img" aria-label={t.overview.chartTitle}>
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.hourly} margin={{ top: 6, right: 8, left: -16, bottom: 0 }}>
                  <CartesianGrid stroke="#35302a" strokeDasharray="3 3" vertical={false} />
                  <XAxis dataKey="hour" stroke="#b8afa2" tick={{ fill: "#b8afa2", fontSize: 11 }} interval={2} />
                  <YAxis allowDecimals={false} stroke="#b8afa2" tick={{ fill: "#b8afa2", fontSize: 11 }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#24201c",
                      borderColor: "#7c7266",
                      color: "#f2ece1",
                      borderRadius: "6px",
                      fontSize: "12px",
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: "12px", color: "#f2ece1" }} />
                  <Bar dataKey="clean" name={t.overview.clean} fill="#6fd08c" radius={[2, 2, 0, 0]} />
                  <Bar dataKey="sanitized" name={t.overview.sanitized} fill="#f0a830" radius={[2, 2, 0, 0]} />
                  <Bar dataKey="blocked" name={t.overview.blocked} fill="#ff7a6b" radius={[2, 2, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </section>

        <section className="min-w-0 lg:col-span-4 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-3">
          <h2 className="font-display text-lg font-semibold">{t.overview.labelsTitle}</h2>
          {labelEntries.length === 0 ? (
            <p className="text-sm text-[var(--ink-muted)] py-4">{t.overview.labelsEmpty}</p>
          ) : (
            <ul className="divide-y divide-[var(--border-subtle)]">
              {labelEntries.map(([label, count]) => (
                <li key={label} className="flex items-center justify-between py-2.5 first:pt-0 last:pb-0">
                  <span className="font-mono-tech text-xs text-[var(--ink-primary)]">&lt;{label}&gt;</span>
                  <span className="font-mono-tech text-sm font-semibold text-[var(--accent-amber)]">
                    {count}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
}

export function PlaygroundSection() {
  const { t } = useI18n();
  const [content, setContent] = React.useState("");
  const [mode, setMode] = React.useState<"sanitize" | "scan">("sanitize");
  const [format, setFormat] = React.useState<StructuredFormat>("auto");
  const [result, setResult] = React.useState<PlaygroundResult | null>(null);
  const [running, setRunning] = React.useState(false);
  const [uploading, setUploading] = React.useState(false);
  const [loadedMeta, setLoadedMeta] = React.useState<string | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [copied, setCopied] = React.useState(false);
  const fileInputRef = React.useRef<HTMLInputElement | null>(null);

  function fillSample() {
    if (format === "json") {
      setContent(
        JSON.stringify(
          {
            customer: { email: "user.test@company.id", nik: "3171014507900003", active: true },
            credentials: {
              client_secret: "sampleProdSecret991",
              webhook_token: "9fK3mPq8Rw2Lx7Nz4Vb6Cd1Fg5Hj0Kl3",
            },
          },
          null,
          2,
        ),
      );
    } else if (format === "jsonl") {
      setContent(
        `${JSON.stringify({ event: "login", email: "user.test@company.id", nik: "3171014507900003" })}\n${JSON.stringify({ event: "webhook", signing_key: "9fK3mPq8Rw2Lx7Nz4Vb6Cd1Fg5Hj0Kl3" })}\n`,
      );
    } else if (format === "yaml") {
      setContent(
        `# Sample service config\nowner_email: user.test@company.id\niban: DE89370400440532013000\ncredentials:\n  client_secret: sampleProdSecret991\n  retries: 3\n`,
      );
    } else if (format === "toml") {
      setContent(
        `# Sample service config\n[owner]\nemail = "user.test@company.id"\nnik = "3171014507900003"\n\n[auth]\nwebhook_token = "9fK3mPq8Rw2Lx7Nz4Vb6Cd1Fg5Hj0Kl3"\n`,
      );
    } else if (format === "env") {
      setContent(
        `PORT=3000\nADMIN_EMAIL="user.test@company.id"\nDATABASE_URL=postgres://app:samplePass99@localhost:5432/main\nWEBHOOK_SECRET=9fK3mPq8Rw2Lx7Nz4Vb6Cd1Fg5Hj0Kl3\n`,
      );
    } else if (format === "csv") {
      setContent(
        `name,email,nik,webhook_token\nBudi,user.test@company.id,3171014507900003,9fK3mPq8Rw2Lx7Nz4Vb6Cd1Fg5Hj0Kl3\n`,
      );
    } else {
      setContent(
        `${t.playground.sampleHeader}\nEmail: user.test@company.id | Phone: +6281234567890\nNIK: 3171014507900003 | IBAN: DE89370400440532013000 | IPv6: 2001:db8::8a2e:370:7334\nDATABASE_URL=postgres://app:samplePass99@localhost:5432/main\nSTRIPE_KEY=sk_test_0000000000sample`,
      );
    }
    setLoadedMeta(null);
    setResult(null);
    setError(null);
  }

  async function handleFileSelect(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    if (file.size > 8_000_000) {
      setError(t.playground.fileTooLargeErr);
      return;
    }
    setUploading(true);
    setError(null);
    setCopied(false);
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      let binary = "";
      const chunkSize = 0x8000;
      for (let i = 0; i < bytes.length; i += chunkSize) {
        binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
      }
      const dataBase64 = btoa(binary);
      const res = await apiFetch<PlaygroundResult>("/api/playground/file", {
        method: "POST",
        body: { fileName: file.name, dataBase64, mode, format },
      });
      if (typeof res.extractedText === "string") {
        setContent(res.extractedText);
      }
      const detail = res.documentFormat
        ? `${res.documentFormat.toUpperCase()}${res.units ? `, ${res.units}` : ""}`
        : res.resolvedFormat;
      setLoadedMeta(t.playground.fileLoadedBadge(res.fileName ?? file.name, detail));
      setResult(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t.shell.apiUnreachable);
    } finally {
      setUploading(false);
    }
  }

  async function handleRun(e: React.FormEvent) {
    e.preventDefault();
    setRunning(true);
    setError(null);
    setCopied(false);
    try {
      const res = await apiFetch<PlaygroundResult>("/api/playground", {
        method: "POST",
        body: { content, mode, format },
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t.shell.apiUnreachable);
    } finally {
      setRunning(false);
    }
  }

  async function copyOutput() {
    if (!result?.output) return;
    await navigator.clipboard.writeText(result.output);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-subtle)] pb-4">
        <h1
          className="font-display font-semibold tracking-tight"
          style={{ fontSize: "clamp(1.45rem, 2.2vw, 1.85rem)" }}
        >
          {t.playground.title}
        </h1>
        <div className="flex flex-wrap items-center gap-2">
          <div className="w-36">
            <Label htmlFor="pg-format" className="sr-only">
              {t.playground.formatLabel}
            </Label>
            <Select
              id="pg-format"
              value={format}
              onChange={(e) => setFormat(e.target.value as StructuredFormat)}
            >
              <option value="auto">{t.playground.formatAuto}</option>
              <option value="text">{t.playground.formatText}</option>
              <option value="json">{t.playground.formatJson}</option>
              <option value="jsonl">{t.playground.formatJsonl}</option>
              <option value="yaml">{t.playground.formatYaml}</option>
              <option value="toml">{t.playground.formatToml}</option>
              <option value="env">{t.playground.formatEnv}</option>
              <option value="csv">{t.playground.formatCsv}</option>
            </Select>
          </div>
          <div className="w-36">
            <Label htmlFor="pg-mode" className="sr-only">
              Mode
            </Label>
            <Select
              id="pg-mode"
              value={mode}
              onChange={(e) => setMode(e.target.value as "sanitize" | "scan")}
            >
              <option value="sanitize">{t.playground.modeSanitize}</option>
              <option value="scan">{t.playground.modeScan}</option>
            </Select>
          </div>
          <input
            ref={fileInputRef}
            id="pg-file-upload"
            type="file"
            accept=".txt,.csv,.tsv,.json,.jsonl,.ndjson,.yaml,.yml,.toml,.env,.log,.md,.pdf,.docx,.xlsx,.pptx"
            onChange={handleFileSelect}
            className="sr-only"
          />
          <Button
            variant="secondary"
            size="sm"
            disabled={uploading || running}
            onClick={() => fileInputRef.current?.click()}
          >
            <Upload aria-hidden="true" className="h-3.5 w-3.5" strokeWidth={1.75} />
            <span>{uploading ? t.playground.uploadingFile : t.playground.uploadFile}</span>
          </Button>
          <Button variant="secondary" size="sm" onClick={fillSample}>
            {t.playground.loadSample}
          </Button>
        </div>
      </div>

      <div className="grid gap-5 lg:grid-cols-2 items-start">
        <form
          onSubmit={handleRun}
          className="min-w-0 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-4"
        >
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Label htmlFor="pg-input" className="mb-0">
                {t.playground.inputLabel}
              </Label>
              {loadedMeta && (
                <span className="max-w-full truncate rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 py-0.5 font-mono-tech text-xs text-[var(--ink-muted)]">
                  {loadedMeta}
                </span>
              )}
            </div>
            <Textarea
              id="pg-input"
              className="font-mono-tech text-xs sm:text-sm min-h-60"
              placeholder={t.playground.inputPlaceholder}
              value={content}
              onChange={(e) => setContent(e.target.value)}
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap gap-2">
              <Button type="submit" variant="primary" disabled={running || content.length === 0}>
                {running
                  ? t.playground.running
                  : mode === "sanitize"
                    ? t.playground.runSanitize
                    : t.playground.runScan}
              </Button>
              {content.length > 0 && (
                <Button
                  variant="ghost"
                  onClick={() => {
                    setContent("");
                    setLoadedMeta(null);
                    setResult(null);
                    setError(null);
                  }}
                >
                  {t.playground.clear}
                </Button>
              )}
            </div>
            <span className="font-mono-tech text-xs text-[var(--ink-muted)]">
              {content.length} char
            </span>
          </div>
        </form>

        <section
          aria-live="polite"
          className="min-w-0 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-4"
        >
          <div className="flex items-center justify-between gap-2">
            <h2 className="font-display text-lg font-semibold">{t.playground.outputTitle}</h2>
            {result && <StatusTag tone={result.status}>{result.status}</StatusTag>}
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-[6px] border border-[var(--status-danger)] bg-[#2b1715] p-3 text-sm text-[var(--status-danger)]"
            >
              {error}
            </div>
          )}

          {!result && !error && (
            <div className="rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-6 text-sm text-[var(--ink-muted)]">
              {t.playground.emptyResult}
            </div>
          )}

          {result && (
            <div className="space-y-4">
              {result.warning && (
                <div
                  role="status"
                  className="rounded-[6px] border border-[var(--accent-amber)] bg-[#261e12] p-3 text-sm text-[var(--accent-amber)]"
                >
                  {result.warning}
                </div>
              )}

              {result.status === "blocked" && (
                <div
                  role="alert"
                  className="rounded-[6px] border border-[var(--status-danger)] bg-[#2b1715] p-3.5 text-sm text-[var(--status-danger)]"
                >
                  {t.playground.blockedBanner}
                </div>
              )}

              {result.output !== undefined && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-medium text-[var(--ink-muted)]">
                      {t.playground.safeOutputLabel}
                    </span>
                    <Button variant="secondary" size="sm" onClick={copyOutput}>
                      {copied ? (
                        <Check aria-hidden="true" className="h-3.5 w-3.5" strokeWidth={1.75} />
                      ) : (
                        <Copy aria-hidden="true" className="h-3.5 w-3.5" strokeWidth={1.75} />
                      )}
                      <span>{copied ? t.playground.copied : t.playground.copy}</span>
                    </Button>
                  </div>
                  <pre className="rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3.5 font-mono-tech text-xs sm:text-sm whitespace-pre-wrap break-words overflow-x-auto">
                    {result.output}
                  </pre>
                </div>
              )}

              <div className="space-y-2">
                <h3 className="text-sm font-semibold text-[var(--ink-primary)]">
                  {t.playground.findingsCount(result.findings.length)}
                </h3>
                {result.findings.length === 0 ? (
                  <p className="text-sm text-[var(--ink-muted)]">{t.playground.noFindings}</p>
                ) : (
                  <div className="overflow-x-auto rounded-[6px] border border-[var(--border-subtle)]">
                    <table className="w-full text-left text-xs sm:text-sm border-collapse">
                      <thead className="bg-[var(--bg-canvas)] text-[var(--ink-muted)]">
                        <tr>
                          <th className="px-3 py-2 font-medium">{t.playground.colLabel}</th>
                          <th className="px-3 py-2 font-medium">{t.playground.colRule}</th>
                          <th className="px-3 py-2 font-medium">{t.playground.colSpan}</th>
                          <th className="px-3 py-2 font-medium">{t.playground.colAction}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {result.findings.map((f, idx) => (
                          <tr
                            key={`${f.ruleId}-${f.start}-${idx}`}
                            className="border-t border-[var(--border-subtle)]"
                          >
                            <td className="px-3 py-2 font-mono-tech text-[var(--accent-amber)]">
                              {f.label}
                            </td>
                            <td className="px-3 py-2 font-mono-tech text-xs">{f.ruleId}</td>
                            <td className="px-3 py-2 font-mono-tech text-xs">
                              {f.start}..{f.end}
                            </td>
                            <td className="px-3 py-2 font-mono-tech text-xs">{f.action}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

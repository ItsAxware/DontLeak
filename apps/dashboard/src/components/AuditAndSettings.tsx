import { ArchiveRestore, Check, Copy, Download, Plus, RefreshCw } from "lucide-react";
import * as React from "react";
import { ApiError, apiFetch, type AuditRow, type BackupInfo, type StatusData } from "../lib/api.js";
import { useI18n } from "../lib/i18n.js";
import { Button, Input, Label, StatusTag, Tabs, TabsList, TabsTrigger, Textarea } from "./ui/primitives.js";

export function AuditSection() {
  const { lang, t } = useI18n();
  const [rows, setRows] = React.useState<AuditRow[]>([]);
  const [statusFilter, setStatusFilter] = React.useState("all");
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);

  const load = React.useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const q = statusFilter === "all" ? "" : `&status=${encodeURIComponent(statusFilter)}`;
      setRows(await apiFetch<AuditRow[]>(`/api/audit?limit=150${q}`));
    } catch (e) {
      setError(e instanceof ApiError ? e.message : t.shell.apiUnreachable);
    } finally {
      setLoading(false);
    }
  }, [statusFilter, t.shell.apiUnreachable]);

  React.useEffect(() => {
    void load();
  }, [load]);

  function formatSummary(raw: string): string {
    try {
      const parsed = JSON.parse(raw) as Record<string, number>;
      const entries = Object.entries(parsed);
      if (entries.length === 0) return t.audit.noFindings;
      return entries.map(([k, v]) => `${k}: ${v}`).join(", ");
    } catch {
      return raw;
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-subtle)] pb-4">
        <h1
          className="font-display font-semibold tracking-tight"
          style={{ fontSize: "clamp(1.45rem, 2.2vw, 1.85rem)" }}
        >
          {t.audit.title}
        </h1>
        <Button variant="secondary" size="sm" onClick={load}>
          <RefreshCw aria-hidden="true" className="h-3.5 w-3.5" strokeWidth={1.75} />
          <span>{t.audit.refresh}</span>
        </Button>
      </div>

      <section className="rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-4">
        <Tabs value={statusFilter} onValueChange={setStatusFilter}>
          <TabsList>
            <TabsTrigger value="all">{t.audit.all}</TabsTrigger>
            <TabsTrigger value="sanitized">{t.overview.sanitized}</TabsTrigger>
            <TabsTrigger value="blocked">{t.overview.blocked}</TabsTrigger>
            <TabsTrigger value="clean">{t.overview.clean}</TabsTrigger>
            <TabsTrigger value="error">{t.overview.error}</TabsTrigger>
          </TabsList>
        </Tabs>

        {loading && (
          <div role="status" className="p-4 text-sm text-[var(--ink-muted)]">
            ...
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="rounded-[6px] border border-[var(--status-danger)] bg-[#2b1715] p-3.5 text-sm text-[var(--status-danger)]"
          >
            {error}
          </div>
        )}

        {!loading && !error && rows.length === 0 && (
          <div className="rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-6 text-sm text-[var(--ink-muted)]">
            {t.audit.empty}
          </div>
        )}

        {!loading && !error && rows.length > 0 && (
          <div className="overflow-x-auto rounded-[6px] border border-[var(--border-subtle)]">
            <table className="w-full text-left text-sm border-collapse">
              <thead className="bg-[var(--bg-canvas)] text-[var(--ink-muted)]">
                <tr>
                  <th className="px-3.5 py-2.5 font-medium">{t.audit.colStatus}</th>
                  <th className="px-3.5 py-2.5 font-medium">{t.audit.colSummary}</th>
                  <th className="px-3.5 py-2.5 font-medium">{t.audit.colSource}</th>
                  <th className="px-3.5 py-2.5 font-medium">{t.audit.colTime}</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => {
                  const tone =
                    r.status === "clean" ||
                    r.status === "sanitized" ||
                    r.status === "blocked" ||
                    r.status === "error"
                      ? r.status
                      : "neutral";
                  return (
                    <tr key={r.id} className="border-t border-[var(--border-subtle)]">
                      <td className="px-3.5 py-2.5">
                        <StatusTag tone={tone}>{r.status}</StatusTag>
                      </td>
                      <td className="px-3.5 py-2.5 font-mono-tech text-xs">
                        {r.findings > 0
                          ? `${t.audit.findingsCount(r.findings)} · ${formatSummary(r.summary)}`
                          : t.audit.noFindings}
                      </td>
                      <td className="px-3.5 py-2.5 font-mono-tech text-xs text-[var(--ink-muted)]">
                        {r.source}
                      </td>
                      <td className="px-3.5 py-2.5 font-mono-tech text-xs text-[var(--ink-muted)]">
                        {new Date(r.ts).toLocaleString(lang === "id" ? "id-ID" : "en-US")}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

export function McpAndAccountSection({
  status,
  onConfigRestored,
}: {
  status: StatusData | null;
  onConfigRestored: () => void;
}) {
  const { lang, t } = useI18n();
  const [copiedMcp, setCopiedMcp] = React.useState(false);
  const [currentPassword, setCurrentPassword] = React.useState("");
  const [newPassword, setNewPassword] = React.useState("");
  const [confirmNew, setConfirmNew] = React.useState("");
  const [pwdSaving, setPwdSaving] = React.useState(false);
  const [pwdMsg, setPwdMsg] = React.useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const [backups, setBackups] = React.useState<BackupInfo[]>([]);
  const [currentYaml, setCurrentYaml] = React.useState("");
  const [importYaml, setImportYaml] = React.useState("");
  const [backupBusy, setBackupBusy] = React.useState(false);
  const [backupMsg, setBackupMsg] = React.useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const loadBackups = React.useCallback(async () => {
    try {
      const res = await apiFetch<{ backups: BackupInfo[]; yaml: string }>("/api/config/backups");
      setBackups(res.backups);
      setCurrentYaml(res.yaml);
    } catch {
      /* handled on interaction */
    }
  }, []);

  React.useEffect(() => {
    void loadBackups();
  }, [loadBackups]);

  const mcpSnippet = JSON.stringify(
    {
      mcpServers: {
        "dont-leak": {
          command: "npx",
          args: ["-y", "dont-leak-mcp"],
          env: status?.config ? { DONT_LEAK_CONFIG: status.config } : {},
        },
      },
    },
    null,
    2,
  );

  async function handleCopySnippet() {
    await navigator.clipboard.writeText(mcpSnippet);
    setCopiedMcp(true);
    setTimeout(() => setCopiedMcp(false), 2000);
  }

  async function handleCreateSnapshot() {
    setBackupBusy(true);
    setBackupMsg(null);
    try {
      const res = await apiFetch<{ backups: BackupInfo[] }>("/api/config/backup", {
        method: "POST",
        body: { tag: "manual" },
      });
      setBackups(res.backups);
      setBackupMsg({ kind: "ok", text: t.mcp.snapCreated });
    } catch (err) {
      setBackupMsg({
        kind: "err",
        text: err instanceof ApiError ? err.message : t.shell.apiUnreachable,
      });
    } finally {
      setBackupBusy(false);
    }
  }

  function handleExportYaml() {
    const blob = new Blob([currentYaml], { type: "text/yaml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "dont-leak-config.yaml";
    a.click();
    URL.revokeObjectURL(url);
  }

  async function handleRestoreSnapshot(name: string) {
    setBackupBusy(true);
    setBackupMsg(null);
    try {
      const res = await apiFetch<{ backups: BackupInfo[] }>("/api/config/restore", {
        method: "POST",
        body: { name },
      });
      setBackups(res.backups);
      await loadBackups();
      onConfigRestored();
      setBackupMsg({ kind: "ok", text: t.mcp.restoredMsg });
    } catch (err) {
      setBackupMsg({
        kind: "err",
        text: err instanceof ApiError ? err.message : t.shell.apiUnreachable,
      });
    } finally {
      setBackupBusy(false);
    }
  }

  async function handleImportYaml(e: React.FormEvent) {
    e.preventDefault();
    if (!importYaml.trim()) return;
    setBackupBusy(true);
    setBackupMsg(null);
    try {
      const res = await apiFetch<{ backups: BackupInfo[] }>("/api/config/restore", {
        method: "POST",
        body: { yaml: importYaml },
      });
      setBackups(res.backups);
      setImportYaml("");
      await loadBackups();
      onConfigRestored();
      setBackupMsg({ kind: "ok", text: t.mcp.restoredMsg });
    } catch (err) {
      setBackupMsg({
        kind: "err",
        text: err instanceof ApiError ? err.message : t.shell.apiUnreachable,
      });
    } finally {
      setBackupBusy(false);
    }
  }

  async function handlePasswordChange(e: React.FormEvent) {
    e.preventDefault();
    setPwdMsg(null);
    if (newPassword.length < 8) {
      setPwdMsg({ kind: "err", text: t.login.errMinLen });
      return;
    }
    if (newPassword !== confirmNew) {
      setPwdMsg({ kind: "err", text: t.login.errMismatch });
      return;
    }
    setPwdSaving(true);
    try {
      await apiFetch("/api/auth/password", {
        method: "POST",
        body: { currentPassword, newPassword },
      });
      setCurrentPassword("");
      setNewPassword("");
      setConfirmNew("");
      setPwdMsg({ kind: "ok", text: t.mcp.pwdUpdated });
    } catch (err) {
      setPwdMsg({
        kind: "err",
        text: err instanceof ApiError ? err.message : t.shell.apiUnreachable,
      });
    } finally {
      setPwdSaving(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="border-b border-[var(--border-subtle)] pb-4">
        <h1
          className="font-display font-semibold tracking-tight"
          style={{ fontSize: "clamp(1.45rem, 2.2vw, 1.85rem)" }}
        >
          {t.mcp.title}
        </h1>
      </div>

      <div className="grid gap-5 lg:grid-cols-12 items-start">
        <section className="min-w-0 lg:col-span-7 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="font-display text-lg font-semibold">{t.mcp.snippetTitle}</h2>
              <p className="text-xs text-[var(--ink-muted)] mt-0.5">{t.mcp.snippetHint}</p>
            </div>
            <Button variant="secondary" size="sm" onClick={handleCopySnippet}>
              {copiedMcp ? (
                <Check aria-hidden="true" className="h-3.5 w-3.5" strokeWidth={1.75} />
              ) : (
                <Copy aria-hidden="true" className="h-3.5 w-3.5" strokeWidth={1.75} />
              )}
              <span>{copiedMcp ? t.mcp.copiedJson : t.mcp.copyJson}</span>
            </Button>
          </div>

          <pre className="rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4 font-mono-tech text-xs overflow-x-auto">
            {mcpSnippet}
          </pre>

          {status?.config && (
            <div className="rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2.5 text-xs">
              <span className="text-[var(--ink-muted)]">{t.mcp.configFileLabel}: </span>
              <code className="font-mono-tech text-[var(--ink-primary)] break-all">
                {status.config}
              </code>
            </div>
          )}

          <div className="space-y-2 pt-1">
            <h3 className="text-sm font-semibold">{t.mcp.toolsTitle}</h3>
            <div className="overflow-x-auto rounded-[6px] border border-[var(--border-subtle)]">
              <table className="w-full text-left text-xs sm:text-sm border-collapse">
                <thead className="bg-[var(--bg-canvas)] text-[var(--ink-muted)]">
                  <tr>
                    <th className="px-3 py-2 font-medium">{t.mcp.colTool}</th>
                    <th className="px-3 py-2 font-medium">{t.mcp.colAccess}</th>
                    <th className="px-3 py-2 font-medium">{t.mcp.colDesc}</th>
                  </tr>
                </thead>
                <tbody>
                  {t.mcp.tools.map(([name, mode, desc]) => (
                    <tr key={name} className="border-t border-[var(--border-subtle)]">
                      <td className="px-3 py-2 font-mono-tech text-[var(--accent-amber)]">{name}</td>
                      <td className="px-3 py-2 font-mono-tech text-xs">{mode}</td>
                      <td className="px-3 py-2 text-[var(--ink-muted)]">{desc}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>

        <div className="min-w-0 lg:col-span-5 space-y-5">
          <section className="rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-4">
            <div>
              <h2 className="font-display text-lg font-semibold">{t.mcp.backupTitle}</h2>
              <p className="text-xs text-[var(--ink-muted)] mt-0.5">{t.mcp.backupHint}</p>
            </div>

            {backupMsg && (
              <div
                role="alert"
                className={
                  backupMsg.kind === "ok"
                    ? "rounded-[6px] border border-[var(--status-ok)] bg-[#142419] p-3 text-sm text-[var(--status-ok)]"
                    : "rounded-[6px] border border-[var(--status-danger)] bg-[#2b1715] p-3 text-sm text-[var(--status-danger)]"
                }
              >
                {backupMsg.text}
              </div>
            )}

            <div className="flex flex-wrap gap-2">
              <Button variant="primary" size="sm" disabled={backupBusy} onClick={handleCreateSnapshot}>
                <Plus aria-hidden="true" className="h-3.5 w-3.5" strokeWidth={1.75} />
                <span>{t.mcp.createSnap}</span>
              </Button>
              <Button variant="secondary" size="sm" onClick={handleExportYaml}>
                <Download aria-hidden="true" className="h-3.5 w-3.5" strokeWidth={1.75} />
                <span>{t.mcp.exportYaml}</span>
              </Button>
            </div>

            {backups.length === 0 ? (
              <p className="rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3.5 text-xs text-[var(--ink-muted)]">
                {t.mcp.emptySnaps}
              </p>
            ) : (
              <ul className="max-h-52 overflow-y-auto divide-y divide-[var(--border-subtle)] rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)]">
                {backups.slice(0, 10).map((b) => (
                  <li
                    key={b.name}
                    className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs"
                  >
                    <div className="min-w-0">
                      <p className="font-mono-tech text-[var(--ink-primary)] break-all">{b.name}</p>
                      <p className="text-[var(--ink-muted)]">
                        {new Date(b.createdAt).toLocaleString(lang === "id" ? "id-ID" : "en-US")} · {b.bytes} B
                      </p>
                    </div>
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={backupBusy}
                      onClick={() => handleRestoreSnapshot(b.name)}
                    >
                      <ArchiveRestore aria-hidden="true" className="h-3.5 w-3.5" strokeWidth={1.75} />
                      <span>{t.mcp.restoreBtn}</span>
                    </Button>
                  </li>
                ))}
              </ul>
            )}

            <details className="rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3">
              <summary className="min-h-11 flex items-center text-xs font-medium text-[var(--ink-primary)]">
                {t.mcp.importSummary}
              </summary>
              <form onSubmit={handleImportYaml} className="mt-3 space-y-3">
                <div>
                  <Label htmlFor="import-yaml" className="text-xs">
                    {t.mcp.importLabel}
                  </Label>
                  <Textarea
                    id="import-yaml"
                    className="font-mono-tech text-xs min-h-28"
                    placeholder={t.mcp.importPlaceholder}
                    value={importYaml}
                    onChange={(e) => setImportYaml(e.target.value)}
                    required
                  />
                </div>
                <Button type="submit" variant="secondary" size="sm" disabled={backupBusy}>
                  {t.mcp.importBtn}
                </Button>
              </form>
            </details>
          </section>

          <section className="rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-4">
            <h2 className="font-display text-lg font-semibold">{t.mcp.pwdTitle}</h2>

            {pwdMsg && (
              <div
                role="alert"
                className={
                  pwdMsg.kind === "ok"
                    ? "rounded-[6px] border border-[var(--status-ok)] bg-[#142419] p-3 text-sm text-[var(--status-ok)]"
                    : "rounded-[6px] border border-[var(--status-danger)] bg-[#2b1715] p-3 text-sm text-[var(--status-danger)]"
                }
              >
                {pwdMsg.text}
              </div>
            )}

            <form onSubmit={handlePasswordChange} className="space-y-4">
              <div>
                <Label htmlFor="curr-pwd">{t.mcp.currPwd}</Label>
                <Input
                  id="curr-pwd"
                  type="password"
                  autoComplete="current-password"
                  placeholder="••••••••"
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  required
                />
              </div>
              <div>
                <Label htmlFor="new-pwd">{t.mcp.newPwd}</Label>
                <Input
                  id="new-pwd"
                  type="password"
                  autoComplete="new-password"
                  placeholder={t.login.passwordMinPlaceholder}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  required
                />
              </div>
              <div>
                <Label htmlFor="conf-pwd">{t.mcp.confPwd}</Label>
                <Input
                  id="conf-pwd"
                  type="password"
                  autoComplete="new-password"
                  placeholder={t.login.confirmPlaceholder}
                  value={confirmNew}
                  onChange={(e) => setConfirmNew(e.target.value)}
                  required
                />
              </div>
              <Button type="submit" variant="primary" className="w-full" disabled={pwdSaving}>
                {pwdSaving ? t.policy.saving : t.mcp.savePwd}
              </Button>
            </form>
          </section>
        </div>
      </div>
    </div>
  );
}

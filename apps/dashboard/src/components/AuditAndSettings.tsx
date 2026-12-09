import { ArchiveRestore, Check, Copy, Download, Plus, RefreshCw } from "lucide-react";
import * as React from "react";
import {
  ApiError,
  apiFetch,
  type AuditRow,
  type BackupInfo,
  type StatusData,
  type VaultStatus,
} from "../lib/api.js";
import { useI18n } from "../lib/i18n.js";
import {
  Button,
  Input,
  Label,
  Select,
  StatusTag,
  Tabs,
  TabsList,
  TabsTrigger,
  Textarea,
} from "./ui/primitives.js";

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

  const [interceptTab, setInterceptTab] = React.useState("cli");
  const [copiedIntercept, setCopiedIntercept] = React.useState(false);

  const [vault, setVault] = React.useState<VaultStatus>(
    status?.vault ?? { initialized: false, count: 0 },
  );
  const [vaultPwd, setVaultPwd] = React.useState("");
  const [detokInput, setDetokInput] = React.useState("");
  const [detokResult, setDetokResult] = React.useState<{
    output: string;
    restoredCount: number;
    missingTokens: string[];
  } | null>(null);
  const [vaultBusy, setVaultBusy] = React.useState(false);
  const [vaultMsg, setVaultMsg] = React.useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [copiedDetok, setCopiedDetok] = React.useState(false);

  React.useEffect(() => {
    if (status?.vault) setVault(status.vault);
  }, [status]);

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

  const interceptSnippets: Record<keyof typeof t.mcp.interceptTargets, string> = {
    cli:
      lang === "id"
        ? `# Deteksi otomatis folder agent di proyek ini\nnpx -y dont-leak-mcp setup-hooks\n\n# Pasang spesifik (misal OpenCode + OMP + Antigravity)\nnpx -y dont-leak-mcp setup-hooks --target opencode,omp,antigravity --strict-prompt\n\n# Pasang global untuk semua 10 agent di mesin ini\nnpx -y dont-leak-mcp setup-hooks --target all --global\n\n# Upgrade paket & segarkan seluruh hook/plugin terpasang\nnpx -y dont-leak-mcp@latest update`
        : `# Auto-detect installed agent folders in this project\nnpx -y dont-leak-mcp setup-hooks\n\n# Install specific agents (e.g. OpenCode + OMP + Antigravity)\nnpx -y dont-leak-mcp setup-hooks --target opencode,omp,antigravity --strict-prompt\n\n# Install globally for all 10 agents on this machine\nnpx -y dont-leak-mcp setup-hooks --target all --global\n\n# Upgrade package & refresh all installed agent hooks/plugins\nnpx -y dont-leak-mcp@latest update`,
    opencode: `# Install: npx -y dont-leak-mcp setup-hooks --target opencode\n# File: .opencode/plugins/dont-leak.js (global: ~/.opencode/plugins/dont-leak.js)\n# OpenCode v2.x plugin ({ id: "dont-leak", setup(ctx) }):\n# Hooks ctx.session.hook("prompt") and ctx.tool.hook("execute.before").`,
    omp: `# Install: npx -y dont-leak-mcp setup-hooks --target omp\n# Files: .omp/extensions/dont-leak.js + .omp/settings.json (also supports --target pi)\n# Hooks pi.on("input") (transforms/sanitizes prompt text or blocks) and pi.on("tool_call") ({ block: true }).`,
    antigravity: JSON.stringify(
      {
        "dont-leak-guard": {
          PreInvocation: [{ type: "command", command: "npx -y dont-leak-mcp hook --format antigravity", timeout: 15 }],
          PreToolUse: [
            {
              matcher:
                "read_file|view_file|view_file_outline|write_file|write_to_file|edit_file|replace_file_content|multi_replace_file_content|run_command|grep_search",
              hooks: [{ type: "command", command: "npx -y dont-leak-mcp hook --format antigravity", timeout: 15 }],
            },
          ],
        },
      },
      null,
      2,
    ),
    claude: JSON.stringify(
      {
        hooks: {
          UserPromptSubmit: [{ hooks: [{ type: "command", command: "npx -y dont-leak-mcp hook --format claude" }] }],
          PreToolUse: [
            {
              matcher: "Read|Write|Edit|MultiEdit|NotebookEdit|Bash|Grep",
              hooks: [{ type: "command", command: "npx -y dont-leak-mcp hook --format claude" }],
            },
          ],
        },
      },
      null,
      2,
    ),
    cursor: JSON.stringify(
      {
        version: 1,
        hooks: {
          beforeSubmitPrompt: [{ command: "npx -y dont-leak-mcp hook --format cursor" }],
          beforeReadFile: [{ command: "npx -y dont-leak-mcp hook --format cursor" }],
          beforeShellExecution: [{ command: "npx -y dont-leak-mcp hook --format cursor" }],
        },
      },
      null,
      2,
    ),
    gemini: JSON.stringify(
      {
        hooks: {
          BeforeAgent: [
            {
              matcher: "*",
              hooks: [{ name: "dont-leak-prompt", type: "command", command: "npx -y dont-leak-mcp hook --format gemini", timeout: 15000 }],
            },
          ],
          BeforeTool: [
            {
              matcher: "read_file|read_many_files|write_file|replace|edit|run_shell_command|shell|grep_search",
              hooks: [{ name: "dont-leak-tool", type: "command", command: "npx -y dont-leak-mcp hook --format gemini", timeout: 15000 }],
            },
          ],
        },
      },
      null,
      2,
    ),
    windsurf: JSON.stringify(
      {
        hooks: {
          pre_user_prompt: [{ command: "npx -y dont-leak-mcp hook --format windsurf", show_output: true }],
          pre_read_code: [{ command: "npx -y dont-leak-mcp hook --format windsurf", show_output: true }],
          pre_write_code: [{ command: "npx -y dont-leak-mcp hook --format windsurf", show_output: true }],
          pre_run_command: [{ command: "npx -y dont-leak-mcp hook --format windsurf", show_output: true }],
        },
      },
      null,
      2,
    ),
    cline: `# Install: npx -y dont-leak-mcp setup-hooks --target cline\n# Creates executable scripts in .clinerules/hooks/UserPromptSubmit and .clinerules/hooks/PreToolUse\n# Returns {"cancel": true, "errorMessage": "..."} on blocked prompts or .env reads.`,
    copilot: JSON.stringify(
      {
        version: 1,
        hooks: {
          userPromptSubmitted: [
            { type: "command", bash: "npx -y dont-leak-mcp hook --format copilot", powershell: "npx -y dont-leak-mcp hook --format copilot", timeoutSec: 20 },
          ],
          preToolUse: [
            { type: "command", bash: "npx -y dont-leak-mcp hook --format copilot", powershell: "npx -y dont-leak-mcp hook --format copilot", timeoutSec: 20 },
          ],
        },
      },
      null,
      2,
    ),
    codex: JSON.stringify(
      {
        hooks: {
          UserPromptSubmit: [{ hooks: [{ type: "command", command: "npx -y dont-leak-mcp hook --format codex", timeout: 15 }] }],
          PreToolUse: [{ matcher: "Bash|Read|Write|Edit|read_file|write_file|edit_file|apply_patch|Grep", hooks: [{ type: "command", command: "npx -y dont-leak-mcp hook --format codex", timeout: 15 }] }],
        },
      },
      null,
      2,
    ),
    git:
      lang === "id"
        ? `# Pasang Git pre-commit guard di repositori ini\nnpx -y dont-leak-mcp setup-hooks --target git\n\n# Pindai perubahan staged atau seluruh folder secara manual\nnpx -y dont-leak-mcp scan --staged\nnpx -y dont-leak-mcp scan .`
        : `# Install Git pre-commit guard in this repository\nnpx -y dont-leak-mcp setup-hooks --target git\n\n# Scan staged changes or any folder/document manually\nnpx -y dont-leak-mcp scan --staged\nnpx -y dont-leak-mcp scan .`,
    proxy:
      lang === "id"
        ? `# Jalankan proxy lokal di 127.0.0.1:8787\nnpx -y dont-leak-mcp proxy --port 8787\n\n# Arahkan klien SDK / aplikasi chat ke endpoint lokal:\nOPENAI_BASE_URL=http://127.0.0.1:8787/openai/v1\nANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic`
        : `# Start local sanitizing proxy on 127.0.0.1:8787\nnpx -y dont-leak-mcp proxy --port 8787\n\n# Point SDKs or chat apps to the local endpoints:\nOPENAI_BASE_URL=http://127.0.0.1:8787/openai/v1\nANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic`,
  };

  async function handleCopyIntercept() {
    const key = interceptTab as keyof typeof interceptSnippets;
    await navigator.clipboard.writeText(interceptSnippets[key] ?? "");
    setCopiedIntercept(true);
    setTimeout(() => setCopiedIntercept(false), 2000);
  }

  async function handleInitVault(e: React.FormEvent) {
    e.preventDefault();
    if (!vaultPwd) return;
    setVaultBusy(true);
    setVaultMsg(null);
    try {
      const res = await apiFetch<{ vault: VaultStatus }>("/api/vault/init", {
        method: "POST",
        body: { password: vaultPwd },
      });
      setVault(res.vault);
      setVaultPwd("");
      onConfigRestored();
      setVaultMsg({ kind: "ok", text: t.mcp.vaultInitedMsg });
    } catch (err) {
      setVaultMsg({
        kind: "err",
        text: err instanceof ApiError ? err.message : t.shell.apiUnreachable,
      });
    } finally {
      setVaultBusy(false);
    }
  }

  async function handleDetokenize(e: React.FormEvent) {
    e.preventDefault();
    if (!detokInput.trim() || !vaultPwd) return;
    setVaultBusy(true);
    setVaultMsg(null);
    setDetokResult(null);
    try {
      const res = await apiFetch<{
        output: string;
        restoredCount: number;
        missingTokens: string[];
      }>("/api/vault/detokenize", {
        method: "POST",
        body: { text: detokInput, password: vaultPwd },
      });
      setDetokResult(res);
      setVaultPwd("");
    } catch (err) {
      setVaultMsg({
        kind: "err",
        text: err instanceof ApiError ? err.message : t.shell.apiUnreachable,
      });
    } finally {
      setVaultBusy(false);
    }
  }

  async function handlePurgeVault() {
    if (!vaultPwd) {
      setVaultMsg({ kind: "err", text: t.login.errEmptyPwd });
      return;
    }
    setVaultBusy(true);
    setVaultMsg(null);
    try {
      const res = await apiFetch<{ deleted: number; vault: VaultStatus }>("/api/vault/purge", {
        method: "POST",
        body: { password: vaultPwd },
      });
      setVault(res.vault);
      setVaultPwd("");
      setDetokResult(null);
      onConfigRestored();
      setVaultMsg({ kind: "ok", text: t.mcp.vaultPurgedMsg(res.deleted) });
    } catch (err) {
      setVaultMsg({
        kind: "err",
        text: err instanceof ApiError ? err.message : t.shell.apiUnreachable,
      });
    } finally {
      setVaultBusy(false);
    }
  }

  async function handleCopyDetok() {
    if (!detokResult?.output) return;
    await navigator.clipboard.writeText(detokResult.output);
    setCopiedDetok(true);
    setTimeout(() => setCopiedDetok(false), 2000);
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
          <div className="space-y-3 pt-2 border-t border-[var(--border-subtle)]">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold">{t.mcp.interceptTitle}</h3>
                <p className="text-xs text-[var(--ink-muted)] mt-0.5">{t.mcp.interceptHint}</p>
              </div>
              <Button variant="secondary" size="sm" onClick={handleCopyIntercept}>
                {copiedIntercept ? (
                  <Check aria-hidden="true" className="h-3.5 w-3.5" strokeWidth={1.75} />
                ) : (
                  <Copy aria-hidden="true" className="h-3.5 w-3.5" strokeWidth={1.75} />
                )}
                <span>{copiedIntercept ? t.mcp.copiedJson : t.playground.copy}</span>
              </Button>
            </div>

            <div>
              <Label htmlFor="intercept-target">{t.mcp.interceptSelectLabel}</Label>
              <Select
                id="intercept-target"
                value={interceptTab}
                onChange={(e) => setInterceptTab(e.target.value)}
              >
                {(Object.keys(t.mcp.interceptTargets) as Array<keyof typeof t.mcp.interceptTargets>).map(
                  (key) => (
                    <option key={key} value={key}>
                      {t.mcp.interceptTargets[key]}
                    </option>
                  ),
                )}
              </Select>
            </div>

            <pre className="rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3.5 font-mono-tech text-xs whitespace-pre-wrap break-words overflow-x-auto">
              {interceptSnippets[interceptTab as keyof typeof interceptSnippets]}
            </pre>
          </div>
        </section>

        <div className="min-w-0 lg:col-span-5 space-y-5">
          <section className="rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-display text-lg font-semibold">{t.mcp.vaultTitle}</h2>
              <StatusTag tone={vault.initialized ? "clean" : "neutral"}>
                {vault.initialized
                  ? t.policy.vaultReadyBadge(vault.count)
                  : t.policy.vaultUninitBadge}
              </StatusTag>
            </div>
            <p className="text-xs text-[var(--ink-muted)]">{t.mcp.vaultHint}</p>

            {vaultMsg && (
              <div
                role="alert"
                className={
                  vaultMsg.kind === "ok"
                    ? "rounded-[6px] border border-[var(--status-ok)] bg-[#142419] p-3 text-sm text-[var(--status-ok)]"
                    : "rounded-[6px] border border-[var(--status-danger)] bg-[#2b1715] p-3 text-sm text-[var(--status-danger)]"
                }
              >
                {vaultMsg.text}
              </div>
            )}

            {!vault.initialized ? (
              <form onSubmit={handleInitVault} className="space-y-3">
                <div>
                  <Label htmlFor="vault-init-pwd">{t.mcp.vaultInitPwdLabel}</Label>
                  <Input
                    id="vault-init-pwd"
                    type="password"
                    autoComplete="current-password"
                    placeholder={t.login.passwordPlaceholder}
                    value={vaultPwd}
                    onChange={(e) => setVaultPwd(e.target.value)}
                    required
                  />
                </div>
                <Button type="submit" variant="primary" className="w-full" disabled={vaultBusy}>
                  {t.mcp.vaultInitBtn}
                </Button>
              </form>
            ) : (
              <form onSubmit={handleDetokenize} className="space-y-3">
                <div>
                  <Label htmlFor="vault-detok-text">{t.mcp.vaultTextLabel}</Label>
                  <Textarea
                    id="vault-detok-text"
                    className="font-mono-tech text-xs min-h-24"
                    placeholder={t.mcp.vaultTextPlaceholder}
                    value={detokInput}
                    onChange={(e) => setDetokInput(e.target.value)}
                    required
                  />
                </div>
                <div>
                  <Label htmlFor="vault-detok-pwd">{t.mcp.vaultPwdLabel}</Label>
                  <Input
                    id="vault-detok-pwd"
                    type="password"
                    autoComplete="current-password"
                    placeholder={t.login.passwordPlaceholder}
                    value={vaultPwd}
                    onChange={(e) => setVaultPwd(e.target.value)}
                    required
                  />
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button type="submit" variant="primary" className="flex-1" disabled={vaultBusy}>
                    {t.mcp.vaultDetokBtn}
                  </Button>
                  <Button
                    variant="danger"
                    size="sm"
                    disabled={vaultBusy}
                    onClick={handlePurgeVault}
                  >
                    {t.mcp.vaultPurgeBtn}
                  </Button>
                </div>

                {detokResult && (
                  <div className="space-y-2 pt-2 border-t border-[var(--border-subtle)]">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono-tech text-xs text-[var(--status-ok)]">
                        {t.mcp.vaultResultLabel(
                          detokResult.restoredCount,
                          detokResult.missingTokens.length,
                        )}
                      </span>
                      <Button variant="secondary" size="sm" onClick={handleCopyDetok}>
                        {copiedDetok ? (
                          <Check aria-hidden="true" className="h-3.5 w-3.5" strokeWidth={1.75} />
                        ) : (
                          <Copy aria-hidden="true" className="h-3.5 w-3.5" strokeWidth={1.75} />
                        )}
                        <span>{copiedDetok ? t.playground.copied : t.playground.copy}</span>
                      </Button>
                    </div>
                    <pre className="rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3 font-mono-tech text-xs whitespace-pre-wrap break-words overflow-x-auto">
                      {detokResult.output}
                    </pre>
                  </div>
                )}
              </form>
            )}
          </section>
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

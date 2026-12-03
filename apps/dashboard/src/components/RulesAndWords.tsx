import * as React from "react";
import {
  ApiError,
  apiFetch,
  type Action,
  type AllowlistItem,
  type Category,
  type ConfigData,
  type CountryProfile,
  type CustomRule,
  type Policy,
  type Severity,
  type StatusData,
} from "../lib/api.js";
import { useI18n } from "../lib/i18n.js";
import { cn } from "../lib/utils.js";
import {
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
  Input,
  Label,
  Select,
  StatusTag,
  Switch,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  Textarea,
} from "./ui/primitives.js";

const CATEGORY_KEYS: Category[] = ["pii", "secret", "custom_regex", "blocked_words"];
const PROFILE_KEYS: CountryProfile[] = ["id", "us", "eu", "intl"];
const QUICK_ALLOWLIST = ["127.0.0.1", "@example.com"] as const;

export function PolicySection({
  status,
  onPolicyChanged,
}: {
  status: StatusData | null;
  onPolicyChanged: () => void;
}) {
  const { t } = useI18n();
  const [policy, setPolicy] = React.useState<Policy | null>(status?.policy ?? null);
  const [saving, setSaving] = React.useState(false);
  const [feedback, setFeedback] = React.useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const [allowlist, setAllowlist] = React.useState<AllowlistItem[]>([]);
  const [allowLoading, setAllowLoading] = React.useState(true);
  const [allowError, setAllowError] = React.useState<string | null>(null);
  const [allowValue, setAllowValue] = React.useState("");
  const [allowKind, setAllowKind] = React.useState<"literal" | "regex">("literal");
  const [allowDesc, setAllowDesc] = React.useState("");
  const [allowMsg, setAllowMsg] = React.useState<{ kind: "ok" | "err"; text: string } | null>(null);

  React.useEffect(() => {
    if (status?.policy) setPolicy(status.policy);
  }, [status]);

  const loadAllowlist = React.useCallback(async () => {
    setAllowLoading(true);
    setAllowError(null);
    try {
      const res = await apiFetch<{ config: ConfigData }>("/api/config");
      setAllowlist(res.config.allowlist ?? []);
    } catch (e) {
      setAllowError(e instanceof ApiError ? e.message : t.shell.apiUnreachable);
    } finally {
      setAllowLoading(false);
    }
  }, [t.shell.apiUnreachable]);

  React.useEffect(() => {
    void loadAllowlist();
  }, [loadAllowlist]);

  if (!policy) {
    return (
      <div
        role="status"
        className="rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-6 text-sm text-[var(--ink-muted)]"
      >
        {t.policy.loading}
      </div>
    );
  }

  const activeProfiles = policy.countryProfiles ?? PROFILE_KEYS;

  function toggleProfile(code: CountryProfile) {
    if (!policy) return;
    const current = policy.countryProfiles ?? PROFILE_KEYS;
    if (current.includes(code)) {
      if (current.length <= 1) {
        setFeedback({ kind: "err", text: t.policy.profilesMinErr });
        return;
      }
      setFeedback(null);
      setPolicy({ ...policy, countryProfiles: current.filter((p) => p !== code) });
    } else {
      setFeedback(null);
      setPolicy({
        ...policy,
        countryProfiles: PROFILE_KEYS.filter((p) => p === code || current.includes(p)),
      });
    }
  }

  async function savePolicy(e: React.FormEvent) {
    e.preventDefault();
    if (!policy) return;
    setSaving(true);
    setFeedback(null);
    try {
      const res = await apiFetch<{ policy: Policy }>("/api/policy", {
        method: "PUT",
        body: {
          failMode: policy.failMode,
          maxInputBytes: policy.maxInputBytes,
          countryProfiles: policy.countryProfiles ?? PROFILE_KEYS,
          entropyDetection: policy.entropyDetection ?? true,
          reversibleTokenization: policy.reversibleTokenization ?? false,
          enabled: policy.enabled,
          actions: policy.actions,
        },
      });
      setPolicy(res.policy);
      onPolicyChanged();
      setFeedback({ kind: "ok", text: t.policy.savedMsg });
    } catch (err) {
      setFeedback({
        kind: "err",
        text: err instanceof ApiError ? err.message : t.shell.apiUnreachable,
      });
    } finally {
      setSaving(false);
    }
  }

  async function submitAllowlist(entry: { value: string; kind: "literal" | "regex"; description?: string }) {
    setAllowMsg(null);
    try {
      const updated = await apiFetch<ConfigData>("/api/allowlist", {
        method: "POST",
        body: entry,
      });
      setAllowlist(updated.allowlist);
      setAllowMsg({ kind: "ok", text: t.policy.allowlistAddedMsg });
      return true;
    } catch (err) {
      setAllowMsg({
        kind: "err",
        text: err instanceof ApiError ? err.message : t.shell.apiUnreachable,
      });
      return false;
    }
  }

  async function handleAddAllowlist(e: React.FormEvent) {
    e.preventDefault();
    const ok = await submitAllowlist({
      value: allowValue,
      kind: allowKind,
      ...(allowDesc.trim() ? { description: allowDesc.trim() } : {}),
    });
    if (ok) {
      setAllowValue("");
      setAllowDesc("");
    }
  }

  async function handleRemoveAllowlist(val: string, kind: "literal" | "regex") {
    setAllowMsg(null);
    try {
      const updated = await apiFetch<ConfigData>("/api/allowlist/delete", {
        method: "POST",
        body: { value: val, kind },
      });
      setAllowlist(updated.allowlist);
    } catch (err) {
      setAllowMsg({
        kind: "err",
        text: err instanceof ApiError ? err.message : t.shell.apiUnreachable,
      });
    }
  }

  return (
    <div className="space-y-6">
      <div className="border-b border-[var(--border-subtle)] pb-4">
        <h1
          className="font-display font-semibold tracking-tight"
          style={{ fontSize: "clamp(1.45rem, 2.2vw, 1.85rem)" }}
        >
          {t.policy.title}
        </h1>
      </div>

      {feedback && (
        <div
          role="alert"
          className={
            feedback.kind === "ok"
              ? "rounded-[6px] border border-[var(--status-ok)] bg-[#142419] px-3.5 py-2.5 text-sm text-[var(--status-ok)]"
              : "rounded-[6px] border border-[var(--status-danger)] bg-[#2b1715] px-3.5 py-2.5 text-sm text-[var(--status-danger)]"
          }
        >
          {feedback.text}
        </div>
      )}

      <form onSubmit={savePolicy} className="space-y-5">
        <section className="rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] divide-y divide-[var(--border-subtle)]">
          {CATEGORY_KEYS.map((key) => {
            const meta = t.policy.categories[key];
            return (
              <div
                key={key}
                className="px-5 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="space-y-0.5 max-w-xl">
                  <h2 className="font-semibold text-sm sm:text-base">{meta.title}</h2>
                  <p className="text-xs sm:text-sm text-[var(--ink-muted)]">{meta.desc}</p>
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  <Switch
                    id={`enable-${key}`}
                    aria-label={meta.title}
                    checked={policy.enabled[key]}
                    onCheckedChange={(checked) =>
                      setPolicy({
                        ...policy,
                        enabled: { ...policy.enabled, [key]: checked },
                      })
                    }
                  />
                  <div className="w-40">
                    <Label htmlFor={`action-${key}`} className="sr-only">
                      {meta.title}
                    </Label>
                    <Select
                      id={`action-${key}`}
                      value={policy.actions[key]}
                      onChange={(e) =>
                        setPolicy({
                          ...policy,
                          actions: { ...policy.actions, [key]: e.target.value as Action },
                        })
                      }
                    >
                      <option value="redact">redact</option>
                      <option value="mask">mask</option>
                      <option value="block">block</option>
                      <option value="warn">warn</option>
                    </Select>
                  </div>
                </div>
              </div>
            );
          })}
        </section>

        <section className="rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-3.5">
          <div className="space-y-0.5">
            <h2 className="font-display text-lg font-semibold">{t.policy.profilesTitle}</h2>
            <p className="text-xs sm:text-sm text-[var(--ink-muted)]">{t.policy.profilesHint}</p>
          </div>
          <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
            {PROFILE_KEYS.map((code) => {
              const active = activeProfiles.includes(code);
              return (
                <button
                  key={code}
                  type="button"
                  aria-pressed={active}
                  onClick={() => toggleProfile(code)}
                  className={cn(
                    "min-h-11 min-w-0 rounded-[6px] border px-3.5 py-3 text-left transition-colors",
                    active
                      ? "border-[var(--accent-amber)] bg-[var(--bg-elevated)]"
                      : "border-[var(--border-control)] bg-[var(--bg-canvas)] hover:border-[var(--ink-primary)]",
                  )}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-sm font-semibold text-[var(--ink-primary)] truncate">
                      {t.policy.profileNames[code]}
                    </span>
                    <StatusTag tone={active ? "sanitized" : "neutral"}>
                      {active ? t.policy.profileOn : t.policy.profileOff}
                    </StatusTag>
                  </div>
                  <p className="mt-1 font-mono-tech text-xs text-[var(--ink-muted)]">
                    {t.policy.profileSub[code]}
                  </p>
                </button>
              );
            })}
          </div>
        </section>

        <section className="rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] divide-y divide-[var(--border-subtle)]">
          <div className="px-5 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="space-y-0.5 max-w-xl">
              <h2 className="font-semibold text-sm sm:text-base">{t.policy.entropyTitle}</h2>
              <p className="text-xs sm:text-sm text-[var(--ink-muted)]">{t.policy.entropyDesc}</p>
            </div>
            <Switch
              id="entropy-detect"
              aria-label={t.policy.entropyTitle}
              checked={policy.entropyDetection ?? true}
              onCheckedChange={(checked) => setPolicy({ ...policy, entropyDetection: checked })}
            />
          </div>

          <div className="px-5 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="space-y-0.5 max-w-xl">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="font-semibold text-sm sm:text-base">{t.policy.reversibleTitle}</h2>
                <StatusTag tone={status?.vault?.initialized ? "clean" : "neutral"}>
                  {status?.vault?.initialized
                    ? t.policy.vaultReadyBadge(status.vault.count)
                    : t.policy.vaultUninitBadge}
                </StatusTag>
              </div>
              <p className="text-xs sm:text-sm text-[var(--ink-muted)]">{t.policy.reversibleDesc}</p>
            </div>
            <Switch
              id="reversible-vault"
              aria-label={t.policy.reversibleTitle}
              checked={policy.reversibleTokenization ?? false}
              onCheckedChange={(checked) =>
                setPolicy({ ...policy, reversibleTokenization: checked })
              }
            />
          </div>

          <div className="grid gap-4 sm:grid-cols-2 p-5">
            <div className="min-w-0">
              <Label htmlFor="fail-mode">{t.policy.failModeLabel}</Label>
              <Select
                id="fail-mode"
                value={policy.failMode}
                onChange={(e) =>
                  setPolicy({ ...policy, failMode: e.target.value as "closed" | "open" })
                }
              >
                <option value="closed">{t.policy.failClosed}</option>
                <option value="open">{t.policy.failOpen}</option>
              </Select>
            </div>

            <div className="min-w-0">
              <Label htmlFor="max-bytes">{t.policy.maxBytesLabel}</Label>
              <Input
                id="max-bytes"
                type="number"
                min={1024}
                max={10000000}
                step={1}
                className="font-mono-tech"
                value={policy.maxInputBytes}
                onChange={(e) =>
                  setPolicy({ ...policy, maxInputBytes: Number(e.target.value) || 1024 })
                }
              />
            </div>
          </div>
        </section>

        <div>
          <Button type="submit" variant="primary" disabled={saving}>
            {saving ? t.policy.saving : t.policy.save}
          </Button>
        </div>
      </form>

      <section className="rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="space-y-0.5">
            <h2 className="font-display text-lg font-semibold">{t.policy.allowlistTitle}</h2>
            <p className="text-xs sm:text-sm text-[var(--ink-muted)]">{t.policy.allowlistHint}</p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <span className="text-xs text-[var(--ink-muted)]">{t.policy.allowlistQuickLabel}</span>
            {QUICK_ALLOWLIST.map((presetVal) => {
              const exists = allowlist.some(
                (a) => a.kind === "literal" && a.value.toLowerCase() === presetVal.toLowerCase(),
              );
              return (
                <Button
                  key={presetVal}
                  variant="secondary"
                  size="sm"
                  disabled={exists}
                  className="font-mono-tech"
                  onClick={() => void submitAllowlist({ value: presetVal, kind: "literal" })}
                >
                  + {presetVal}
                </Button>
              );
            })}
          </div>
        </div>

        {allowMsg && (
          <div
            role="alert"
            className={
              allowMsg.kind === "ok"
                ? "rounded-[6px] border border-[var(--status-ok)] bg-[#142419] px-3.5 py-2.5 text-sm text-[var(--status-ok)]"
                : "rounded-[6px] border border-[var(--status-danger)] bg-[#2b1715] px-3.5 py-2.5 text-sm text-[var(--status-danger)]"
            }
          >
            {allowMsg.text}
          </div>
        )}

        <form onSubmit={handleAddAllowlist} className="grid gap-3.5 sm:grid-cols-2 lg:grid-cols-12 items-end">
          <div className="min-w-0 lg:col-span-4">
            <Label htmlFor="al-value">{t.policy.allowlistValueLabel}</Label>
            <Input
              id="al-value"
              className="font-mono-tech"
              placeholder={t.policy.allowlistValuePlaceholder}
              value={allowValue}
              onChange={(e) => setAllowValue(e.target.value)}
              maxLength={240}
              required
            />
          </div>
          <div className="min-w-0 lg:col-span-3">
            <Label htmlFor="al-kind">{t.policy.allowlistKindLabel}</Label>
            <Select
              id="al-kind"
              value={allowKind}
              onChange={(e) => setAllowKind(e.target.value as "literal" | "regex")}
            >
              <option value="literal">{t.policy.allowlistKindLiteral}</option>
              <option value="regex">{t.policy.allowlistKindRegex}</option>
            </Select>
          </div>
          <div className="min-w-0 lg:col-span-3">
            <Label htmlFor="al-desc">{t.policy.allowlistDescLabel}</Label>
            <Input
              id="al-desc"
              placeholder={t.policy.allowlistDescPlaceholder}
              value={allowDesc}
              onChange={(e) => setAllowDesc(e.target.value)}
              maxLength={160}
            />
          </div>
          <div className="min-w-0 lg:col-span-2">
            <Button type="submit" variant="primary" className="w-full">
              {t.policy.allowlistAddBtn}
            </Button>
          </div>
        </form>

        {allowLoading && <p className="text-sm text-[var(--ink-muted)]">...</p>}
        {allowError && (
          <div role="alert" className="text-sm text-[var(--status-danger)]">
            {allowError}
          </div>
        )}

        {!allowLoading && !allowError && allowlist.length === 0 && (
          <div className="rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-5 text-sm text-[var(--ink-muted)]">
            {t.policy.allowlistEmpty}
          </div>
        )}

        {!allowLoading && allowlist.length > 0 && (
          <div className="overflow-x-auto rounded-[6px] border border-[var(--border-subtle)]">
            <table className="w-full text-left text-sm border-collapse">
              <thead className="bg-[var(--bg-canvas)] text-[var(--ink-muted)]">
                <tr>
                  <th className="px-3.5 py-2.5 font-medium">{t.policy.colAllowValue}</th>
                  <th className="px-3.5 py-2.5 font-medium">{t.policy.colAllowKind}</th>
                  <th className="px-3.5 py-2.5 font-medium">{t.policy.colAllowDesc}</th>
                  <th className="px-3.5 py-2.5 font-medium text-right">
                    <span className="sr-only">{t.regex.delete}</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {allowlist.map((item) => (
                  <tr key={`${item.kind}-${item.value}`} className="border-t border-[var(--border-subtle)]">
                    <td className="px-3.5 py-2.5 font-mono-tech text-xs sm:text-sm break-all">{item.value}</td>
                    <td className="px-3.5 py-2.5">
                      <StatusTag tone="neutral">{item.kind}</StatusTag>
                    </td>
                    <td className="px-3.5 py-2.5 text-xs text-[var(--ink-muted)]">
                      {item.description || "-"}
                    </td>
                    <td className="px-3.5 py-2 text-right">
                      <Button
                        variant="danger"
                        size="sm"
                        onClick={() => void handleRemoveAllowlist(item.value, item.kind)}
                      >
                        {t.regex.delete}
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {status && (
        <section className="rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-4">
          <h2 className="font-display text-lg font-semibold">{t.policy.builtinTitle}</h2>
          <Tabs defaultValue="pii">
            <TabsList>
              <TabsTrigger value="pii">{t.policy.piiTab(status.builtinRules.pii.length)}</TabsTrigger>
              <TabsTrigger value="secret">
                {t.policy.secretTab(status.builtinRules.secret.length)}
              </TabsTrigger>
            </TabsList>
            <TabsContent value="pii" className="pt-4">
              <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                {status.builtinRules.pii.map((r) => {
                  const ruleActive = !r.profiles || r.profiles.some((p) => activeProfiles.includes(p));
                  return (
                    <div
                      key={r.id}
                      className={cn(
                        "min-w-0 rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2.5 flex items-center justify-between gap-2",
                        !ruleActive && "opacity-60",
                      )}
                    >
                      <div className="min-w-0">
                        <p className="font-mono-tech text-xs text-[var(--ink-primary)] truncate">{r.id}</p>
                        <p className="font-mono-tech text-xs text-[var(--accent-amber)] truncate">
                          &lt;{r.label}_001&gt;
                          {r.profiles ? ` · ${r.profiles.map((p) => p.toUpperCase()).join("/")}` : ""}
                        </p>
                      </div>
                      <StatusTag tone={ruleActive ? "neutral" : "blocked"}>
                        {ruleActive ? r.severity : t.shell.off}
                      </StatusTag>
                    </div>
                  );
                })}
              </div>
            </TabsContent>
            <TabsContent value="secret" className="pt-4">
              <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                {status.builtinRules.secret.map((r) => (
                  <div
                    key={r.id}
                    className="rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3.5 py-2.5 flex items-center justify-between gap-2"
                  >
                    <div>
                      <p className="font-mono-tech text-xs text-[var(--ink-primary)]">{r.id}</p>
                      <p className="font-mono-tech text-xs text-[var(--accent-amber)]">
                        &lt;SECRET_{r.label}&gt;
                      </p>
                    </div>
                    <StatusTag tone="neutral">{r.severity}</StatusTag>
                  </div>
                ))}
              </div>
            </TabsContent>
          </Tabs>
        </section>
      )}
    </div>
  );
}

export function CustomRegexSection() {
  const { t } = useI18n();
  const [rules, setRules] = React.useState<CustomRule[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);

  const [editingId, setEditingId] = React.useState<string | null>(null);
  const [id, setId] = React.useState("");
  const [label, setLabel] = React.useState("CUSTOM");
  const [pattern, setPattern] = React.useState("");
  const [caseInsensitive, setCaseInsensitive] = React.useState(false);
  const [severity, setSeverity] = React.useState<Severity>("medium");
  const [action, setAction] = React.useState<Action>("redact");
  const [replacement, setReplacement] = React.useState("");

  const [sample, setSample] = React.useState("");
  const [testResult, setTestResult] = React.useState<{
    count: number;
    matches: Array<{ start: number; end: number }>;
  } | null>(null);
  const [formMsg, setFormMsg] = React.useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [deleteTarget, setDeleteTarget] = React.useState<string | null>(null);

  const load = React.useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ config: ConfigData }>("/api/config");
      setRules(res.config.rules);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : t.shell.apiUnreachable);
    } finally {
      setLoading(false);
    }
  }, [t.shell.apiUnreachable]);

  React.useEffect(() => {
    void load();
  }, [load]);

  function resetForm() {
    setEditingId(null);
    setId("");
    setLabel("CUSTOM");
    setPattern("");
    setCaseInsensitive(false);
    setSeverity("medium");
    setAction("redact");
    setReplacement("");
    setTestResult(null);
  }

  function startEdit(r: CustomRule) {
    setEditingId(r.id);
    setId(r.id);
    setLabel(r.label);
    setPattern(r.pattern);
    setCaseInsensitive(r.case_insensitive);
    setSeverity(r.severity);
    setAction(r.action);
    setReplacement(r.replacement ?? "");
    setFormMsg(null);
  }

  async function handleTestPattern() {
    setFormMsg(null);
    setTestResult(null);
    if (!pattern.trim()) {
      setFormMsg({ kind: "err", text: t.regex.needPattern });
      return;
    }
    try {
      const res = await apiFetch<{ count: number; matches: Array<{ start: number; end: number }> }>(
        "/api/rules/test",
        {
          method: "POST",
          body: { pattern, sample, case_insensitive: caseInsensitive },
        },
      );
      setTestResult(res);
    } catch (e) {
      setFormMsg({
        kind: "err",
        text: e instanceof ApiError ? e.message : t.shell.apiUnreachable,
      });
    }
  }

  async function handleSaveRule(e: React.FormEvent) {
    e.preventDefault();
    setFormMsg(null);
    try {
      const payload = {
        id: id.trim(),
        label: label.trim().toUpperCase(),
        pattern,
        case_insensitive: caseInsensitive,
        severity,
        action,
        replacement: replacement.trim(),
      };
      const updated = editingId
        ? await apiFetch<ConfigData>(`/api/rules/${encodeURIComponent(editingId)}`, {
            method: "PUT",
            body: payload,
          })
        : await apiFetch<ConfigData>("/api/rules", { method: "POST", body: payload });
      setRules(updated.rules);
      resetForm();
      setFormMsg({ kind: "ok", text: t.regex.savedMsg });
    } catch (err) {
      setFormMsg({
        kind: "err",
        text: err instanceof ApiError ? err.message : t.shell.apiUnreachable,
      });
    }
  }

  async function handleToggle(ruleId: string, enabled: boolean) {
    try {
      const updated = await apiFetch<ConfigData>(`/api/rules/${encodeURIComponent(ruleId)}/enabled`, {
        method: "POST",
        body: { enabled },
      });
      setRules(updated.rules);
    } catch (err) {
      setFormMsg({
        kind: "err",
        text: err instanceof ApiError ? err.message : t.shell.apiUnreachable,
      });
    }
  }

  async function confirmDelete() {
    if (!deleteTarget) return;
    try {
      const updated = await apiFetch<ConfigData>(`/api/rules/${encodeURIComponent(deleteTarget)}`, {
        method: "DELETE",
      });
      setRules(updated.rules);
      if (editingId === deleteTarget) resetForm();
      setDeleteTarget(null);
    } catch (err) {
      setFormMsg({
        kind: "err",
        text: err instanceof ApiError ? err.message : t.shell.apiUnreachable,
      });
      setDeleteTarget(null);
    }
  }

  function renderHighlightedSample() {
    if (!testResult || testResult.matches.length === 0) return sample;
    const parts: React.ReactNode[] = [];
    let cursor = 0;
    testResult.matches.forEach((m, idx) => {
      if (m.start > cursor) parts.push(sample.slice(cursor, m.start));
      parts.push(
        <mark
          key={`${m.start}-${idx}`}
          className="rounded-[2px] bg-[var(--accent-amber)] px-1 text-[var(--bg-canvas)] font-semibold"
        >
          {sample.slice(m.start, m.end)}
        </mark>,
      );
      cursor = m.end;
    });
    if (cursor < sample.length) parts.push(sample.slice(cursor));
    return parts;
  }

  return (
    <div className="space-y-5">
      <div className="border-b border-[var(--border-subtle)] pb-4">
        <h1
          className="font-display font-semibold tracking-tight"
          style={{ fontSize: "clamp(1.45rem, 2.2vw, 1.85rem)" }}
        >
          {t.regex.title}
        </h1>
      </div>

      {formMsg && (
        <div
          role="alert"
          className={
            formMsg.kind === "ok"
              ? "rounded-[6px] border border-[var(--status-ok)] bg-[#142419] px-3.5 py-2.5 text-sm text-[var(--status-ok)]"
              : "rounded-[6px] border border-[var(--status-danger)] bg-[#2b1715] px-3.5 py-2.5 text-sm text-[var(--status-danger)]"
          }
        >
          {formMsg.text}
        </div>
      )}

      <div className="grid gap-5 xl:grid-cols-12 items-start">
        <form
          onSubmit={handleSaveRule}
          className="min-w-0 xl:col-span-5 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-4"
        >
          <div className="flex items-center justify-between gap-2">
            <h2 className="font-display text-lg font-semibold">
              {editingId ? t.regex.editTitle(editingId) : t.regex.addTitle}
            </h2>
            {editingId && (
              <Button variant="ghost" size="sm" onClick={resetForm}>
                {t.regex.cancelEdit}
              </Button>
            )}
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <Label htmlFor="rule-id">{t.regex.idLabel}</Label>
              <Input
                id="rule-id"
                className="font-mono-tech"
                placeholder={t.regex.idPlaceholder}
                value={id}
                disabled={Boolean(editingId)}
                onChange={(e) => setId(e.target.value)}
                required
              />
            </div>
            <div>
              <Label htmlFor="rule-label">{t.regex.placeholderLabel}</Label>
              <Input
                id="rule-label"
                className="font-mono-tech"
                placeholder={t.regex.placeholderHint}
                value={label}
                onChange={(e) => setLabel(e.target.value.toUpperCase())}
                required
              />
            </div>
          </div>

          <div>
            <Label htmlFor="rule-pattern">{t.regex.patternLabel}</Label>
            <Input
              id="rule-pattern"
              className="font-mono-tech"
              placeholder={t.regex.patternPlaceholder}
              value={pattern}
              onChange={(e) => {
                setPattern(e.target.value);
                setTestResult(null);
              }}
              required
            />
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <Label htmlFor="rule-severity">{t.regex.severityLabel}</Label>
              <Select
                id="rule-severity"
                value={severity}
                onChange={(e) => setSeverity(e.target.value as Severity)}
              >
                <option value="low">low</option>
                <option value="medium">medium</option>
                <option value="high">high</option>
                <option value="critical">critical</option>
              </Select>
            </div>
            <div>
              <Label htmlFor="rule-action">{t.regex.actionLabel}</Label>
              <Select
                id="rule-action"
                value={action}
                onChange={(e) => setAction(e.target.value as Action)}
              >
                <option value="redact">redact</option>
                <option value="mask">mask</option>
                <option value="block">block</option>
                <option value="warn">warn</option>
              </Select>
            </div>
          </div>

          {action === "redact" && (
            <div>
              <Label htmlFor="rule-replacement">{t.regex.replacementLabel}</Label>
              <Input
                id="rule-replacement"
                className="font-mono-tech"
                placeholder={t.regex.replacementPlaceholder}
                value={replacement}
                onChange={(e) => setReplacement(e.target.value)}
                maxLength={80}
              />
            </div>
          )}

          <div className="flex items-center gap-2">
            <Switch
              id="rule-ci"
              checked={caseInsensitive}
              onCheckedChange={(v) => {
                setCaseInsensitive(v);
                setTestResult(null);
              }}
            />
            <Label htmlFor="rule-ci" className="mb-0 text-sm">
              {t.regex.caseInsensitive}
            </Label>
          </div>

          <div className="rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3.5 space-y-3">
            <Label htmlFor="rule-sample">{t.regex.testerLabel}</Label>
            <Textarea
              id="rule-sample"
              className="font-mono-tech text-xs min-h-24"
              placeholder={t.regex.testerPlaceholder}
              value={sample}
              onChange={(e) => {
                setSample(e.target.value);
                setTestResult(null);
              }}
            />
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Button variant="secondary" size="sm" onClick={handleTestPattern}>
                {t.regex.testBtn}
              </Button>
              {testResult && (
                <span className="font-mono-tech text-xs text-[var(--accent-amber)]">
                  {t.regex.matchCount(testResult.count)}
                </span>
              )}
            </div>
            {testResult && sample.length > 0 && (
              <pre className="rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-2.5 font-mono-tech text-xs whitespace-pre-wrap break-words">
                {renderHighlightedSample()}
              </pre>
            )}
          </div>

          <Button type="submit" variant="primary" className="w-full">
            {editingId ? t.regex.saveEdit : t.regex.saveNew}
          </Button>
        </form>

        <section className="min-w-0 xl:col-span-7 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h2 className="font-display text-lg font-semibold">
              {t.regex.savedListTitle(rules.length)}
            </h2>
          </div>

          {loading && <p className="text-sm text-[var(--ink-muted)]">...</p>}
          {error && (
            <div role="alert" className="text-sm text-[var(--status-danger)]">
              {error}
            </div>
          )}

          {!loading && !error && rules.length === 0 && (
            <div className="rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-6 text-sm text-[var(--ink-muted)]">
              {t.regex.emptyRules}
            </div>
          )}

          {!loading && rules.length > 0 && (
            <div className="space-y-2.5">
              {rules.map((r) => (
                <div
                  key={r.id}
                  className="rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                >
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono-tech text-sm font-semibold text-[var(--ink-primary)]">
                        {r.id}
                      </span>
                      <StatusTag tone={r.action === "block" ? "blocked" : "sanitized"}>
                        {r.action} · {r.action === "redact" && r.replacement ? r.replacement : `<${r.label}_001>`}
                      </StatusTag>
                      <StatusTag tone="neutral">{r.severity}</StatusTag>
                    </div>
                    <p className="font-mono-tech text-xs text-[var(--ink-muted)] break-all">
                      /{r.pattern}/{r.case_insensitive ? "giu" : "gu"}
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <Switch
                      aria-label={r.id}
                      checked={r.enabled}
                      onCheckedChange={(checked) => handleToggle(r.id, checked)}
                    />
                    <Button variant="secondary" size="sm" onClick={() => startEdit(r)}>
                      {t.regex.edit}
                    </Button>
                    <Button variant="danger" size="sm" onClick={() => setDeleteTarget(r.id)}>
                      {t.regex.delete}
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      <Dialog open={Boolean(deleteTarget)} onOpenChange={(open) => !open && setDeleteTarget(null)}>
        <DialogContent>
          <DialogTitle className="font-display text-xl font-semibold">
            {t.regex.deleteTitle}
          </DialogTitle>
          <DialogDescription className="text-sm text-[var(--ink-muted)] mt-2">
            {deleteTarget ? t.regex.deleteDesc(deleteTarget) : ""}
          </DialogDescription>
          <div className="mt-6 flex flex-wrap justify-end gap-2">
            <DialogClose asChild>
              <Button variant="secondary">{t.regex.cancel}</Button>
            </DialogClose>
            <Button variant="danger" onClick={confirmDelete}>
              {t.regex.confirmDelete}
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}

const GROUP_IDS = ["all", "confidential", "internal_project", "restricted", "general"] as const;

export function BlockedWordsSection() {
  const { t } = useI18n();
  const [words, setWords] = React.useState<ConfigData["blocked_words"]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);

  const [value, setValue] = React.useState("");
  const [group, setGroup] = React.useState<(typeof GROUP_IDS)[number]>("confidential");
  const [match, setMatch] = React.useState<"whole_word" | "phrase" | "exact">("whole_word");
  const [action, setAction] = React.useState<Action>("block");
  const [replacement, setReplacement] = React.useState("");
  const [activeGroup, setActiveGroup] = React.useState("all");
  const [msg, setMsg] = React.useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const load = React.useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ config: ConfigData }>("/api/config");
      setWords(res.config.blocked_words);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : t.shell.apiUnreachable);
    } finally {
      setLoading(false);
    }
  }, [t.shell.apiUnreachable]);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function handleAdd(e: React.FormEvent) {
    e.preventDefault();
    setMsg(null);
    try {
      const updated = await apiFetch<ConfigData>("/api/blocked-words", {
        method: "POST",
        body: {
          value,
          group,
          match,
          action,
          ...(action === "redact" && replacement.trim() ? { replacement: replacement.trim() } : {}),
        },
      });
      setWords(updated.blocked_words);
      setValue("");
      setReplacement("");
      setMsg({ kind: "ok", text: t.words.addedMsg });
    } catch (err) {
      setMsg({
        kind: "err",
        text: err instanceof ApiError ? err.message : t.shell.apiUnreachable,
      });
    }
  }

  async function handleRemove(wordValue: string, wordMatch: "whole_word" | "phrase" | "exact") {
    setMsg(null);
    try {
      const updated = await apiFetch<ConfigData>("/api/blocked-words/delete", {
        method: "POST",
        body: { value: wordValue, match: wordMatch },
      });
      setWords(updated.blocked_words);
    } catch (err) {
      setMsg({
        kind: "err",
        text: err instanceof ApiError ? err.message : t.shell.apiUnreachable,
      });
    }
  }

  const visible =
    activeGroup === "all" ? words : words.filter((w) => (w.group || "general") === activeGroup);

  return (
    <div className="space-y-5">
      <div className="border-b border-[var(--border-subtle)] pb-4">
        <h1
          className="font-display font-semibold tracking-tight"
          style={{ fontSize: "clamp(1.45rem, 2.2vw, 1.85rem)" }}
        >
          {t.words.title}
        </h1>
      </div>

      {msg && (
        <div
          role="alert"
          className={
            msg.kind === "ok"
              ? "rounded-[6px] border border-[var(--status-ok)] bg-[#142419] px-3.5 py-2.5 text-sm text-[var(--status-ok)]"
              : "rounded-[6px] border border-[var(--status-danger)] bg-[#2b1715] px-3.5 py-2.5 text-sm text-[var(--status-danger)]"
          }
        >
          {msg.text}
        </div>
      )}

      <form
        onSubmit={handleAdd}
        className="rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-3.5"
      >
        <div className="grid gap-3.5 md:grid-cols-12 items-end">
          <div className="min-w-0 md:col-span-4">
            <Label htmlFor="bw-value">{t.words.wordLabel}</Label>
            <Input
              id="bw-value"
              placeholder={t.words.wordPlaceholder}
              value={value}
              onChange={(e) => setValue(e.target.value)}
              required
            />
          </div>
          <div className="min-w-0 md:col-span-3">
            <Label htmlFor="bw-group">{t.words.groupLabel}</Label>
            <Select
              id="bw-group"
              value={group}
              onChange={(e) => setGroup(e.target.value as (typeof GROUP_IDS)[number])}
            >
              {GROUP_IDS.filter((g) => g !== "all").map((g) => (
                <option key={g} value={g}>
                  {t.words.groups[g]}
                </option>
              ))}
            </Select>
          </div>
          <div className="min-w-0 md:col-span-2">
            <Label htmlFor="bw-match">{t.words.matchLabel}</Label>
            <Select
              id="bw-match"
              value={match}
              onChange={(e) => setMatch(e.target.value as "whole_word" | "phrase" | "exact")}
            >
              <option value="whole_word">whole_word</option>
              <option value="phrase">phrase</option>
              <option value="exact">exact</option>
            </Select>
          </div>
          <div className="min-w-0 md:col-span-3 flex gap-2 items-end">
            <div className="min-w-0 flex-1">
              <Label htmlFor="bw-action">{t.words.actionLabel}</Label>
              <Select
                id="bw-action"
                value={action}
                onChange={(e) => setAction(e.target.value as Action)}
              >
                <option value="block">block</option>
                <option value="redact">redact</option>
                <option value="mask">mask</option>
                <option value="warn">warn</option>
              </Select>
            </div>
            <Button type="submit" variant="primary">
              {t.words.addBtn}
            </Button>
          </div>
        </div>

        {action === "redact" && (
          <div className="max-w-md">
            <Label htmlFor="bw-replacement">{t.words.replacementLabel}</Label>
            <Input
              id="bw-replacement"
              className="font-mono-tech"
              placeholder={t.words.replacementPlaceholder}
              value={replacement}
              onChange={(e) => setReplacement(e.target.value)}
              maxLength={80}
            />
          </div>
        )}
      </form>

      <section className="rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 space-y-4">
        <Tabs value={activeGroup} onValueChange={setActiveGroup}>
          <TabsList>
            {GROUP_IDS.map((g) => (
              <TabsTrigger key={g} value={g}>
                {t.words.groups[g]}
              </TabsTrigger>
            ))}
          </TabsList>
        </Tabs>

        {loading && <p className="text-sm text-[var(--ink-muted)]">...</p>}
        {error && (
          <div role="alert" className="text-sm text-[var(--status-danger)]">
            {error}
          </div>
        )}

        {!loading && !error && visible.length === 0 && (
          <div className="rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-6 text-sm text-[var(--ink-muted)]">
            {t.words.emptyWords}
          </div>
        )}

        {!loading && visible.length > 0 && (
          <div className="overflow-x-auto rounded-[6px] border border-[var(--border-subtle)]">
            <table className="w-full text-left text-sm border-collapse">
              <thead className="bg-[var(--bg-canvas)] text-[var(--ink-muted)]">
                <tr>
                  <th className="px-3.5 py-2.5 font-medium">{t.words.colWord}</th>
                  <th className="px-3.5 py-2.5 font-medium">{t.words.colGroup}</th>
                  <th className="px-3.5 py-2.5 font-medium">{t.words.colMatch}</th>
                  <th className="px-3.5 py-2.5 font-medium">{t.words.colAction}</th>
                  <th className="px-3.5 py-2.5 font-medium text-right">
                    <span className="sr-only">{t.regex.delete}</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {visible.map((w) => {
                  const grpKey = (w.group || "general") as keyof typeof t.words.groups;
                  return (
                    <tr key={`${w.match}-${w.value}`} className="border-t border-[var(--border-subtle)]">
                      <td className="px-3.5 py-2.5 font-mono-tech">{w.value}</td>
                      <td className="px-3.5 py-2.5 text-xs text-[var(--ink-muted)]">
                        {t.words.groups[grpKey] ?? w.group}
                      </td>
                      <td className="px-3.5 py-2.5 font-mono-tech text-xs">{w.match}</td>
                      <td className="px-3.5 py-2.5">
                        <StatusTag tone={w.action === "block" ? "blocked" : "sanitized"}>
                          {w.action}
                          {w.action === "redact" && w.replacement ? ` · ${w.replacement}` : ""}
                        </StatusTag>
                      </td>
                      <td className="px-3.5 py-2 text-right">
                        <Button variant="danger" size="sm" onClick={() => handleRemove(w.value, w.match)}>
                          {t.regex.delete}
                        </Button>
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

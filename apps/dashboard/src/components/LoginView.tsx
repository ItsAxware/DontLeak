import { Eye, EyeOff } from "lucide-react";
import * as React from "react";
import { APP_VERSION, ApiError, apiFetch, setCsrfToken } from "../lib/api.js";
import { LangToggle, useI18n } from "../lib/i18n.js";
import { Button, Input, Label } from "./ui/primitives.js";

interface LoginViewProps {
  setupRequired: boolean;
  onAuthenticated: () => void;
}

export function LoginView({ setupRequired, onAuthenticated }: LoginViewProps) {
  const { t } = useI18n();
  const [bootstrapCode, setBootstrapCode] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [confirmPassword, setConfirmPassword] = React.useState("");
  const [showPassword, setShowPassword] = React.useState(false);
  const [submitting, setSubmitting] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    if (setupRequired) {
      if (!bootstrapCode.trim()) {
        setError(t.login.errInitCode);
        return;
      }
      if (password.length < 8) {
        setError(t.login.errMinLen);
        return;
      }
      if (password !== confirmPassword) {
        setError(t.login.errMismatch);
        return;
      }
    } else if (!password) {
      setError(t.login.errEmptyPwd);
      return;
    }

    setSubmitting(true);
    try {
      const endpoint = setupRequired ? "/api/auth/setup" : "/api/auth/login";
      const payload = setupRequired
        ? { bootstrapCode: bootstrapCode.trim(), password }
        : { password };
      const res = await apiFetch<{ ok: boolean; csrf: string }>(endpoint, {
        method: "POST",
        body: payload,
      });
      setCsrfToken(res.csrf);
      onAuthenticated();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t.shell.apiUnreachable);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-dvh flex flex-col bg-[var(--bg-canvas)] text-[var(--ink-primary)]">
      <a href="#login-main" className="skip-link">
        {t.skipToLogin}
      </a>

      <header className="border-b border-[var(--border-subtle)] px-4 py-3 sm:px-8">
        <div className="mx-auto flex max-w-4xl items-center justify-between gap-4">
          <div className="flex items-baseline gap-3">
            <span className="font-display text-2xl font-semibold tracking-tight">Don&apos;t Leak</span>
            <span className="hidden sm:inline font-mono-tech text-xs text-[var(--ink-muted)]">
              {t.localBadge}
            </span>
          </div>
          <LangToggle />
        </div>
      </header>

      <main id="login-main" className="flex flex-1 items-center px-4 py-10 sm:px-8">
        <div className="mx-auto grid w-full max-w-4xl gap-8 md:grid-cols-12 md:gap-12 items-center">
          <section className="min-w-0 md:col-span-6 space-y-5">
            <h1
              className="font-display font-semibold tracking-tight text-[var(--ink-primary)]"
              style={{ fontSize: "clamp(1.65rem, 3vw, 2.35rem)", lineHeight: 1.18 }}
            >
              {setupRequired ? t.login.setupHeading : t.login.loginHeading}
            </h1>
            <p className="text-sm sm:text-base text-[var(--ink-muted)] leading-relaxed">
              {t.login.lead}
            </p>

            <div className="rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-3 space-y-1.5">
              <p className="text-xs text-[var(--ink-muted)]">{t.login.cliLabel}</p>
              <pre className="font-mono-tech text-xs sm:text-sm text-[var(--ink-primary)] overflow-x-auto">
                dont-leak-dashboard set-password
              </pre>
            </div>
          </section>

          <section
            aria-labelledby="auth-form-heading"
            className="min-w-0 md:col-span-6 rounded-[8px] border border-[var(--border-control)] bg-[var(--bg-surface)] p-5 sm:p-7"
          >
            <h2 id="auth-form-heading" className="font-display text-xl font-semibold">
              {setupRequired ? t.login.setupCardTitle : t.login.loginCardTitle}
            </h2>
            <p className="text-sm text-[var(--ink-muted)] mt-1 mb-5">
              {setupRequired ? t.login.setupCardHint : t.login.loginCardHint}
            </p>

            {error && (
              <div
                role="alert"
                className="mb-4 rounded-[6px] border border-[var(--status-danger)] bg-[#2b1715] px-3.5 py-2.5 text-sm text-[var(--status-danger)]"
              >
                {error}
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4" noValidate>
              {setupRequired && (
                <div>
                  <Label htmlFor="bootstrap-code">{t.login.initCodeLabel}</Label>
                  <Input
                    id="bootstrap-code"
                    name="bootstrapCode"
                    type="text"
                    autoComplete="off"
                    spellCheck={false}
                    className="font-mono-tech"
                    placeholder={t.login.initCodePlaceholder}
                    value={bootstrapCode}
                    onChange={(e) => setBootstrapCode(e.target.value)}
                    required
                  />
                </div>
              )}

              <div>
                <Label htmlFor="admin-password">
                  {setupRequired ? t.login.newPasswordLabel : t.login.passwordLabel}
                </Label>
                <div className="flex gap-2">
                  <Input
                    id="admin-password"
                    name="password"
                    type={showPassword ? "text" : "password"}
                    autoComplete={setupRequired ? "new-password" : "current-password"}
                    placeholder={
                      setupRequired ? t.login.passwordMinPlaceholder : t.login.passwordPlaceholder
                    }
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    required
                  />
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? t.login.hidePassword : t.login.showPassword}
                    aria-pressed={showPassword}
                    className="shrink-0 px-3"
                  >
                    {showPassword ? (
                      <EyeOff aria-hidden="true" className="h-4 w-4" strokeWidth={1.75} />
                    ) : (
                      <Eye aria-hidden="true" className="h-4 w-4" strokeWidth={1.75} />
                    )}
                  </Button>
                </div>
              </div>

              {setupRequired && (
                <div>
                  <Label htmlFor="confirm-password">{t.login.confirmPasswordLabel}</Label>
                  <Input
                    id="confirm-password"
                    name="confirmPassword"
                    type={showPassword ? "text" : "password"}
                    autoComplete="new-password"
                    placeholder={t.login.confirmPlaceholder}
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    required
                  />
                </div>
              )}

              <div className="pt-1">
                <Button type="submit" variant="primary" className="w-full" disabled={submitting}>
                  {submitting
                    ? t.login.verifying
                    : setupRequired
                      ? t.login.saveAndSignIn
                      : t.login.signIn}
                </Button>
              </div>
            </form>
          </section>
        </div>
      </main>

      <footer className="border-t border-[var(--border-subtle)] px-4 py-3.5 text-xs text-[var(--ink-muted)] sm:px-8">
        <div className="mx-auto flex max-w-4xl flex-wrap justify-between gap-2">
          <span>Don&apos;t Leak v{APP_VERSION}</span>
          <span>{t.shell.footerNote}</span>
        </div>
      </footer>
    </div>
  );
}

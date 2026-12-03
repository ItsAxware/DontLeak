import * as DialogPrimitive from "@radix-ui/react-dialog";
import {
  Activity,
  Ban,
  Blocks,
  History,
  LogOut,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  Regex,
  ScanText,
  SlidersHorizontal,
  X,
  type LucideIcon,
} from "lucide-react";
import * as React from "react";
import { AuditSection, McpAndAccountSection } from "./components/AuditAndSettings.js";
import { LoginView } from "./components/LoginView.js";
import { OverviewSection, PlaygroundSection } from "./components/OverviewAndPlayground.js";
import { BlockedWordsSection, CustomRegexSection, PolicySection } from "./components/RulesAndWords.js";
import { Button } from "./components/ui/primitives.js";
import { APP_VERSION, ApiError, apiFetch, setCsrfToken, type Category, type StatusData } from "./lib/api.js";
import { LangToggle, useI18n } from "./lib/i18n.js";
import { cn } from "./lib/utils.js";

type NavId = "overview" | "playground" | "audit" | "policy" | "regex" | "words" | "mcp";

const POLICY_LABELS: Array<{ key: Category; short: string }> = [
  { key: "pii", short: "PII" },
  { key: "secret", short: "Secret" },
  { key: "custom_regex", short: "Regex" },
  { key: "blocked_words", short: "Words" },
];

export function App() {
  const { t } = useI18n();
  const [authState, setAuthState] = React.useState<{
    checking: boolean;
    authenticated: boolean;
    setupRequired: boolean;
    error: string | null;
  }>({ checking: true, authenticated: false, setupRequired: false, error: null });

  const [activeNav, setActiveNav] = React.useState<NavId>("overview");
  const [railCollapsed, setRailCollapsed] = React.useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = React.useState(false);
  const [status, setStatus] = React.useState<StatusData | null>(null);

  const navGroups: Array<{
    heading: string;
    items: Array<{ id: NavId; label: string; Icon: LucideIcon }>;
  }> = [
    {
      heading: t.navGroups.monitor,
      items: [
        { id: "overview", label: t.nav.overview, Icon: Activity },
        { id: "playground", label: t.nav.playground, Icon: ScanText },
        { id: "audit", label: t.nav.audit, Icon: History },
      ],
    },
    {
      heading: t.navGroups.configure,
      items: [
        { id: "policy", label: t.nav.policy, Icon: SlidersHorizontal },
        { id: "regex", label: t.nav.regex, Icon: Regex },
        { id: "words", label: t.nav.words, Icon: Ban },
        { id: "mcp", label: t.nav.mcp, Icon: Blocks },
      ],
    },
  ];

  const unreachableTextRef = React.useRef<string>(t.shell.apiUnreachable);
  unreachableTextRef.current = t.shell.apiUnreachable;

  const checkSession = React.useCallback(async () => {
    setAuthState((prev) => ({ ...prev, checking: true, error: null }));
    try {
      const res = await apiFetch<{ authenticated: boolean; setupRequired: boolean; csrf?: string }>(
        "/api/auth/session",
      );
      if (res.csrf) setCsrfToken(res.csrf);
      setAuthState({
        checking: false,
        authenticated: res.authenticated,
        setupRequired: res.setupRequired,
        error: null,
      });
    } catch (e) {
      setAuthState({
        checking: false,
        authenticated: false,
        setupRequired: false,
        error: e instanceof ApiError ? e.message : unreachableTextRef.current,
      });
    }
  }, []);

  const loadStatus = React.useCallback(async () => {
    try {
      setStatus(await apiFetch<StatusData>("/api/status"));
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        setAuthState({ checking: false, authenticated: false, setupRequired: false, error: null });
      }
    }
  }, []);

  React.useEffect(() => {
    void checkSession();
  }, [checkSession]);

  React.useEffect(() => {
    if (authState.authenticated) {
      void loadStatus();
    }
  }, [authState.authenticated, loadStatus]);

  async function handleLogout() {
    try {
      await apiFetch("/api/auth/logout", { method: "POST", body: {} });
    } catch {
      /* session already cleared */
    }
    setCsrfToken("");
    setStatus(null);
    void checkSession();
  }

  if (authState.checking) {
    return (
      <div
        className="min-h-dvh flex items-center justify-center bg-[var(--bg-canvas)] p-6 text-sm text-[var(--ink-muted)]"
        role="status"
      >
        {t.shell.checkingSession}
      </div>
    );
  }

  if (authState.error) {
    return (
      <div className="min-h-dvh flex items-center justify-center bg-[var(--bg-canvas)] p-6">
        <div
          role="alert"
          className="max-w-md rounded-[8px] border border-[var(--status-danger)] bg-[var(--bg-surface)] p-6 space-y-4"
        >
          <h1 className="font-display text-xl font-semibold text-[var(--status-danger)]">
            {t.shell.apiUnreachable}
          </h1>
          <p className="text-sm text-[var(--ink-muted)]">{authState.error}</p>
          <Button variant="primary" onClick={checkSession}>
            {t.shell.retry}
          </Button>
        </div>
      </div>
    );
  }

  if (!authState.authenticated) {
    return (
      <LoginView
        setupRequired={authState.setupRequired}
        onAuthenticated={() => {
          setAuthState({ checking: false, authenticated: true, setupRequired: false, error: null });
        }}
      />
    );
  }

  function renderNavList(compact: boolean, onPicked?: () => void) {
    return (
      <div className="space-y-5">
        {navGroups.map((group) => (
          <div key={group.heading} className="space-y-1">
            {!compact && (
              <p className="px-3 pb-1 text-xs font-medium text-[var(--ink-muted)]">
                {group.heading}
              </p>
            )}
            <ul className="space-y-1">
              {group.items.map(({ id, label, Icon }) => {
                const isActive = activeNav === id;
                return (
                  <li key={id}>
                    <button
                      type="button"
                      aria-current={isActive ? "page" : undefined}
                      aria-label={compact ? label : undefined}
                      title={compact ? label : undefined}
                      onClick={() => {
                        setActiveNav(id);
                        onPicked?.();
                      }}
                      className={cn(
                        "flex min-h-11 w-full items-center gap-3 rounded-[6px] px-3 py-2 text-left text-sm transition-colors",
                        isActive
                          ? "border-l-[3px] border-l-[var(--accent-amber)] bg-[var(--bg-elevated)] font-semibold text-[var(--ink-primary)]"
                          : "border-l-[3px] border-l-transparent text-[var(--ink-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--ink-primary)]",
                        compact && "justify-center px-2",
                      )}
                    >
                      <Icon
                        aria-hidden="true"
                        strokeWidth={1.75}
                        className={cn(
                          "h-4 w-4 shrink-0",
                          isActive ? "text-[var(--accent-amber)]" : "text-[var(--ink-muted)]",
                        )}
                      />
                      {!compact && <span className="truncate">{label}</span>}
                    </button>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </div>
    );
  }

  return (
    <div className="min-h-dvh flex flex-col lg:flex-row bg-[var(--bg-canvas)] text-[var(--ink-primary)]">
      <a href="#main-content" className="skip-link">
        {t.skipToMain}
      </a>

      {/* Desktop sidebar rail */}
      <aside
        aria-label="Sidebar"
        className={cn(
          "hidden lg:flex lg:flex-col lg:shrink-0 border-r border-[var(--border-subtle)] bg-[var(--bg-surface)] transition-[width] duration-150",
          railCollapsed ? "lg:w-16" : "lg:w-60",
        )}
      >
        <div
          className={cn(
            "flex min-h-14 items-center justify-between gap-2 border-b border-[var(--border-subtle)] px-4",
            railCollapsed && "justify-center px-2",
          )}
        >
          {!railCollapsed && (
            <span className="font-display text-xl font-semibold tracking-tight">Don&apos;t Leak</span>
          )}
          <Button
            variant="ghost"
            size="sm"
            className="px-2.5"
            aria-expanded={!railCollapsed}
            aria-label={railCollapsed ? t.shell.expandSidebar : t.shell.collapseSidebar}
            onClick={() => setRailCollapsed((v) => !v)}
          >
            {railCollapsed ? (
              <PanelLeftOpen aria-hidden="true" className="h-4 w-4" strokeWidth={1.75} />
            ) : (
              <PanelLeftClose aria-hidden="true" className="h-4 w-4" strokeWidth={1.75} />
            )}
          </Button>
        </div>

        <nav aria-label="Main navigation" className="flex-1 p-2.5 overflow-y-auto">
          {renderNavList(railCollapsed)}
        </nav>

        <div className="border-t border-[var(--border-subtle)] p-2.5">
          <Button
            variant="ghost"
            size="sm"
            className={cn("w-full justify-start gap-3 px-3 text-[var(--ink-muted)] hover:text-[var(--ink-primary)]", railCollapsed && "justify-center px-2")}
            aria-label={t.shell.signOut}
            title={railCollapsed ? t.shell.signOut : undefined}
            onClick={handleLogout}
          >
            <LogOut aria-hidden="true" className="h-4 w-4 shrink-0" strokeWidth={1.75} />
            {!railCollapsed && <span>{t.shell.signOut}</span>}
          </Button>
        </div>
      </aside>

      <div className="flex flex-1 flex-col min-w-0">
        {/* Top bar: mobile Menu sheet trigger + concise policy strip + language toggle */}
        <header className="min-h-14 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-2 sm:px-6 flex items-center">
          <div className="w-full flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3 lg:hidden">
              <DialogPrimitive.Root open={mobileMenuOpen} onOpenChange={setMobileMenuOpen}>
                <DialogPrimitive.Trigger asChild>
                  <Button
                    variant="secondary"
                    size="sm"
                    aria-expanded={mobileMenuOpen}
                    aria-controls="mobile-nav-sheet"
                  >
                    <Menu aria-hidden="true" className="h-4 w-4" strokeWidth={1.75} />
                    <span>{t.shell.menu}</span>
                  </Button>
                </DialogPrimitive.Trigger>
                <DialogPrimitive.Portal>
                  <DialogPrimitive.Overlay className="fixed inset-0 z-40 bg-black/75 lg:hidden" />
                  <DialogPrimitive.Content
                    id="mobile-nav-sheet"
                    className="fixed inset-y-0 left-0 z-50 flex w-72 max-w-[85vw] flex-col border-r border-[var(--border-control)] bg-[var(--bg-elevated)] p-4 shadow-2xl lg:hidden"
                  >
                    <div className="flex items-center justify-between border-b border-[var(--border-subtle)] pb-3 mb-4">
                      <DialogPrimitive.Title className="font-display text-xl font-semibold">
                        Don&apos;t Leak
                      </DialogPrimitive.Title>
                      <DialogPrimitive.Close asChild>
                        <Button variant="ghost" size="sm" aria-label={t.shell.close} className="px-2.5">
                          <X aria-hidden="true" className="h-4 w-4" strokeWidth={1.75} />
                        </Button>
                      </DialogPrimitive.Close>
                    </div>
                    <DialogPrimitive.Description className="sr-only">
                      {t.pageTitle}
                    </DialogPrimitive.Description>
                    <nav aria-label="Mobile navigation" className="flex-1 overflow-y-auto">
                      {renderNavList(false, () => setMobileMenuOpen(false))}
                    </nav>
                    <div className="border-t border-[var(--border-subtle)] pt-3 mt-3">
                      <Button variant="secondary" className="w-full" onClick={handleLogout}>
                        <LogOut aria-hidden="true" className="h-4 w-4" strokeWidth={1.75} />
                        <span>{t.shell.signOut}</span>
                      </Button>
                    </div>
                  </DialogPrimitive.Content>
                </DialogPrimitive.Portal>
              </DialogPrimitive.Root>

              <span className="font-display text-lg font-semibold">Don&apos;t Leak</span>
            </div>

            <div className="hidden sm:flex flex-wrap items-center gap-2 text-xs font-mono-tech text-[var(--ink-muted)]">
              <span>{t.shell.activePolicy}:</span>
              {POLICY_LABELS.map(({ key, short }) => {
                const enabled = status?.policy.enabled[key] ?? true;
                const act = status?.policy.actions[key] ?? "redact";
                return (
                  <span
                    key={key}
                    className="rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2 py-0.5"
                  >
                    {short}:{" "}
                    <strong className={enabled ? "text-[var(--accent-amber)]" : "text-[var(--ink-muted)]"}>
                      {enabled ? act : t.shell.off}
                    </strong>
                  </span>
                );
              })}
            </div>

            <div className="ml-auto flex items-center gap-3">
              <span className="hidden md:inline font-mono-tech text-xs text-[var(--ink-muted)]">
                v{status?.version ?? APP_VERSION}
              </span>
              <LangToggle />
            </div>
          </div>
        </header>

        <main id="main-content" className="flex-1 px-4 py-6 sm:px-6 lg:px-8 max-w-6xl w-full">
          {activeNav === "overview" && (
            <OverviewSection onNavigate={(tab) => setActiveNav(tab as NavId)} />
          )}
          {activeNav === "playground" && <PlaygroundSection />}
          {activeNav === "audit" && <AuditSection />}
          {activeNav === "policy" && <PolicySection status={status} onPolicyChanged={loadStatus} />}
          {activeNav === "regex" && <CustomRegexSection />}
          {activeNav === "words" && <BlockedWordsSection />}
          {activeNav === "mcp" && (
            <McpAndAccountSection status={status} onConfigRestored={loadStatus} />
          )}
        </main>

        <footer className="border-t border-[var(--border-subtle)] px-4 py-3 text-xs text-[var(--ink-muted)] sm:px-6 lg:px-8">
          <div className="max-w-6xl flex flex-wrap justify-between gap-2">
            <span>{t.shell.footerNote}</span>
            <span className="font-mono-tech">{t.localBadge}</span>
          </div>
        </footer>
      </div>
    </div>
  );
}

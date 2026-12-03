import * as React from "react";

export type Lang = "id" | "en";

const STORAGE_KEY = "dl_lang";

export const copy = {
  id: {
    pageTitle: "Don't Leak: Panel Sanitasi Lokal",
    skipToMain: "Langsung ke konten utama",
    skipToLogin: "Langsung ke form login",
    localBadge: "127.0.0.1 · Lokal",
    navGroups: {
      monitor: "Pantau",
      configure: "Aturan & Sistem",
    },
    nav: {
      overview: "Ringkasan",
      playground: "Playground",
      audit: "Riwayat Audit",
      policy: "Policy & Detektor",
      regex: "Custom Regex",
      words: "Blocked Words",
      mcp: "MCP & Akun",
    },
    shell: {
      collapseSidebar: "Kecilkan sidebar",
      expandSidebar: "Lebarkan sidebar",
      menu: "Menu",
      close: "Tutup",
      signOut: "Keluar",
      checkingSession: "Memeriksa sesi...",
      apiUnreachable: "Server lokal tidak merespons",
      retry: "Coba lagi",
      activePolicy: "Policy",
      off: "mati",
      footerNote: "Berjalan lokal di perangkat ini. Teks mentah tidak pernah dicatat ke audit log.",
    },
    login: {
      setupHeading: "Buat password admin untuk mulai menggunakan Don't Leak.",
      loginHeading: "Filter PII dan kredensial sebelum data masuk ke AI Agent.",
      lead: "Semua deteksi, aturan YAML, dan riwayat SQLite diproses lokal di perangkat Anda.",
      cliLabel: "Atau atur password lewat terminal",
      setupCardTitle: "Setup Password Admin",
      setupCardHint: "Masukkan kode inisialisasi yang tampil di terminal server.",
      loginCardTitle: "Masuk",
      loginCardHint: "Masukkan password admin untuk membuka pengaturan.",
      initCodeLabel: "Kode inisialisasi terminal",
      initCodePlaceholder: "Kode 24 karakter dari terminal",
      newPasswordLabel: "Password admin baru",
      passwordLabel: "Password",
      passwordMinPlaceholder: "Minimal 8 karakter",
      passwordPlaceholder: "Password admin",
      confirmPasswordLabel: "Ulangi password",
      confirmPlaceholder: "Ketik ulang password",
      showPassword: "Lihat password",
      hidePassword: "Sembunyikan password",
      verifying: "Memproses...",
      saveAndSignIn: "Simpan & Masuk",
      signIn: "Masuk",
      errInitCode: "Kode inisialisasi dari terminal wajib diisi.",
      errMinLen: "Password minimal 8 karakter.",
      errMismatch: "Konfirmasi password tidak cocok.",
      errEmptyPwd: "Masukkan password admin.",
    },
    overview: {
      title: "Ringkasan",
      refresh: "Muat ulang",
      openPlayground: "Coba Playground",
      loading: "Memuat ringkasan...",
      totalScans: "Total dipindai",
      totalFindings: "Temuan sensitif",
      clean: "Bersih",
      sanitized: "Disamarkan",
      blocked: "Diblokir",
      error: "Error",
      chartTitle: "Pemindaian 24 jam terakhir",
      emptyTitle: "Belum ada aktivitas pemindaian",
      emptyHint: "Uji teks di Playground atau panggil tool MCP dari AI client untuk melihat trafik di sini.",
      tryNow: "Uji di Playground",
      labelsTitle: "Label terdeteksi",
      labelsEmpty: "Belum ada temuan tercatat.",
    },
    playground: {
      title: "Playground",
      modeSanitize: "Sanitasi",
      modeScan: "Scan saja",
      loadSample: "Muat contoh uji",
      inputLabel: "Teks input",
      inputPlaceholder: "Tempel prompt, isi .env, atau potongan log yang ingin diuji...",
      runSanitize: "Jalankan Sanitasi",
      runScan: "Pindai Teks",
      running: "Memproses...",
      clear: "Kosongkan",
      outputTitle: "Hasil",
      copy: "Salin",
      copied: "Tersalin",
      emptyResult: "Hasil sanitasi dan daftar posisi temuan akan tampil di sini.",
      blockedBanner: "Konten diblokir oleh policy aktif. Teks keluaran dikosongkan agar tidak bocor.",
      safeOutputLabel: "Teks hasil sanitasi",
      findingsCount: (n: number) => `Temuan (${n})`,
      noFindings: "Tidak ada data sensitif yang terdeteksi.",
      colLabel: "Label",
      colRule: "Aturan",
      colSpan: "Posisi",
      colAction: "Aksi",
      sampleHeader: "[CONTOH SINTETIS]",
    },
    policy: {
      title: "Policy & Detektor",
      save: "Simpan Perubahan",
      saving: "Menyimpan...",
      savedMsg: "Policy disimpan dan langsung aktif di MCP Server.",
      loading: "Memuat policy...",
      failModeLabel: "Mode saat gagal",
      failClosed: "Fail-closed (tolak teks saat validasi gagal)",
      failOpen: "Fail-open (lewatkan teks asli saat error)",
      maxBytesLabel: "Batas ukuran input (byte)",
      builtinTitle: "Detektor bawaan",
      piiTab: (n: number) => `PII (${n})`,
      secretTab: (n: number) => `Secret (${n})`,
      categories: {
        pii: {
          title: "PII (Data Pribadi)",
          desc: "Email, nomor HP Indonesia, NIK, NPWP, kartu pembayaran (Luhn), IPv4, dan SSN AS.",
        },
        secret: {
          title: "Secret & API Key",
          desc: "AWS, GitHub, GitLab, Slack, Stripe, OpenAI/Anthropic, Google, JWT, Private Key, Bearer, dan DB URL.",
        },
        custom_regex: {
          title: "Custom Regex",
          desc: "Pola kustom Anda yang dijalankan dengan engine RE2 (aman dari ReDoS).",
        },
        blocked_words: {
          title: "Blocked Words",
          desc: "Kata atau frasa internal yang dilarang lewat.",
        },
      },
    },
    regex: {
      title: "Custom Regex",
      addTitle: "Tambah aturan baru",
      editTitle: (id: string) => `Edit: ${id}`,
      cancelEdit: "Batal",
      idLabel: "ID aturan",
      idPlaceholder: "contoh: id-karyawan",
      placeholderLabel: "Label token",
      placeholderHint: "contoh: EMP_ID",
      patternLabel: "Pola RE2",
      patternPlaceholder: "contoh: \\bEMP-[0-9]{6}\\b",
      severityLabel: "Level",
      actionLabel: "Aksi",
      caseInsensitive: "Abaikan huruf besar/kecil",
      testerLabel: "Uji pola pada sampel teks",
      testerPlaceholder: "Ketik contoh kalimat untuk mengecek hasil tangkapan pola...",
      testBtn: "Tes Pola",
      matchCount: (n: number) => `${n} cocok`,
      saveNew: "Simpan Aturan",
      saveEdit: "Perbarui Aturan",
      savedListTitle: (n: number) => `Aturan aktif & tersimpan (${n})`,
      emptyRules: "Belum ada custom regex. Tambahkan pola khusus seperti ID karyawan atau kode proyek di panel kiri.",
      edit: "Edit",
      delete: "Hapus",
      savedMsg: "Aturan custom regex disimpan.",
      needPattern: "Isi pola RE2 terlebih dahulu.",
      deleteTitle: "Hapus aturan ini?",
      deleteDesc: (id: string) => `Aturan "${id}" akan dihapus dari config.yaml.`,
      cancel: "Batal",
      confirmDelete: "Hapus",
    },
    words: {
      title: "Blocked Words",
      wordLabel: "Kata atau frasa",
      wordPlaceholder: "contoh: project garuda",
      groupLabel: "Kelompok",
      matchLabel: "Mode cocok",
      actionLabel: "Aksi",
      addBtn: "Tambah",
      addedMsg: "Kata/frasa ditambahkan.",
      emptyWords: "Belum ada kata di kelompok ini.",
      colWord: "Kata / Frasa",
      colGroup: "Kelompok",
      colMatch: "Mode",
      colAction: "Aksi",
      groups: {
        all: "Semua",
        confidential: "Rahasia",
        internal_project: "Proyek Internal",
        restricted: "Terbatas",
        general: "Umum",
      },
    },
    audit: {
      title: "Riwayat Audit",
      refresh: "Muat ulang",
      all: "Semua",
      empty: "Belum ada catatan audit pada filter ini.",
      noFindings: "Tanpa temuan",
      findingsCount: (n: number) => `${n} temuan`,
      colStatus: "Status",
      colSummary: "Ringkasan label",
      colSource: "Sumber",
      colTime: "Waktu",
    },
    mcp: {
      title: "MCP & Akun",
      snippetTitle: "Konfigurasi MCP Client",
      snippetHint: "Tempel ke pengaturan MCP di Claude Desktop, Cursor, atau Antigravity.",
      copyJson: "Salin JSON",
      copiedJson: "Tersalin",
      configFileLabel: "Lokasi config aktif",
      toolsTitle: "Daftar MCP Tools",
      colTool: "Tool",
      colAccess: "Mode",
      colDesc: "Fungsi",
      defaultAccess: "Default",
      pwdTitle: "Ubah Password Admin",
      currPwd: "Password saat ini",
      newPwd: "Password baru",
      confPwd: "Ulangi password baru",
      savePwd: "Perbarui Password",
      pwdUpdated: "Password berhasil diperbarui.",
      backupTitle: "Backup & Rollback Konfigurasi",
      backupHint: "Simpan snapshot aturan/policy atau pulihkan ke versi sebelumnya.",
      createSnap: "Buat Snapshot",
      exportYaml: "Unduh YAML",
      snapCreated: "Snapshot konfigurasi disimpan.",
      restoredMsg: "Konfigurasi dipulihkan. Versi sebelumnya tetap tersimpan otomatis.",
      emptySnaps: "Belum ada snapshot tersimpan.",
      restoreBtn: "Pulihkan",
      importSummary: "Pulihkan dari teks YAML",
      importLabel: "Tempel isi config.yaml",
      importPlaceholder: "policy:\n  failMode: closed\nrules: []\nblocked_words: []",
      importBtn: "Validasi & Pulihkan YAML",
      tools: [
        ["sanitize_content", "Default", "Menyamarkan data sensitif atau menolak jika terblokir."],
        ["scan_content", "Default", "Mendeteksi posisi temuan tanpa mengubah teks."],
        ["redact_content", "Default", "Alias untuk sanitize_content."],
        ["list_detection_rules", "Default", "Melihat daftar ID custom rule dan jumlah kata terblokir."],
        ["list_policies", "Default", "Melihat policy aktif."],
        ["test_regex_rule", "Default", "Menguji pola RE2 pada teks sampel."],
        ["get_server_status", "Default", "Melihat status server dan lokasi config."],
        ["manage_detection_rules", "--allow-admin", "Menambah, mengubah, atau menghapus custom regex."],
        ["manage_blocked_words", "--allow-admin", "Menambah atau menghapus kata terblokir."],
      ] as const,
    },
  },
  en: {
    pageTitle: "Don't Leak: Local Sanitization Console",
    skipToMain: "Skip to main content",
    skipToLogin: "Skip to sign-in form",
    localBadge: "127.0.0.1 · Local",
    navGroups: {
      monitor: "Monitor",
      configure: "Rules & System",
    },
    nav: {
      overview: "Overview",
      playground: "Playground",
      audit: "Audit Log",
      policy: "Policies & Detectors",
      regex: "Custom Regex",
      words: "Blocked Words",
      mcp: "MCP & Account",
    },
    shell: {
      collapseSidebar: "Collapse sidebar",
      expandSidebar: "Expand sidebar",
      menu: "Menu",
      close: "Close",
      signOut: "Sign out",
      checkingSession: "Checking session...",
      apiUnreachable: "Local server is not responding",
      retry: "Retry",
      activePolicy: "Policy",
      off: "off",
      footerNote: "Runs locally on this machine. Raw text is never written to the audit log.",
    },
    login: {
      setupHeading: "Set an admin password to unlock Don't Leak.",
      loginHeading: "Strip PII and secrets before text reaches your AI Agent.",
      lead: "All detection, YAML rules, and SQLite audit counts stay on your machine.",
      cliLabel: "Or set a password from your terminal",
      setupCardTitle: "Admin Password Setup",
      setupCardHint: "Enter the one-time bootstrap code printed in the server terminal.",
      loginCardTitle: "Sign in",
      loginCardHint: "Enter your admin password to manage rules and policies.",
      initCodeLabel: "Terminal bootstrap code",
      initCodePlaceholder: "24-character hex code",
      newPasswordLabel: "New admin password",
      passwordLabel: "Password",
      passwordMinPlaceholder: "At least 8 characters",
      passwordPlaceholder: "Admin password",
      confirmPasswordLabel: "Confirm password",
      confirmPlaceholder: "Re-enter password",
      showPassword: "Show password",
      hidePassword: "Hide password",
      verifying: "Verifying...",
      saveAndSignIn: "Save & Sign in",
      signIn: "Sign in",
      errInitCode: "Enter the bootstrap code printed in your server terminal.",
      errMinLen: "Password must be at least 8 characters.",
      errMismatch: "Passwords do not match.",
      errEmptyPwd: "Enter your admin password.",
    },
    overview: {
      title: "Overview",
      refresh: "Refresh",
      openPlayground: "Open Playground",
      loading: "Loading metrics...",
      totalScans: "Total scans",
      totalFindings: "Sensitive findings",
      clean: "Clean",
      sanitized: "Sanitized",
      blocked: "Blocked",
      error: "Errors",
      chartTitle: "Scans over the last 24 hours",
      emptyTitle: "No scans recorded yet",
      emptyHint: "Run a check in the Playground or call an MCP tool from your AI client to populate live traffic.",
      tryNow: "Test in Playground",
      labelsTitle: "Detected labels",
      labelsEmpty: "No findings recorded yet.",
    },
    playground: {
      title: "Playground",
      modeSanitize: "Sanitize",
      modeScan: "Scan only",
      loadSample: "Load sample",
      inputLabel: "Input text",
      inputPlaceholder: "Paste a prompt, .env file, or log snippet to inspect...",
      runSanitize: "Sanitize Text",
      runScan: "Scan Text",
      running: "Running...",
      clear: "Clear",
      outputTitle: "Output",
      copy: "Copy",
      copied: "Copied",
      emptyResult: "Sanitized text and matched character ranges will appear here.",
      blockedBanner: "Blocked by active policy. Output was withheld so sensitive content cannot pass through.",
      safeOutputLabel: "Sanitized text",
      findingsCount: (n: number) => `Findings (${n})`,
      noFindings: "No sensitive patterns matched.",
      colLabel: "Label",
      colRule: "Rule",
      colSpan: "Span",
      colAction: "Action",
      sampleHeader: "[SYNTHETIC SAMPLE]",
    },
    policy: {
      title: "Policies & Detectors",
      save: "Save Changes",
      saving: "Saving...",
      savedMsg: "Policy saved. Changes apply immediately to the MCP Server.",
      loading: "Loading policy...",
      failModeLabel: "Failure mode",
      failClosed: "Fail-closed (reject output when validation fails)",
      failOpen: "Fail-open (pass original input on engine error)",
      maxBytesLabel: "Max input size (bytes)",
      builtinTitle: "Built-in detectors",
      piiTab: (n: number) => `PII (${n})`,
      secretTab: (n: number) => `Secrets (${n})`,
      categories: {
        pii: {
          title: "PII (Personal Data)",
          desc: "Email, Indonesian phone numbers, NIK, NPWP, payment cards (Luhn), IPv4, and US SSN.",
        },
        secret: {
          title: "Secrets & Credentials",
          desc: "AWS, GitHub, GitLab, Slack, Stripe, OpenAI/Anthropic, Google, JWT, Private Keys, Bearer, and DB URLs.",
        },
        custom_regex: {
          title: "Custom Regex",
          desc: "Your organization patterns compiled with linear-time RE2.",
        },
        blocked_words: {
          title: "Blocked Words",
          desc: "Internal codenames and restricted phrases.",
        },
      },
    },
    regex: {
      title: "Custom Regex",
      addTitle: "New rule",
      editTitle: (id: string) => `Edit: ${id}`,
      cancelEdit: "Cancel",
      idLabel: "Rule ID",
      idPlaceholder: "e.g. employee-id",
      placeholderLabel: "Token label",
      placeholderHint: "e.g. EMP_ID",
      patternLabel: "RE2 pattern",
      patternPlaceholder: "e.g. \\bEMP-[0-9]{6}\\b",
      severityLabel: "Severity",
      actionLabel: "Action",
      caseInsensitive: "Case-insensitive",
      testerLabel: "Test pattern against sample",
      testerPlaceholder: "Type sample text to preview matches before saving...",
      testBtn: "Test Pattern",
      matchCount: (n: number) => `${n} matched`,
      saveNew: "Save Rule",
      saveEdit: "Update Rule",
      savedListTitle: (n: number) => `Saved rules (${n})`,
      emptyRules: "No custom regex rules yet. Add internal IDs or project codes using the form.",
      edit: "Edit",
      delete: "Delete",
      savedMsg: "Custom regex rule saved.",
      needPattern: "Enter an RE2 pattern first.",
      deleteTitle: "Delete this rule?",
      deleteDesc: (id: string) => `Rule "${id}" will be removed from config.yaml.`,
      cancel: "Cancel",
      confirmDelete: "Delete",
    },
    words: {
      title: "Blocked Words",
      wordLabel: "Word or phrase",
      wordPlaceholder: "e.g. project garuda",
      groupLabel: "Group",
      matchLabel: "Match mode",
      actionLabel: "Action",
      addBtn: "Add",
      addedMsg: "Blocked word added.",
      emptyWords: "No entries in this group yet.",
      colWord: "Word / Phrase",
      colGroup: "Group",
      colMatch: "Match",
      colAction: "Action",
      groups: {
        all: "All",
        confidential: "Confidential",
        internal_project: "Internal Projects",
        restricted: "Restricted",
        general: "General",
      },
    },
    audit: {
      title: "Audit Log",
      refresh: "Refresh",
      all: "All",
      empty: "No audit entries match this filter.",
      noFindings: "No findings",
      findingsCount: (n: number) => `${n} findings`,
      colStatus: "Status",
      colSummary: "Label counts",
      colSource: "Source",
      colTime: "Time",
    },
    mcp: {
      title: "MCP & Account",
      snippetTitle: "MCP Client Configuration",
      snippetHint: "Add to your MCP settings in Claude Desktop, Cursor, or Antigravity.",
      copyJson: "Copy JSON",
      copiedJson: "Copied",
      configFileLabel: "Active config path",
      toolsTitle: "Available MCP Tools",
      colTool: "Tool",
      colAccess: "Access",
      colDesc: "Purpose",
      defaultAccess: "Default",
      pwdTitle: "Change Admin Password",
      currPwd: "Current password",
      newPwd: "New password",
      confPwd: "Confirm new password",
      savePwd: "Update Password",
      pwdUpdated: "Admin password updated.",
      backupTitle: "Config Backup & Rollback",
      backupHint: "Save a rule/policy snapshot or roll back to an earlier version.",
      createSnap: "Create Snapshot",
      exportYaml: "Export YAML",
      snapCreated: "Configuration snapshot created.",
      restoredMsg: "Configuration restored. Previous state was backed up automatically.",
      emptySnaps: "No snapshots saved yet.",
      restoreBtn: "Restore",
      importSummary: "Restore from YAML text",
      importLabel: "Paste config.yaml content",
      importPlaceholder: "policy:\n  failMode: closed\nrules: []\nblocked_words: []",
      importBtn: "Validate & Restore YAML",
      tools: [
        ["sanitize_content", "Default", "Replace sensitive values with placeholders, or reject when blocked."],
        ["scan_content", "Default", "Return finding spans and labels without modifying text."],
        ["redact_content", "Default", "Alias for sanitize_content."],
        ["list_detection_rules", "Default", "List custom rule IDs and blocked-word count."],
        ["list_policies", "Default", "Inspect the active protection policy."],
        ["test_regex_rule", "Default", "Test an RE2 pattern against sample text."],
        ["get_server_status", "Default", "Check server version, admin flag, and config path."],
        ["manage_detection_rules", "--allow-admin", "Add, toggle, or remove custom regex rules."],
        ["manage_blocked_words", "--allow-admin", "Add or remove blocked words."],
      ] as const,
    },
  },
} as const;

interface I18nContextValue {
  lang: Lang;
  setLang: (lang: Lang) => void;
  t: (typeof copy)[Lang];
}

const I18nContext = React.createContext<I18nContextValue | null>(null);

export function I18nProvider({ children }: { children: React.ReactNode }) {
  const [lang, setLangState] = React.useState<Lang>(() => {
    const saved = typeof window !== "undefined" ? window.localStorage.getItem(STORAGE_KEY) : null;
    return saved === "en" || saved === "id" ? saved : "id";
  });

  const setLang = React.useCallback((next: Lang) => {
    setLangState(next);
    try {
      window.localStorage.setItem(STORAGE_KEY, next);
    } catch {
      /* ignore private mode storage error */
    }
  }, []);

  React.useEffect(() => {
    document.documentElement.lang = lang;
    document.title = copy[lang].pageTitle;
  }, [lang]);

  const value = React.useMemo(
    () => ({ lang, setLang, t: copy[lang] }),
    [lang, setLang],
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n() {
  const ctx = React.useContext(I18nContext);
  if (!ctx) throw new Error("useI18n must be used inside I18nProvider");
  return ctx;
}

export function LangToggle() {
  const { lang, setLang } = useI18n();
  return (
    <div
      role="group"
      aria-label={lang === "id" ? "Pilih bahasa" : "Choose language"}
      className="inline-flex items-center gap-1 rounded-[6px] border border-[var(--border-control)] bg-[var(--bg-canvas)] p-0.5"
    >
      {(["id", "en"] as const).map((code) => {
        const active = lang === code;
        return (
          <button
            key={code}
            type="button"
            aria-pressed={active}
            onClick={() => setLang(code)}
            className={
              active
                ? "min-h-11 min-w-11 rounded-[4px] bg-[var(--accent-amber)] px-3 text-xs font-semibold uppercase text-[var(--bg-canvas)]"
                : "min-h-11 min-w-11 rounded-[4px] px-3 text-xs font-medium uppercase text-[var(--ink-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--ink-primary)]"
            }
          >
            {code}
          </button>
        );
      })}
    </div>
  );
}

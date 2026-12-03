# MASTERPLAN PENGEMBANGAN

# Don't Leak

**Versi dokumen:** 1.0\
**Status:** Rancangan teknis\
**Bahasa:** Indonesia\
**Jenis produk:** MCP Server, Web Dashboard, CLI\
**Target platform:** Windows, Linux, macOS\
**Metode instalasi:** npx, Docker Compose, systemd\
**Lisensi yang direncanakan:** MIT

------------------------------------------------------------------------

## 1. Ringkasan Produk

Don't Leak adalah perangkat lunak sumber terbuka untuk
mendeteksi, menyamarkan, memblokir, dan mengelola informasi sensitif
sebelum data digunakan oleh AI Agent.

Produk ini menggabungkan empat komponen utama:

1.  **Core Protection Engine** --- mesin deteksi, kebijakan, redaction,
    dan sanitization.
2.  **MCP Server** --- antarmuka agar AI Agent dapat menggunakan
    kemampuan sanitization.
3.  **Web Dashboard** --- pusat pengaturan, monitoring, pengelolaan
    aturan, dan laporan.
4.  **CLI dan Installer** --- instalasi, konfigurasi, diagnostik, dan
    administrasi.

Semua komponen menggunakan satu mesin pemrosesan bersama. Dashboard, MCP
Server, dan CLI tidak boleh memiliki implementasi detector yang
terpisah.

### 1.1 Tujuan

-   Mendeteksi informasi pribadi atau PII.
-   Mendeteksi API key, token, password, dan rahasia teknis.
-   Menyediakan aturan deteksi menggunakan Regex khusus.
-   Memblokir kata atau frasa tertentu.
-   Menyamarkan atau mengganti informasi sensitif.
-   Mengelola kebijakan melalui dashboard.
-   Menyediakan integrasi MCP untuk berbagai AI Agent.
-   Mendukung instalasi lokal dan server mandiri.
-   Menjadi fondasi pengembangan sistem perlindungan AI yang lebih luas.

### 1.2 Prinsip Pengembangan

  Prinsip             Penjelasan
  ------------------- -----------------------------------------------------
  Local-first         Data diproses secara lokal secara default.
  Privacy by design   Data sensitif tidak disimpan secara default.
  Modular             Setiap detector memiliki tanggung jawab terpisah.
  Extensible          Detector dan aturan baru dapat ditambahkan.
  Deterministic       Hasil sanitization konsisten berdasarkan policy.
  Lightweight         Tidak membutuhkan infrastruktur kompleks untuk MVP.
  Cross-platform      Mendukung Windows, Linux, dan macOS.
  Client-agnostic     Tidak bergantung pada satu AI client.

------------------------------------------------------------------------

## 2. Ruang Lingkup Produk

### 2.1 Core Protection Engine

Pusat pemrosesan seluruh aktivitas deteksi dan sanitization. Engine
harus independen dari MCP, dashboard, CLI, dan metode deployment.

### 2.2 MCP Server

Menyediakan tools, resources, dan prompts agar AI Agent dapat meminta
pemeriksaan serta sanitization konten.

### 2.3 Web Dashboard

Menyediakan antarmuka visual untuk konfigurasi detector, policy, rules,
integrasi, statistik, audit, dan pengujian.

### 2.4 CLI dan Installer

Menyediakan perintah untuk instalasi, konfigurasi awal, menjalankan
dashboard, diagnostik, pengelolaan rules, backup, restore, dan
pembaruan.

------------------------------------------------------------------------

## 3. Fitur Inti

### 3.1 PII Detection dan Redaction

Sistem mendeteksi informasi pribadi yang terdapat dalam teks,
konfigurasi, source code, dan dokumen yang didukung.

Kategori awal:

  Kategori           Contoh
  ------------------ ---------------------------
  Email              user@example.com
  Nomor telepon      +628123456789
  NIK                Nomor identitas Indonesia
  NPWP               Nomor pajak
  Paspor             Nomor paspor
  Kartu pembayaran   Nomor kartu pembayaran
  IP Address         IPv4 dan IPv6
  Alamat             Alamat tempat tinggal
  Nama individu      Nama orang
  Tanggal lahir      Informasi tanggal lahir
  Rekening bank      Nomor rekening

Kemampuan:

-   Penyamaran seluruh karakter.
-   Penyamaran sebagian karakter.
-   Penggantian menggunakan placeholder.
-   Pseudonimisasi.
-   Deteksi berdasarkan profil negara.
-   Validasi format dan konteks.
-   Pengaturan tingkat sensitivitas.
-   Pengaturan tindakan setiap kategori.
-   Pengurangan false positive melalui validasi dan konteks.

Profil negara awal:

-   Indonesia.
-   Amerika Serikat.
-   Uni Eropa.
-   Internasional.

Deteksi nama dan alamat yang tidak memiliki format baku dapat memerlukan
pendekatan kontekstual atau model lokal pada tahap pengembangan
berikutnya. Fitur tersebut tidak boleh diklaim memiliki akurasi sempurna
hanya dengan Regex.

### 3.2 Secret Detection dan Redaction

Melindungi informasi autentikasi dan rahasia teknis.

Kategori awal:

  Kategori       Contoh
  -------------- ----------------------------------------
  API Key        Kunci API penyedia AI dan layanan lain
  Access Token   Bearer token
  JWT            JSON Web Token
  Password       Password konfigurasi
  Private Key    RSA, SSH, PEM
  Database       PostgreSQL, MySQL
  Cloud          AWS, Azure, GCP
  Git            GitHub PAT, GitLab token
  Webhook        Webhook secret
  Environment    Credential dalam file `.env`
  Certificate    Materi private certificate

Kemampuan:

-   Deteksi berdasarkan pola.
-   Deteksi berdasarkan entropi.
-   Deteksi berdasarkan konteks.
-   Deteksi berdasarkan penyedia.
-   Deteksi credential dalam konfigurasi.
-   Deteksi multiline private key.
-   Custom secret patterns.
-   Verifikasi opsional secara lokal tanpa mengirim credential ke pihak
    ketiga.

### 3.3 Custom Regex

Pengguna dapat membuat aturan deteksi sendiri.

Contoh:

``` yaml
rules:
  - id: employee-id
    name: Employee ID
    pattern: '\\bEMP-[0-9]{6}\\b'
    category: custom
    severity: medium
    action: redact
    replacement: "[EMPLOYEE_ID]"

  - id: project-code
    name: Project Code
    pattern: '\\bPRJ-[A-Z]{3}-[0-9]{4}\\b'
    category: custom
    severity: high
    action: block
```

Fitur:

-   Menambah, mengubah, menghapus, dan menonaktifkan aturan.
-   Mengatur severity, action, replacement, dan prioritas.
-   Case-sensitive dan case-insensitive.
-   Word boundary.
-   Include dan exclude scope.
-   Pengujian Regex dan preview hasil.
-   Impor dan ekspor aturan.
-   Pengelompokan aturan.
-   Validasi keamanan Regex.

Gunakan mesin Regex yang aman dari catastrophic backtracking, batas
panjang pattern, batas ukuran input, serta batas jumlah dan kompleksitas
aturan.

### 3.4 Blocked Words

Pengguna dapat menentukan kata, frasa, dan istilah yang tidak boleh
diteruskan.

Contoh:

``` yaml
blocked_words:
  - value: "classified"
    match: whole_word
    action: block

  - value: "internal only"
    match: phrase
    action: redact
    replacement: "[RESTRICTED]"

  - value: "project phoenix"
    match: case_insensitive
    action: warn
```

Fitur:

-   Exact matching.
-   Whole-word matching.
-   Phrase matching.
-   Case-insensitive.
-   Normalisasi Unicode.
-   Custom dictionary.
-   Beberapa kelompok daftar kata.
-   Allowlist dan pengecualian.
-   Penggantian otomatis.
-   Pengaturan tindakan per aturan.

Kelompok kata awal:

-   Informasi rahasia.
-   Nama proyek internal.
-   Istilah perusahaan.
-   Informasi pelanggan.
-   Istilah terlarang khusus pengguna.

------------------------------------------------------------------------

## 4. Sanitization Engine

Semua hasil deteksi diproses melalui satu mesin sanitization.

### 4.1 Mode Pemrosesan

  -----------------------------------------------------------------------
  Mode                                Fungsi
  ----------------------------------- -----------------------------------
  Scan                                Mendeteksi tanpa mengubah konten.

  Redact                              Mengganti informasi sensitif.

  Mask                                Menyamarkan karakter.

  Block                               Menolak konten berdasarkan
                                      kebijakan.

  Warn                                Memberikan peringatan.

  Tokenize                            Mengganti informasi dengan token
                                      yang dapat dipulihkan secara lokal
                                      jika diizinkan.
  -----------------------------------------------------------------------

### 4.2 Contoh

Input:

``` text
Email: john@example.com
API_KEY: sk_live_123456789
```

Output:

``` text
Email: <EMAIL_001>
API_KEY: <SECRET_API_KEY>
```

### 4.3 Tokenization

Dua jenis tokenisasi:

1.  **Non-reversible:** placeholder tidak dapat dikembalikan ke nilai
    asli.
2.  **Reversible:** pemetaan token dan nilai asli disimpan secara lokal
    dengan enkripsi dan pembatasan akses.

Pemulihan token tidak boleh diberikan secara otomatis kepada AI Agent.
Pemulihan harus memerlukan izin eksplisit dari pengguna.

### 4.4 Penanganan Konflik

-   Prioritas tindakan keamanan tertinggi berlaku.
-   Block mengalahkan redact dan allowlist biasa.
-   Temuan yang tumpang tindih digabungkan secara deterministik.
-   Posisi temuan harus mengacu pada representasi teks yang sama.
-   Hasil sanitization divalidasi kembali.
-   Kegagalan detector tidak boleh menghasilkan status aman palsu.

------------------------------------------------------------------------

## 5. Policy Management

Policy Engine menjadi pusat pengaturan seluruh sistem perlindungan.

### 5.1 Jenis Kebijakan

  Kebijakan        Kegunaan
  ---------------- ----------------------------------
  Default Policy   Kebijakan standar.
  Strict Privacy   Perlindungan ketat.
  Development      Untuk source code dan debugging.
  Enterprise       Untuk kebutuhan organisasi.
  Custom Policy    Kebijakan buatan pengguna.

### 5.2 Pengaturan Policy

-   Detector yang aktif.
-   Kategori informasi yang dilindungi.
-   Severity.
-   Action.
-   Prioritas aturan.
-   Allowlist.
-   Exclusion rules.
-   Replacement format.
-   Scope penerapan.
-   Batas ukuran input.
-   Batas waktu pemrosesan.
-   Mode kegagalan.

Contoh:

``` yaml
version: 1

policy:
  name: default
  enabled: true

  defaults:
    action: redact

  rules:
    - category: pii
      enabled: true
      action: redact

    - category: secret
      enabled: true
      action: block

    - category: custom_regex
      enabled: true
      action: redact

    - category: blocked_words
      enabled: true
      action: block
```

Policy harus memiliki validasi, versi konfigurasi, preview perubahan,
dan kemampuan rollback.

Fail-closed hanya dapat dijamin pada jalur yang benar-benar melewati
engine. Jika MCP client tidak memanggil tool atau menggunakan jalur
lain, MCP Server tidak dapat mencegat pengiriman data tersebut.

------------------------------------------------------------------------

## 6. Web Dashboard

Dashboard merupakan pusat pengelolaan Don't Leak. Semua
konfigurasi, detector, policy, integrasi, dan laporan dikelola melalui
antarmuka visual.

### 6.1 Struktur Halaman

  Halaman             Fungsi
  ------------------- ---------------------------------------
  Overview            Statistik dan status sistem.
  PII Management      Pengaturan deteksi informasi pribadi.
  Secret Management   Pengaturan deteksi credential.
  Custom Regex        Pengelolaan pola deteksi khusus.
  Blocked Words       Kata dan frasa yang dibatasi.
  Policy Management   Pusat pengelolaan kebijakan.
  Activity & Audit    Riwayat aktivitas dan hasil deteksi.
  MCP Integration     Pengaturan dan koneksi MCP.
  Playground          Pengujian sanitization.
  Settings            Pengaturan sistem.

### 6.2 Overview

Menampilkan:

-   Total pemindaian.
-   Total temuan sensitif.
-   Total redaction.
-   Total konten yang diblokir.
-   Jumlah deteksi berdasarkan kategori.
-   Tren aktivitas.
-   Aktivitas terakhir.
-   Status MCP Server.
-   Status Protection Engine.
-   Status database.
-   Status konfigurasi.

Statistik hanya menghitung aktivitas yang benar-benar melewati engine.

### 6.3 PII Management

Pengguna dapat:

-   Mengaktifkan dan menonaktifkan kategori PII.
-   Memilih profil negara.
-   Mengatur jenis masking.
-   Mengatur replacement.
-   Mengatur severity.
-   Menguji pola deteksi.
-   Mengatur pengecualian.

### 6.4 Secret Management

Pengguna dapat:

-   Mengaktifkan aturan berdasarkan penyedia.
-   Mengelola credential patterns.
-   Mengatur entropy detection.
-   Menambahkan custom secret patterns.
-   Mengatur tindakan untuk setiap jenis secret.
-   Menguji deteksi.

### 6.5 Custom Regex Editor

Editor menyediakan:

-   Nama dan deskripsi aturan.
-   Regex pattern.
-   Kategori.
-   Severity.
-   Action.
-   Replacement.
-   Status aktif.
-   Prioritas.
-   Include dan exclude scope.
-   Pengujian input.

### 6.6 Blocked Words Management

Pengguna dapat membuat beberapa kelompok daftar kata dan mengatur
tindakan untuk masing-masing kelompok.

  Kelompok            Tindakan
  ------------------- ----------
  Confidential        Block
  Internal Projects   Redact
  Restricted Terms    Block
  Custom Dictionary   Warn

### 6.7 Policy Management

Fitur:

-   Membuat dan mengubah policy.
-   Menghapus dan menonaktifkan policy.
-   Policy templates.
-   Policy preview.
-   Policy validation.
-   Version history.
-   Rollback.
-   Conflict detection.
-   Impor dan ekspor.

### 6.8 Activity dan Audit

Informasi yang ditampilkan:

-   Waktu aktivitas.
-   Kategori temuan.
-   Severity.
-   Action.
-   Policy yang digunakan.
-   Sumber aktivitas (MCP, CLI, dashboard, atau integrasi).
-   Status pemrosesan.

Jangan menyimpan konten asli, potongan secret, atau nilai PII dalam
audit log. Hindari hash dari data sensitif secara default karena dapat
memungkinkan pencocokan ulang.

### 6.9 MCP Integration

Halaman ini menyediakan:

-   Status server.
-   Daftar MCP tools.
-   Konfigurasi client.
-   Informasi transport.
-   Pengaturan koneksi.
-   Panduan instalasi.
-   Diagnostik.
-   Riwayat error koneksi.

### 6.10 Sanitization Playground

Pengguna dapat memasukkan teks dan melihat:

-   Temuan PII.
-   Temuan secret.
-   Custom Regex matches.
-   Blocked Words matches.
-   Severity.
-   Action.
-   Hasil sanitization.
-   Perbedaan input dan output.

Playground harus menggunakan core engine yang sama dengan MCP Server.

------------------------------------------------------------------------

## 7. Arsitektur Sistem

Don't Leak menggunakan pendekatan **Modular Monolith**. Semua
modul berjalan dalam satu basis kode dengan batas tanggung jawab yang
jelas.

### 7.1 Alur Arsitektur

``` text
AI Client                         Web Dashboard
    |                                   |
    v                                   v
MCP Server                         Dashboard UI
    |                                   |
    v                                   v
MCP Transport                      Local HTTP API
    |                                   |
    +----------------+------------------+
                     |
                     v
              Shared Core Engine
                     |
          +----------+----------+
          |          |          |
          v          v          v
       PII        Secret      Custom
     Detector    Detector     Rules
          |          |          |
          +----------+----------+
                     |
                     v
              Blocked Words
                     |
                     v
              Detection Aggregator
                     |
                     v
                Policy Engine
                     |
                     v
           Redaction / Tokenization
                     |
                     v
              Output Validation
                     |
          +----------+----------+
          |                     |
          v                     v
     Sanitized Output       Safe Report
```

### 7.2 Pembagian Modul

  Modul              Tanggung jawab
  ------------------ -------------------------------
  Core Engine        Mengatur alur pemrosesan.
  Detection Engine   Mengelola seluruh detector.
  PII Detector       Mendeteksi PII.
  Secret Detector    Mendeteksi credential.
  Regex Engine       Menjalankan custom patterns.
  Blocked Words      Mendeteksi kata terlarang.
  Policy Engine      Mengambil keputusan.
  Redaction Engine   Mengganti data.
  Tokenization       Mengelola placeholder.
  Config Manager     Mengelola konfigurasi.
  Storage            Mengelola metadata dan audit.
  MCP Server         Integrasi MCP.
  Local API          Komunikasi dashboard.
  CLI                Instalasi dan administrasi.

### 7.3 Kontrak Detector

``` typescript
interface Detector {
  id: string;
  category: string;

  detect(
    context: DetectionContext
  ): Promise<Finding[]>;
}

interface Finding {
  ruleId: string;
  category: string;
  start: number;
  end: number;
  severity: Severity;
  confidence: number;
  action: DetectionAction;
}
```

Detector hanya bertugas mendeteksi dan menghasilkan temuan. Policy
Engine menentukan tindakan, sedangkan Redaction Engine melakukan
penggantian.

------------------------------------------------------------------------

## 8. Teknologi yang Digunakan

Seluruh pengembangan utama menggunakan TypeScript.

  Komponen             Teknologi
  -------------------- --------------------------------
  Bahasa utama         TypeScript
  Runtime              Node.js 22 LTS atau lebih baru
  Frontend             React
  Frontend build       Vite
  UI                   Tailwind CSS
  Komponen UI          shadcn/ui
  Ikon                 Lucide
  Grafik               Recharts
  Backend API          Hono
  MCP                  SDK resmi TypeScript MCP
  Validasi             Zod
  CLI                  Commander.js
  Interactive Wizard   @clack/prompts
  Regex                Mesin RE2-compatible
  Konfigurasi          YAML
  Database             SQLite
  Testing              Vitest
  E2E                  Playwright
  Build                tsup atau tsdown
  Monorepo             pnpm
  Container            Docker
  Orkestrasi           Docker Compose
  Service Linux        systemd
  Distribusi           npm dan GHCR
  CI/CD                GitHub Actions

### 8.1 Ketentuan Arsitektur Teknologi

-   Core tidak boleh bergantung pada MCP atau React.
-   Frontend tidak boleh menjalankan detector sendiri.
-   MCP, dashboard, dan CLI harus menggunakan shared core.
-   SQLite digunakan untuk metadata dan audit.
-   YAML digunakan untuk rules dan konfigurasi.
-   Tidak membutuhkan database server eksternal untuk MVP.

------------------------------------------------------------------------

## 9. MCP Server

MCP Server adalah antarmuka utama untuk AI Agent.

### 9.1 MCP Tools

  Tool                        Fungsi
  --------------------------- ------------------------------------
  `sanitize_content`          Mendeteksi dan menyamarkan konten.
  `scan_content`              Mendeteksi tanpa mengubah.
  `redact_content`            Melakukan redaction.
  `test_regex_rule`           Menguji Regex.
  `manage_detection_rules`    Mengelola aturan.
  `manage_blocked_words`      Mengelola blocked words.
  `list_detection_rules`      Menampilkan aturan.
  `list_policies`             Menampilkan policy.
  `get_sanitization_report`   Mendapatkan laporan.
  `get_server_status`         Memeriksa status server.

Tool pengelolaan konfigurasi harus memiliki pembatasan akses. Secara
default, AI Agent hanya perlu mendapatkan akses sanitization dan scan,
bukan hak untuk mengubah policy keamanan.

### 9.2 MCP Resources

``` text
sanitizer://status
sanitizer://policies
sanitizer://categories
sanitizer://rules/summary
```

Resources tidak boleh mengekspos nilai asli PII, secret, atau token
mapping.

### 9.3 MCP Prompts

-   Pemeriksaan keamanan kode.
-   Sanitasi sebelum berbagi informasi.
-   Audit privasi.
-   Pemeriksaan secret.
-   Pemeriksaan informasi rahasia.

Prompts hanya memberikan panduan kepada AI dan bukan mekanisme
enforcement.

### 9.4 Mode Integrasi

**Manual MCP**

AI Agent memanggil MCP tool sebelum menggunakan data.

**Automatic Integration**

Sanitization berjalan melalui hooks, middleware, gateway, atau integrasi
khusus AI client.

Automatic Integration merupakan pengembangan tersendiri karena MCP
standar tidak otomatis mencegat seluruh komunikasi AI.

------------------------------------------------------------------------

## 10. Dashboard API

Dashboard berkomunikasi dengan backend melalui Local HTTP API.

### 10.1 Endpoint Utama

  Method   Endpoint                 Fungsi
  -------- ------------------------ -------------------------
  GET      `/api/status`            Status sistem.
  GET      `/api/overview`          Statistik dashboard.
  GET      `/api/settings`          Membaca pengaturan.
  PUT      `/api/settings`          Mengubah pengaturan.
  GET      `/api/rules`             Daftar aturan.
  POST     `/api/rules`             Membuat aturan.
  PUT      `/api/rules/:id`         Mengubah aturan.
  DELETE   `/api/rules/:id`         Menghapus aturan.
  GET      `/api/policies`          Daftar kebijakan.
  POST     `/api/policies`          Membuat kebijakan.
  PUT      `/api/policies/:id`      Mengubah kebijakan.
  POST     `/api/playground/scan`   Pengujian sanitization.
  GET      `/api/audit`             Riwayat aktivitas.
  GET      `/api/integrations`      Status integrasi.
  POST     `/api/config/backup`     Backup konfigurasi.
  POST     `/api/config/restore`    Pemulihan konfigurasi.

### 10.2 Persyaratan API

-   Validasi input menggunakan Zod.
-   Pagination dan filtering.
-   Pembaruan statistik secara langsung.
-   Error handling terpusat.
-   Tidak mengembalikan nilai sensitif asli.
-   Autentikasi lokal.
-   Configuration dan policy versioning.

Server-Sent Events dapat digunakan untuk pembaruan statistik dashboard.
WebSocket belum diperlukan untuk MVP.

------------------------------------------------------------------------

## 11. Sistem Instalasi dan Deployment

Don't Leak menyediakan tiga metode deployment resmi:

1.  npx.
2.  Docker Compose.
3.  systemd.

### 11.1 Instalasi npx

Target pengguna:

-   Developer.
-   Pengguna AI Agent.
-   Windows.
-   macOS.
-   Linux.

Instalasi:

``` bash
npx -y dont-leak-mcp setup
```

Menjalankan dashboard:

``` bash
npx -y dont-leak-mcp dashboard
```

Menjalankan MCP Server:

``` bash
npx -y dont-leak-mcp
```

Diagnostik:

``` bash
npx -y dont-leak-mcp doctor
```

MCP Server dijalankan sebagai proses terpisah oleh AI client. Dashboard
dapat berjalan secara mandiri.

### 11.2 Instalasi Docker

Target pengguna:

-   VPS.
-   Server mandiri.
-   Lingkungan self-hosted.
-   Developer yang menggunakan Docker.

Instalasi:

``` bash
git clone https://github.com/USERNAME/dont-leak.git
cd dont-leak
docker compose up -d
```

Dashboard:

``` text
http://localhost:3000
```

Contoh Docker Compose:

``` yaml
services:
  dont-leak:
    image: ghcr.io/USERNAME/dont-leak:latest
    container_name: dont-leak
    restart: unless-stopped

    ports:
      - "127.0.0.1:3000:3000"

    volumes:
      - privacy-data:/data

    environment:
      CONFIG_DIR: /data/config
      DATA_DIR: /data
      DATABASE_PATH: /data/privacy.db
      DASHBOARD_HOST: 0.0.0.0
      DASHBOARD_PORT: 3000

volumes:
  privacy-data:
```

Ketentuan:

-   Dashboard dan API dapat berjalan dalam satu container.
-   Remote MCP bersifat opsional.
-   MCP stdio dapat dijalankan menggunakan container launcher.
-   Data disimpan dalam persistent volume.
-   Container menggunakan non-root user.
-   Image dipublikasikan ke GitHub Container Registry.

Container yang menjalankan dashboard tidak otomatis menyediakan MCP
stdio untuk AI client pada host. Sediakan launcher atau transport remote
yang diamankan.

### 11.3 Instalasi systemd

Target pengguna:

-   Ubuntu Server.
-   Debian.
-   VPS Linux.
-   Dedicated server.
-   Bare metal.

Contoh installer:

``` bash
curl -fsSL https://raw.githubusercontent.com/USERNAME/dont-leak/main/install.sh | sudo bash
```

Installer harus:

1.  Memeriksa OS dan arsitektur.
2.  Memeriksa versi Node.js jika diperlukan.
3.  Mengunduh release yang sesuai.
4.  Memverifikasi checksum dan integritas artifact.
5.  Membuat dedicated user.
6.  Membuat direktori konfigurasi.
7.  Membuat direktori data.
8.  Membuat systemd unit.
9.  Menjalankan service.
10. Melakukan health check.

Contoh unit:

``` ini
[Unit]
Description=Don't Leak
After=network.target

[Service]
Type=simple
User=dont-leak
Group=dont-leak

WorkingDirectory=/opt/dont-leak

ExecStart=/usr/bin/node /opt/dont-leak/dist/daemon.js

Restart=always
RestartSec=5

Environment=NODE_ENV=production
Environment=CONFIG_DIR=/etc/dont-leak
Environment=DATA_DIR=/var/lib/dont-leak
Environment=DASHBOARD_HOST=127.0.0.1
Environment=DASHBOARD_PORT=3000

NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/dont-leak

[Install]
WantedBy=multi-user.target
```

Aktivasi:

``` bash
sudo systemctl daemon-reload
sudo systemctl enable --now dont-leak
sudo systemctl status dont-leak
```

MCP stdio tetap dijalankan oleh AI client sebagai proses tersendiri.
Untuk MCP jarak jauh, sediakan service remote MCP yang terpisah dan
diamankan.

### 11.4 Interactive Installer

Ketiga metode deployment harus memiliki alur konfigurasi yang konsisten.

Tahapan wizard:

1.  Memilih metode instalasi.
2.  Memilih detector yang diaktifkan.
3.  Memilih profil negara.
4.  Memilih mode sanitization.
5.  Mengatur policy.
6.  Mengatur dashboard.
7.  Memilih transport MCP.
8.  Membuat konfigurasi.
9.  Menjalankan pemeriksaan sistem.
10. Menampilkan hasil instalasi.

Default rules harus langsung dapat digunakan. Wizard memberikan
personalisasi, bukan menjadi syarat agar sistem dapat berjalan.

------------------------------------------------------------------------

## 12. Penyimpanan dan Pengelolaan Data

Sistem menggunakan dua jenis penyimpanan.

### 12.1 File Configuration

Digunakan untuk:

-   Rules.
-   Policies.
-   Pengaturan detector.
-   Custom Regex.
-   Blocked Words.
-   Pengaturan aplikasi.

Format utama YAML.

### 12.2 SQLite

Digunakan untuk:

-   Riwayat aktivitas.
-   Statistik.
-   Audit metadata.
-   Versi konfigurasi.
-   Riwayat perubahan policy.
-   Informasi operasional.

Tidak menyimpan data mentah yang terdeteksi.

### 12.3 Struktur Penyimpanan

``` text
dont-leak-data/
│
├── config/
│   └── config.yaml
│
├── policies/
│   ├── default.yaml
│   ├── strict.yaml
│   └── development.yaml
│
├── rules/
│   ├── pii.yaml
│   ├── secrets.yaml
│   ├── custom-regex.yaml
│   └── blocked-words.yaml
│
├── database/
│   └── privacy.db
│
├── backups/
│
└── logs/
    └── audit.jsonl
```

Lokasi aktual disesuaikan dengan sistem operasi dan metode instalasi.

### 12.4 Persyaratan Penyimpanan

-   Atomic write untuk konfigurasi.
-   Validasi sebelum menyimpan.
-   Backup otomatis opsional.
-   Restore.
-   Versioning.
-   Migrasi database.
-   Permission yang ketat.
-   Enkripsi token mapping.
-   Rotasi audit log.

------------------------------------------------------------------------

## 13. Keamanan Sistem

Keamanan merupakan persyaratan utama karena produk bertugas melindungi
informasi sensitif.

### 13.1 Perlindungan Data

-   Tidak mengirim konten ke external API.
-   Tidak menyimpan nilai PII secara default.
-   Tidak mencatat secret asli.
-   Tidak menampilkan secret dalam error message.
-   Menggunakan pemrosesan lokal.
-   Mengamankan token mapping.
-   Menghapus data sementara setelah pemrosesan.

### 13.2 Perlindungan Dashboard

-   Listen di `127.0.0.1` secara default.
-   Autentikasi lokal.
-   Validasi Origin.
-   Perlindungan CSRF.
-   Pembatasan CORS.
-   Validasi input.
-   Pembatasan request.
-   Proteksi path traversal.
-   Audit perubahan konfigurasi.
-   Konfirmasi tindakan berisiko tinggi.

Jangan menganggap localhost otomatis aman. Untuk akses jaringan,
aktifkan konfigurasi secara eksplisit dan gunakan autentikasi kuat serta
HTTPS melalui reverse proxy atau terminasi TLS yang aman.

### 13.3 Perlindungan MCP

-   Validasi seluruh parameter tool.
-   Pembatasan ukuran input.
-   Timeout.
-   Penanganan error yang aman.
-   Tidak membocorkan informasi internal.
-   Tidak memberikan akses administrasi secara default.
-   Memastikan hasil sanitization tervalidasi.

### 13.4 Perlindungan Regex

-   Menggunakan mesin yang aman dari catastrophic backtracking.
-   Membatasi panjang pattern.
-   Membatasi ukuran input.
-   Membatasi jumlah aturan.
-   Menguji custom pattern.
-   Menghindari eksekusi pattern tidak aman.

### 13.5 Fail-closed

  -----------------------------------------------------------------------
  Mode                                Perilaku
  ----------------------------------- -----------------------------------
  Fail-open                           Pemrosesan dapat dilanjutkan sesuai
                                      konfigurasi ketika detector gagal.

  Fail-closed                         Konten ditolak ketika pemeriksaan
                                      wajib gagal.
  -----------------------------------------------------------------------

Fail-closed hanya menjamin keputusan pada jalur yang melewati engine.
MCP manual tidak dapat mencegah AI client mengirim data melalui jalur
lain tanpa integrasi enforcement tambahan.

------------------------------------------------------------------------

## 14. Struktur Repository

Gunakan monorepo agar seluruh komponen terorganisasi dan memakai shared
core.

``` text
dont-leak/
│
├── apps/
│   ├── mcp-server/
│   │   └── src/
│   │       ├── server.ts
│   │       ├── tools/
│   │       ├── resources/
│   │       └── prompts/
│   │
│   ├── dashboard/
│   │   └── src/
│   │       ├── pages/
│   │       ├── components/
│   │       ├── layouts/
│   │       └── features/
│   │
│   ├── local-api/
│   │   └── src/
│   │       ├── routes/
│   │       ├── middleware/
│   │       └── server.ts
│   │
│   └── cli/
│       └── src/
│           ├── commands/
│           └── wizard/
│
├── packages/
│   ├── core/
│   ├── detection-engine/
│   ├── pii-detector/
│   ├── secret-detector/
│   ├── regex-engine/
│   ├── blocked-words/
│   ├── policy-engine/
│   ├── redaction-engine/
│   ├── tokenization/
│   ├── config/
│   ├── storage/
│   └── shared-types/
│
├── default-rules/
│   ├── pii/
│   ├── secrets/
│   ├── country-profiles/
│   └── blocked-words/
│
├── deployment/
│   ├── docker/
│   │   ├── Dockerfile
│   │   └── docker-compose.yml
│   │
│   ├── systemd/
│   │   └── dont-leak.service
│   │
│   └── scripts/
│       ├── install.sh
│       ├── uninstall.sh
│       └── update.sh
│
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── security/
│   ├── e2e/
│   └── fixtures/
│
├── docs/
│   ├── architecture.md
│   ├── installation.md
│   ├── configuration.md
│   ├── policies.md
│   ├── custom-rules.md
│   ├── mcp-integration.md
│   ├── dashboard.md
│   └── security.md
│
├── package.json
├── pnpm-workspace.yaml
├── tsconfig.base.json
├── README.md
├── LICENSE
└── CONTRIBUTING.md
```

### Ketentuan Struktur

-   `packages/core` tidak boleh bergantung pada MCP atau React.
-   `apps/mcp-server` hanya menangani komunikasi MCP.
-   `apps/local-api` menangani komunikasi dashboard dengan core.
-   `apps/dashboard` hanya menangani antarmuka pengguna.
-   `apps/cli` menangani instalasi dan administrasi.
-   `deployment` berisi konfigurasi deployment.
-   `tests` menguji keseluruhan sistem.

------------------------------------------------------------------------

## 15. Pengembangan Lanjutan

Setelah MVP selesai, Don't Leak dapat dikembangkan menjadi
platform perlindungan AI yang lebih luas.

### V1.0 --- Core Sanitization Platform

-   PII.
-   Secret.
-   Custom Regex.
-   Blocked Words.
-   Policy.
-   MCP.
-   Dashboard.
-   CLI. 
-   Docker.
-   systemd.

### V1.1 --- Advanced Detection

-   Entropy detection.
-   Context-aware detection.
-   Custom dictionary.
-   Country profiles.
-   Rule marketplace.

### V1.2 --- File Protection

-   PDF.
-   DOCX.
-   XLSX.
-   PPTX.
-   JSON.
-   YAML.
-   XML.
-   Source code.
-   Archive scanning.

### V1.3 --- Image Protection

-   OCR.
-   Screenshot scanning.
-   PII detection dalam gambar.
-   Image redaction.
-   Metadata removal.

### V2.0 --- AI Security Platform

-   AI Gateway.
-   Automatic hooks.
-   Input dan output sanitization.
-   Prompt injection detection.
-   Data exfiltration detection.
-   Multi-agent protection.
-   Organization policy management.

Fitur masa depan tidak perlu masuk ke MVP. Arsitektur awal hanya perlu
mempersiapkan interface agar pengembangan berikutnya tidak mengharuskan
penulisan ulang core.

------------------------------------------------------------------------

## 16. Roadmap Implementasi

Estimasi keseluruhan: 8--12 minggu untuk MVP lengkap, termasuk
dashboard, deployment, pengujian, dan dokumentasi.

  Milestone   Pekerjaan                     Target
  ----------- ----------------------------- ---------------
  M1          Foundation dan monorepo       Minggu 1
  M2          PII dan Secret Detection      Minggu 2
  M3          Regex dan Blocked Words       Minggu 3
  M4          Policy dan Redaction Engine   Minggu 4
  M5          MCP Server dan CLI            Minggu 5
  M6          Dashboard dan Local API       Minggu 6--7
  M7          SQLite, Audit, Playground     Minggu 8
  M8          Docker dan systemd            Minggu 9
  M9          Security dan E2E Testing      Minggu 10--11
  M10         Dokumentasi dan Release       Minggu 12

### 16.1 Definition of Done

**M1 --- Foundation**

-   Monorepo berjalan.
-   Shared types tersedia.
-   Config loader berfungsi.
-   Detector registry tersedia.
-   CI dasar berjalan.

**M2--M3 --- Detection**

-   Empat detector utama berfungsi.
-   False-positive tests tersedia.
-   Custom rules dapat ditambahkan.
-   Regex aman dari ReDoS.

**M4 --- Sanitization**

-   Redaction dan masking berfungsi.
-   Policy dapat diterapkan.
-   Overlapping findings ditangani.
-   Output tervalidasi.

**M5 --- MCP**

-   Tools dapat dipanggil.
-   Resources tersedia.
-   stdio tidak tercampur log.
-   Error handling aman.

**M6--M7 --- Dashboard**

-   Semua halaman utama tersedia.
-   CRUD rules dan policies berfungsi.
-   Playground menggunakan shared core.
-   Audit dan statistik akurat.

**M8 --- Deployment**

-   npx berjalan.
-   Docker Compose berjalan.
-   systemd berjalan.
-   Persistent storage teruji.
-   Upgrade dan backup tersedia.

**M9--M10 --- Release**

-   Unit, integration, security, dan E2E tests lulus.
-   Pengujian Windows, Linux, dan macOS.
-   Dokumentasi instalasi selesai.
-   npm dan GHCR release tersedia.

------------------------------------------------------------------------

## 17. Pengujian dan Standar Kualitas

Produk tidak boleh hanya diuji dengan contoh data sederhana.

### 17.1 Pengujian Detector

-   Data valid.
-   Data tidak valid.
-   Data yang menyerupai PII.
-   Secret dengan format berbeda.
-   Multiline secrets.
-   Unicode.
-   Input kosong.
-   Input besar.
-   Konten dengan banyak temuan.
-   Overlapping detection.

### 17.2 Pengujian Sanitization

-   Tidak ada secret yang tertinggal.
-   Replacement tidak merusak struktur.
-   JSON tetap valid.
-   YAML tetap valid.
-   Source code tetap terbaca.
-   Block menghasilkan status penolakan.
-   Allowlist tidak mengalahkan aturan block yang lebih tinggi.
-   Kegagalan detector tidak menghasilkan status aman palsu.

### 17.3 Pengujian Deployment

-   Instalasi baru.
-   Restart service.
-   Reboot sistem.
-   Upgrade.
-   Rollback.
-   Backup.
-   Restore.
-   Uninstall tanpa kehilangan data.
-   Koneksi MCP.
-   Akses dashboard.

### 17.4 Pengukuran Kualitas

Gunakan dataset pengujian terpisah berdasarkan kategori, negara, dan
jenis data. Ukur:

-   Precision.
-   Recall.
-   False-positive rate.
-   Waktu pemrosesan.
-   Penggunaan memori.
-   Throughput.

Jangan mengklaim akurasi deteksi sebelum pengujian terukur dilakukan.

------------------------------------------------------------------------

## 18. Distribusi dan Strategi Open Source

Produk direncanakan tersedia melalui tiga jalur distribusi.

  Distribusi        Tujuan
  ----------------- -----------------------------------
  npm               Instalasi npx
  GitHub Releases   Source code dan release artifacts
  GHCR              Docker images

### 18.1 Dokumentasi

-   README bahasa Inggris untuk adopsi global.
-   Dokumentasi bahasa Indonesia.
-   Panduan instalasi Windows.
-   Panduan instalasi Linux.
-   Panduan Docker.
-   Panduan systemd.
-   Panduan konfigurasi MCP clients.
-   Panduan custom rules.
-   Dokumentasi API.
-   Panduan kontribusi.

### 18.2 Strategi Adopsi

1.  Membuat demo sebelum dan sesudah redaction.
2.  Menyediakan konfigurasi siap pakai untuk MCP clients.
3.  Menyediakan contoh kebocoran API key dan PII.
4.  Membuat benchmark deteksi dan performa.
5.  Mempublikasikan hasil pengujian false positive.
6.  Menyediakan kontribusi detector dari komunitas.
7.  Membuat rilis rutin dengan changelog.

------------------------------------------------------------------------

## 19. Kriteria Keberhasilan MVP

Angka berikut merupakan target pengujian, bukan klaim performa yang
sudah terbukti.

  Indikator                 Target
  ------------------------- ----------------------
  Core detector             4 modul utama
  MCP tools                 Seluruh fungsi utama
  Dashboard                 10 halaman
  Deployment                3 metode
  Platform                  3 sistem operasi
  External API dependency   Tidak ada
  Secret logging            Tidak ada
  Policy management         Berfungsi
  Custom Regex              Berfungsi
  Interactive setup         Berfungsi
  Backup dan restore        Berfungsi

Keberhasilan MVP ditentukan oleh kemampuan membuktikan bahwa
sanitization bekerja sesuai policy dan tidak membocorkan informasi
sensitif.

------------------------------------------------------------------------

## 20. Keputusan Teknis Final

  Area            Keputusan
  --------------- ----------------------
  Arsitektur      Modular Monolith
  Bahasa          TypeScript
  Runtime         Node.js
  Frontend        React + Vite
  Backend         Hono
  MCP             SDK resmi TypeScript
  Database        SQLite
  Konfigurasi     YAML
  Validasi        Zod
  Monorepo        pnpm
  Container       Docker Compose
  Linux Service   systemd
  Distribusi      npm + GHCR
  Lisensi         MIT (rencana)

### Empat Fitur Inti

-   PII Redaction.
-   Secret Redaction.
-   Custom Regex.
-   Blocked Words.

### Empat Komponen Aplikasi

-   MCP Server.
-   Web Dashboard.
-   CLI. 
-   Local API.

### Tiga Metode Instalasi

-   npx.
-   Docker Compose.
-   systemd.

------------------------------------------------------------------------

## 21. Ketentuan Pengembangan yang Tidak Boleh Dilanggar

1.  Jangan memisahkan implementasi detector antara MCP, dashboard, dan
    CLI.
2.  Jangan menjadikan dashboard sebagai syarat MCP dapat berjalan.
3.  Jangan menyimpan data sensitif asli dalam database atau audit log.
4.  Jangan mengklaim automatic protection jika mekanisme enforcement
    belum tersedia dan teruji.
5.  Jangan memperluas scope MVP ke OCR, gateway, dan AI classifier
    sebelum empat detector utama stabil.
6.  Setiap perubahan konfigurasi harus melalui validasi.
7.  Perubahan policy harus memiliki mekanisme rollback.
8.  Setiap fitur harus memiliki unit test dan integration test yang
    sesuai.
9.  Setiap metode deployment harus menggunakan core dan konfigurasi yang
    konsisten.
10. Dokumentasi, instalasi, backup, restore, dan upgrade merupakan
    bagian dari produk, bukan pekerjaan tambahan setelah release.

------------------------------------------------------------------------

## 22. Target Akhir Produk

Pengguna dapat:

1.  Memasang Don't Leak melalui npx, Docker, atau systemd.
2.  Menyelesaikan konfigurasi awal melalui interactive installer.
3.  Membuka dashboard untuk mengelola seluruh fitur.
4.  Mengaktifkan PII, Secret, Custom Regex, dan Blocked Words.
5.  Mengatur policy sesuai kebutuhan.
6.  Menguji sanitization melalui Playground.
7.  Menghubungkan MCP ke AI Agent.
8.  Mendapatkan hasil sanitization secara lokal.
9.  Memantau aktivitas melalui dashboard.
10. Melakukan backup, restore, dan upgrade.

**Target akhir:** Don't Leak menjadi platform perlindungan data
lokal untuk ekosistem AI, dengan MCP sebagai antarmuka AI, Dashboard
sebagai pusat kendali manusia, dan CLI sebagai alat administrasi.

------------------------------------------------------------------------

**Akhir dokumen --- Masterplan Don't Leak v1.0**

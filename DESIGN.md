# DESIGN.md: Don't Leak Web Dashboard

## Design Read

Reading this as: panel kendali sanitasi data lokal dwi-bahasa (Indonesia & Inggris) untuk developer, dalam bahasa visual instrumen teknis gelap hangat yang ringkas, dial `ENERGY 2 / RHYTHM 2 / MOTION 1`.

## Identitas & Karakter

Don't Leak memeriksa dan menyamarkan data sensitif secara lokal sebelum dipakai AI Agent. Tampilan dibuat bersih, rapat namun lega, langsung ke fungsi tanpa kalimat penjelasan bertele-tele.

- **Logo**: teks `Don't Leak` dalam huruf serif `Newsreader` tanpa ikon merek karangan.
- **Dwi-bahasa (ID / EN)**: pengalih bahasa `ID | EN` tersedia di bilah atas dan halaman masuk (`localStorage` + pembaruan atribut `<html lang>` dan `<title>`). Bahasa Indonesia ditulis wajar seperti percakapan kerja engineer sehari-hari, tanpa istilah kaku terjemahan mesin.
- **Motif identitas**: notasi placeholder kurung sudut `<LABEL_001>` dan indikator kebijakan ringkas di bilah atas.
- **Tema tetap**: gelap hangat dipilih karena produk ini adalah alat inspeksi rahasia dan konfigurasi developer yang dipakai berdampingan dengan terminal dan editor kode (R-21).

## Tiga Dial

- **ENERGY 2 (Seimbang)**: kontras tipografi serif pada judul utama dan satu aksen amber tegas pada tombol utama serta navigasi aktif.
- **RHYTHM 2 (Konsisten dengan variasi fungsional)**: Ringkasan memakai strip metrik diikuti belah asimetris 8:4 (grafik 24 jam + daftar label), Playground memakai meja kerja 50:50 sejajar, Custom Regex memakai belah 5:7 (editor & penguji RE2 + daftar aturan), dan Kebijakan memakai matriks baris kontrol.
- **MOTION 1 (Tenang)**: hanya perubahan warna/posisi tekan singkat 100-150ms pada `:hover`, `:active`, dan `:focus-visible`, berhenti total saat `prefers-reduced-motion: reduce`.

## Palet Warna & Rasio Kontras Terukur (WCAG AA)

| Token | Hex | Kegunaan | Rasio Kontras Terukur |
|---|---|---|---|
| `--bg-canvas` | `#141210` | Latar kanvas utama | Dasar |
| `--bg-surface` | `#1c1916` | Panel dan permukaan tabel | Dasar panel |
| `--bg-elevated` | `#24201c` | Modal, menu seluler, dan kontrol terpilih | Dasar elevasi |
| `--ink-primary` | `#f2ece1` | Teks utama dan angka | 15.89:1 (`#141210`), 14.88:1 (`#1c1916`), 13.76:1 (`#24201c`) |
| `--ink-muted` | `#b8afa2` | Label sekunder dan keterangan | 8.62:1 (`#141210`), 8.08:1 (`#1c1916`), 7.46:1 (`#24201c`) |
| `--border-subtle` | `#35302a` | Garis pemisah struktural non-interaktif | Pemisah ruang |
| `--border-control` | `#7c7266` | Batas input, tombol sekunder, dan switch | 3.97:1 (`#141210`), 3.71:1 (`#1c1916`), 3.43:1 (`#24201c`) (>= 3:1) |
| `--accent-amber` | `#f0a830` | Satu aksen utama (CTA, penanda aktif, fokus) | 9.21:1 terhadap `#141210` |
| `--status-danger` | `#ff7a6b` | Status blokir / error | 6.87:1 (`#1c1916`), 6.67:1 (`#2b1715`) |
| `--status-ok` | `#6fd08c` | Status bersih / sukses | 9.23:1 (`#1c1916`), 8.55:1 (`#142419`) |

## Tipografi Lokal

- **Judul layar (`Newsreader`, serif)**: memberi karakter editorial yang jelas pada kepala layar dan identitas produk (R-06).
- **Antarmuka & tabel (`IBM Plex Sans`, humanist grotesk)**: menjaga keterbacaan tabel rapat, label formulir, dan angka metrik (R-06).
- **Data teknis (`IBM Plex Mono`, monospace)**: khusus untuk regex RE2, placeholder `<EMAIL_001>`, perintah CLI, dan JSON konfigurasi MCP (R-06).

## Ikonografi Sidebar & Kontrol (`lucide-react`, R-04 & R-37)

Sesuai instruksi eksplisit pemilik produk dan spesifikasi masterplan, navigasi sidebar memakai `lucide-react` dengan ketebalan garis seragam `strokeWidth={1.75}` (tanpa ikon dekoratif seperti sparkle/star/lightning). Alasan relevansi tiap ikon:

- `Activity` (Ringkasan): melambangkan denyut trafik pemindaian 24 jam.
- `ScanText` (Playground): melambangkan pemeriksaan dan penyamaran teks secara langsung.
- `History` (Audit Log): melambangkan riwayat kejadian berurutan waktu.
- `SlidersHorizontal` (Policy): melambangkan tuas pengaturan tindakan per kategori.
- `Regex` (Custom Regex): simbol standar ekspresi reguler (`.*`).
- `Ban` (Blocked Words): melambangkan kata atau frasa yang dilarang lewat.
- `Unplug` / `Blocks` (`Blocks` untuk MCP & Akun): melambangkan modul integrasi tool MCP ke klien AI.
- Ikon fungsional kontrol: `PanelLeftClose` / `PanelLeftOpen` (lipat sidebar), `Menu` / `X` (drawer seluler), `Eye` / `EyeOff` (visibilitas sandi), `Copy` / `Check` (salin teks), `LogOut` (keluar sesi), `RefreshCw` (muat ulang data), `Plus` / `Download` / `ArchiveRestore` (buat snapshot, ekspor YAML, dan pulihkan backup).

## Alasan Satu Baris Keputusan Utama (R-31)

- **Warna arang hangat + satu amber**: nyaman dibaca berdampingan dengan terminal gelap dan mengarahkan mata hanya ke satu aksi utama per layar.
- **Tata letak ringkas berbasis keputusan**: membuang subjudul panjang dan menaruh metrik, grafik, editor, serta tabel sejajar dalam kisi proporsional.
- **Tipografi serif + grotesk teknis + mono fungsional**: membedakan judul halaman, label UI, dan string teknis tanpa mengandalkan ukuran berlebihan.
- **Spasi terukur (kompak di dalam tabel, lega antar-seksi)**: menjaga kepadatan informasi tanpa membuat elemen berdesakan di tablet maupun ponsel.
- **Panel berbatas garis tegas tanpa bayangan kartu**: bayangan hanya dipakai pada modal dan drawer seluler yang benar-benar melayang di atas halaman (R-12).
- **Ikon `lucide-react` terbatas pada navigasi dan tombol aksi fungsional**: menjaga pengenalan cepat saat sidebar dilipat menjadi mode ikon tanpa memenuhi isi halaman dengan ornamen (R-04).

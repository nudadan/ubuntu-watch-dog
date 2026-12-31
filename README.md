# WatchDog — Linux Application Firewall & AI Network Traffic Monitor

**WatchDog** adalah *application firewall* bergaya OpenSnitch untuk desktop Linux (Ubuntu / GNOME Wayland) yang mengawasi setiap koneksi jaringan **masuk (Inbound)** maupun **keluar (Outbound)** secara *real-time* di level kernel (`NFQUEUE` + `nftables`), dilengkapi **Auto-Pilot cerdas**, **Database Threat Intelligence (70.000+ IOC)**, **AI Risk Analyst (Google Gemini API + Heuristik Lokal)**, dan **ikon Systray GNOME native**.

---

## Fitur Utama

### 1. Engine Daemon Rust (`watchdogd`)
- **Intersepsi Kernel IN/OUT (`NFQUEUE` + `nftables`)**: Klien Netlink `AF_NETLINK` / `NETLINK_NETFILTER` murni di Rust pada tabel terisolasi `table inet watchdog` (`queue num 5744 bypass` sehingga jaringan tidak pernah *blackhole* bila daemon berhenti).
- **Passive DNS Tap (`queue 5745`) & TLS SNI**: Menangkap pemetaan `IP → Domain` langsung dari balasan DNS secara non-blocking dan mengekstrak TLS SNI sehingga nama domain langsung tampil sejak paket `SYN` pertama.
- **Forensik Proses Lengkap**:
  - Nama proses, PID, PPID, dan **silsilah proses (Parent Tree)** hingga `systemd`
  - Path executable + deteksi **`(deleted)` binary**
  - Argumen command-line lengkap & working directory (`cwd`)
  - User/UID & Group/GID
  - Fingerprint **SHA-256** binary (di-cache per inode+mtime)
  - Pemilik paket sistem **`dpkg`** (di-cache)
- **Enrichment Tujuan**:
  - Klasifikasi jaringan (Loopback, LAN RFC1918, CGNAT, Link-Local, Public Internet)
  - Layanan port (`/etc/services`), Reverse DNS (PTR), serta **GeoIP / ASN / ISP / Negara** via socket bertanda `SO_MARK = 0x5744` (bebas loop firewall) dengan cache SQLite.
- **5 Mode Operasi**:
  - **`Auto-Pilot (Cerdas)`** *(default)*: Auto-Allow layanan inti OS, broadcast LAN aman, dan aplikasi terverifikasi berisiko rendah; Auto-Block ancaman Threat Intelligence terkonfirmasi; AI meninjau trafik ambigu; popup hanya muncul pada risiko tinggi atau saat AI ragu.
  - **`Smart Guard (Seimbang)`**: Auto-Allow risiko rendah terverifikasi, tanya pengguna pada risiko Sedang & Tinggi.
  - **`Interaktif Penuh (Ketat)`**: Tanya pengguna untuk setiap koneksi baru dengan fail-safe auto-deny saat timeout.
  - **`Monitor (Audit)`**: Catat seluruh trafik tanpa memblokir.
  - **`Jeda (Paused)`**: Hapus sementara hook `nftables`.
- **Database Threat Intelligence (5 Feed Terbuka Tanpa API Key)**:
  - **Abuse.ch Feodo C2** (Botnet C2 IPs)
  - **Spamhaus DROP** (CIDR cybercrime / hijacked netblocks)
  - **Emerging Threats Compromised IPs**
  - **Phishing Army** (domain phishing aktif)
  - **HaGeZi Threat Intelligence Feeds (TIF Mini)** (domain malware/C2/phishing)
  - Tersimpan lokal di SQLite WAL & disinkronkan melalui socket `SO_MARK = 0x5744`.
- **AI Risk Analyst**:
  - Integrasi **Google Gemini Interactions API** (`gemini-3.8-flash` dengan *structured JSON output* + cache SQLite) yang menjelaskan koneksi dalam Bahasa Indonesia awam beserta skor risiko (`0–100`) dan rekomendasi keputusan.
  - Otomatis *fallback* ke **WatchDog Heuristic Analyst (Lokal)** bila tanpa API key atau sedang offline.

### 2. Antarmuka Desktop Native GTK4 / Libadwaita (`watchdog-ui`)
- **Ikon Systray Native GNOME** (`StatusNotifierItem` + `DBusMenu`) di taskbar pojok kanan atas — mendukung *close-to-tray*, tombol sembunyikan (`↓`), menu ganti mode cepat, dan `--minimized` saat login.
- **Popup Peringatan Interaktif** dengan timer pintar (default 60 detik / opsi manual `0`, **auto-pause** saat scroll/membaca detail, tombol `⏸ Tahan Timer` & `+60 detik`, serta auto-resolve antrean saat aturan dibuat).
- **Dashboard 4 Tab**: **Trafik** (live stream + filter + inspektor forensik), **Aturan** (CRUD + wildcard `*.example.com` + ekspor JSON), **Aplikasi** (ringkasan & kontrol cepat), dan **Pengaturan** (Startup/Login autostart, Threat Intel sync, Gemini API Key, kebijakan timeout).

---

## Persyaratan Sistem (Ubuntu / Debian)
- Linux kernel dengan dukungan `nftables` & `nfnetlink_queue` (`nft`, `libsqlite3.so.0`)
- Rust toolchain (`rustc`, `cargo`) untuk membangun `watchdogd`
- Python 3 + `python3-gi`, `gir1.2-gtk-4.0`, `gir1.2-adw-1`

---

## Instalasi & Menjalankan

### 1. Instalasi Sistem Penuh (Direkomendasikan — `systemd` + App Launcher + Autostart)
```bash
./scripts/install-system.sh --enable-boot
watchdog-ui
```
Setelah berjalan, buka tab **Pengaturan** untuk mengaktifkan:
- **Jalankan WatchDog UI otomatis saat Login** & **Mulai tersembunyi di Systray (`--minimized`)**
- *(Opsional)* Masukkan **Gemini API Key** Anda (dari `aistudio.google.com/apikey`) untuk analisis AI cloud.

### 2. Menjalankan Langsung dari Repositori (Mode Live)
```bash
./scripts/run-live.sh
# atau mulai langsung tersembunyi di Systray:
./scripts/run-live.sh --minimized
# atau restart daemon & buka UI:
./scripts/run-live.sh --restart
```

### 3. Mode Demo / Simulasi (Tanpa Root)
```bash
./scripts/run-demo.sh
```

---

## Struktur Proyek
```text
WatchDog/
├── watchdogd/                  # Daemon firewall Rust (NFQUEUE, nftables, forensik, SQLite, Threat Intel, AI)
├── watchdog-ui/watchdog_ui/    # Antarmuka desktop GTK4/Libadwaita & GNOME Systray
├── packaging/                  # systemd unit, desktop entry, & ikon SVG
└── scripts/                    # Skrip launcher (run-live, run-demo, run-daemon, run-ui, install-system)
```

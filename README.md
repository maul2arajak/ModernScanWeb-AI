```text
  __  __           _                  ____                  __        __   _                 _      ___ 
 |  \/  | ___   __| | ___ _ __ _ __  / ___|  ___ __ _ _ __  \ \      / /__| |__             / \    |_ _|
 | |\/| |/ _ \ / _` |/ _ \ '__| '_ \ \___ \ / __/ _` | '_ \  \ \ /\ / / _ \ '_ \   _____   / _ \    | | 
 | |  | | (_) | (_| |  __/ |  | | | | ___) | (_| (_| | | | |  \ V  V /  __/ |_) | |_____| / ___ \   | | 
 |_|  |_|\___/ \__,_|\___|_|  |_| |_||____/ \___\__,_|_| |_|   \_/\_/ \___|_.__/         /_/   \_\ |___|
 =======================================================================================================
                                   Alat Cek Keamanan Website
```

# ModernScanWeb-AI (Open-Source Local Edition)

**ModernScanWeb-AI** adalah alat audit keamanan website berbasis **Dashboard Web (FastAPI + SQLite)** dan **CLI (`modernscan.py`)** yang bersifat **open-source** dan berjalan **100% lokal** di perangkat Anda (Kali Linux, Ubuntu, macOS, Windows, atau Docker) tanpa perlu membuat akun/login.

Dilengkapi **19 pemeriksaan bawaan (pasif)**, integrasi opsional dengan berbagai tool pentest/keamanan eksternal, **6 format ekspor laporan** (termasuk **HTML Dark Mode**), **mode Stop Scan**, serta **Asisten Analisis AI berbasis Google Gemini (BYOK — *Bring Your Own Key*)** untuk membantu validasi *false positive*, korelasi risiko, dan konsultasi perbaikan secara interaktif.

> **Peringatan Etika:** Gunakan ModernScanWeb-AI **hanya pada website, lab lokal, atau sistem milik sendiri yang sudah memiliki izin tertulis**. Nilai **A+** atau **"tidak ada temuan"** bukan jaminan website aman sepenuhnya.

---

## Tampilan & Hasil Program

### 1. Dashboard Web, Kontrol Stop Scan & Tabel Temuan + Triage
![Dashboard Cek Website dan Hasil Pemeriksaan](docs/screenshots/01-dashboard-hasil-scan.png)

### 2. Asisten Analisis AI (Gemini BYOK), Triage 1-Klik & Chat Multi-Mode
![Asisten Analisis AI Gemini BYOK dan Chat Interaktif](docs/screenshots/02-asisten-ai-gemini.png)

### 3. Laporan HTML Mandiri (Dark Mode & Siap Cetak PDF)
![Laporan HTML Dark Mode ModernScanWeb-AI](docs/screenshots/03-laporan-html-dark-mode.png)

*(Ketiga gambar di atas dirender langsung dari antarmuka asli dan generator laporan HTML ModernScanWeb-AI menggunakan data simulasi `demo-shop.contoh.test`.)*

---

## Apa Saja Isi Program Ini?

### 1. Pemeriksaan Bawaan / Pasif (19 Fungsi di `engine/checks/`)
Berjalan langsung dengan Python tanpa perlu memasang tool eksternal:
- **HTTP & Header Keamanan (`http_headers/`):** HSTS, CSP, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, header usang, keamanan cookie (`HttpOnly`, `Secure`, `SameSite`), deteksi WAF/CDN, teknologi, dan SRI.
- **SSL/TLS & Redirect (`tls.py`):** Validitas & masa berlaku sertifikat, protokol usang (TLS 1.0/1.1), cipher lemah, dan pengalihan HTTP ke HTTPS.
- **CORS & Metode HTTP (`cors.py`):** Refleksi header `Origin` bersama `Access-Control-Allow-Credentials`, serta metode berisiko (`TRACE`, `PUT`, `DELETE`).
- **Audit Kebijakan & Kebersihan Sesi (`policy_hygiene.py`):** Audit CSP lebih dalam (`unsafe-inline`, wildcard), koneksi WebSocket tak terenkripsi (`ws://`), cache halaman terautentikasi, dan indikasi CNAME takeover.
- **Keamanan API Pasif (`api_security.py`):** Deteksi GraphQL Introspection/batching, dokumentasi OpenAPI/Swagger terbuka, dan pemeriksaan struktur JWT pasif.
- **JS Secrets & Frontend Recon (`js_secrets.py`):** Deteksi pola kebocoran API key/secret, source map (`.js.map`), dan daftar endpoint di berkas JavaScript publik.
- **Perayap Situs (`crawler/`):** Crawling tautan internal & `sitemap.xml` (default maks. 300 halaman / kedalaman 5 / 240 detik), deteksi halaman login, serta dukungan login terautentikasi di CLI.
- **Berkas & Endpoint Sensitif (`paths.py`):** Pemeriksaan pasif untuk `.env`, `.git`, backup, `phpinfo`, dump SQL, dll.
- **Email & DNS (`dns_checks.py`):** SPF, DMARC, DKIM (selector umum), MTA-STS, DNSSEC, CAA, dan NS.
- **Form, Konten Eksternal & Software (`forms.py`, `external.py`, `software/`):** Token CSRF pada form, mixed content, indikasi rate limit, iframe tanpa sandbox, `target="_blank"`, versi CMS/pustaka JS usang (OSV.dev), server EOL, dan email terbuka.
- **Kepatuhan, SEO, Cloaking & Error (`compliance.py`, `seo.py`, `cloaking.py`, `errors.py`):** Indikasi awal GDPR/PCI DSS, `robots.txt`/`sitemap.xml`/`security.txt`/directory listing, perbandingan respons Browser vs Googlebot, serta kebocoran pesan error/stack trace.

### 2. Integrasi Tool Eksternal (Opsional di `engine/alat/`)
Jika terpasang di sistem Anda (mis. di Kali Linux via `./install_tools.sh`), ModernScanWeb-AI otomatis mengorkestrasi dan mem-parsing hasilnya. Tool yang tidak terpasang otomatis **dilewati** dan dicatat sebagai cakupan *tidak lengkap* (tidak pernah dianggap lulus palsu):
- **Web & Jaringan:** `httpx`, `naabu`, `nmap`, `nikto`, `wapiti`, `nuclei`, `sqlmap`, `dalfox`, `katana`, `arjun`, `ffuf`, `feroxbuster`, `testssl.sh`, `sslscan`, `sslyze`, `subfinder`, `dnsrecon`, `wpscan`, `OWASP ZAP` (via Docker), `Burp Suite`, dan `schemathesis` (`--openapi`).
- **Audit Kode & Container (khusus CLI `--code` / `--image`):** `trivy`, `semgrep`, `gitleaks`, `trufflehog`, `osv-scanner`, `syft`, dan `grype`.

### 3. Dashboard Web Lokal (`app/` & `static/`)
- **Kontrol Scan Lengkap & Mode Stop Scan:** Pilih mode (`Cek Cepat`, `Cek Web`, `SQLMap`, `Cek Lengkap`, `Cek Teliti`), opsi *Authenticated Scan* (Session Cookie & Custom Header sementara, tidak disimpan ke DB/log), serta tombol **Stop Scan** (`POST /api/scans/{job_id}/stop`) untuk menghentikan pemindaian dan seluruh proses anaknya kapan saja.
- **Skor, 12 Kategori, Diff & Triage:** Skor 0–100 (Grade `A+`–`F`), grafik tren skor historis, perbandingan otomatis dengan hasil scan sebelumnya pada target yang sama, filter pencarian temuan, dan status triage (`Open`, `In Progress`, `Fixed`, `False Positive`, `Accepted Risk`).
- **6 Format Ekspor:** **HTML (Dark Mode)**, **JSON**, **CSV** (aman dari *CSV injection*), **SARIF 2.1.0** (GitHub Code Scanning / CI), **SIEM / ECS NDJSON**, dan **TXT**.
- **Riwayat Lokal SQLite:** Simpan, buka ulang, atau hapus riwayat scan secara lokal tanpa server database tambahan.

### 4. Asisten Analisis AI — Google Gemini BYOK (`app/ai_gemini.py` & `static/js/ai.js`)
- **Bring Your Own Key (BYOK):** Tempel API Key Gemini gratis/berbayar milik sendiri dari Google AI Studio. Key bisa disimpan di **browser (`localStorage`)**, **file lokal (`database/.gemini_key`, diabaikan Git)**, atau **`.env`**.
- **Dukungan Model Gemini 3.x + Deteksi Dinamis:** Bawaan memakai **`gemini-3.5-flash-lite`** (serta `gemini-3.8-flash`, `gemini-3.5-flash`, `gemini-3.1-pro-preview`) dan dapat memuat daftar model aktif langsung dari API Key Anda (`POST /api/ai/models`).
- **Privasi & Sensor Otomatis:** Sebelum konteks scan dikirim ke Google Gemini, server lokal menyensor otomatis pola sensitif (*cookie*, token JWT, *API key*, *private key*, header `Authorization`, dan *password*).
- **Analisis Terstruktur & Triage 1-Klik:** Menghasilkan ringkasan eksekutif, deteksi stack, urutan prioritas perbaikan + contoh kode siap salin, korelasi risiko (*attack chain*), penilaian valid/*false positive* dengan tombol **Terapkan Triage 1-klik**, serta cache lokal hemat kuota.
- **Chat Interaktif 4 Mode Tampilan:** Bisa dipakai dalam mode **Normal** (tinggi bisa ditarik), **Minimize (`—`)**, **Kotak Mengambang (`[>_]`)** agar tetap terlihat saat scroll hasil scan, atau **Layar Penuh (`↖↘` / `Esc`)** ala antarmuka Gemini AI lengkap dengan tombol ukuran huruf **`A-` / `A+`**.

---

## Kelebihan & Kekurangan (Secara Jujur)

### Kelebihan
1. **Terpadu & Berjalan Lokal:** Menggabungkan 19 cek pasif, 20+ tool eksternal, pelaporan 6 format, dan analisis AI dalam satu antarmuka berbahasa Indonesia tanpa akun atau langganan berbayar.
2. **Transparan Soal Cakupan:** Tes yang tidak bisa dijalankan diberi status **dilewati** (bukan lulus palsu), dan tool yang gagal/tidak terpasang dilaporkan eksplisit sebagai pemindaian *tidak lengkap*.
3. **Privasi BYOK Terjaga:** API Key Gemini tidak pernah masuk database scan atau laporan ekspor, serta data sensitif disensor otomatis sebelum dikirim ke AI.
4. **Siap Dipakai Developer & Tim:** Mendukung ekspor SARIF (CI/CD), SIEM/ECS, HTML Dark Mode siap kirim, diff antar-scan, triage temuan, serta mode Stop Scan untuk membatalkan proses berat dengan bersih.
5. **Teruji Otomatis:** Dilengkapi suite unit test `pytest` + linting `ruff` + audit keamanan kode `bandit` yang berjalan otomatis di GitHub Actions.

### Kekurangan & Keterbatasan
1. **Bukan Pengganti Penetration Test Manual:** Pemeriksaan otomatis tidak bisa memahami logika bisnis, menguji IDOR/privilege escalation lintas akun, atau memastikan tidak ada celah tersembunyi.
2. **Risiko *False Positive* & *False Negative*:** Deteksi berbasis pola/regex (seperti *JS secrets*, indikasi GDPR/PCI DSS, dan versi pustaka) bisa meleset—tetap butuh verifikasi manual.
3. **Tidak Merender JavaScript (Tanpa Headless Browser):** Crawler bawaan membaca HTML & `sitemap.xml`, sehingga aplikasi SPA murni yang seluruh halamannya dirender di sisi klien tidak tertelusuri sedalam browser asli (kecuali dibantu tool eksternal seperti `katana`).
4. **Kualitas Scan Mendalam Bergantung Tool Eksternal:** Pengujian injeksi (SQLi/XSS), audit cipher TLS mendalam, dan scanning CVE luas bergantung pada pemasangan tool seperti `nmap`, `nuclei`, `sqlmap`, `testssl.sh`, `dalfox`, dan `OWASP ZAP`.
5. **Fitur AI Bergantung Koneksi & Kuota API Key Pengguna:** Tanpa API Key Gemini atau saat kuota gratis Google sedang habis (*rate limit*), fitur AI tidak aktif (meski seluruh fitur scanner tetap berjalan penuh secara offline/lokal).
6. **Batasan Proteksi SSRF & Jaringan:** Pemblokiran alamat internal (`ALLOW_LOCAL_LAB=false`) baru berlaku di modul bawaan (belum mengikat tool eksternal) dan belum mencegah *DNS rebinding*. Koneksi dashboard default adalah HTTP biasa—jangan diekspos langsung ke internet publik tanpa reverse proxy HTTPS.
7. **Cakupan Fitur CLI vs Dashboard:** Opsi `--code`, `--image`, dan `--openapi` saat ini hanya tersedia lewat CLI (`modernscan.py`), belum di form dashboard web.

---

## Cakupan terhadap OWASP Top 10:2025

| OWASP Top 10:2025 | Pemeriksaan Otomatis di ModernScanWeb-AI | Tetap Harus Dicek Manual |
|---|---|---|
| **A01** Broken Access Control | Terbatas: berkas sensitif, token CSRF, CORS, endpoint JS | Hak akses antar pengguna (IDOR), eskalasi peran |
| **A02** Security Misconfiguration | Header keamanan, cookie, CORS, CSP, GraphQL/OpenAPI | Akun bawaan, mode debug internal, izin cloud |
| **A03** Software Supply Chain Failures | Versi pustaka/server publik (OSV.dev); lengkap via CLI `--code` | Proses build, integritas pipeline & vendor |
| **A04** Cryptographic Failures | TLS, sertifikat, redirect HTTPS, `ws://`, secret di JS | Hash kata sandi, enkripsi database/at-rest |
| **A05** Injection | Lewat tool eksternal (`sqlmap`, `dalfox`, `wapiti`, `nuclei`) | Validasi input kompleks & business logic |
| **A06** Insecure Design | Sangat terbatas: indikasi header rate limit | Desain arsitektur & penyalahgunaan alur bisnis |
| **A07** Authentication Failures | Terbatas: atribut cookie sesi, deteksi halaman login, JWT pasif | MFA, brute-force protection, manajemen sesi |
| **A08** Software or Data Integrity Failures | Terbatas: Subresource Integrity (SRI) | Verifikasi tanda tangan rilis & CI/CD |
| **A09** Security Logging & Alerting Failures | Tidak ada | Logging server, SIEM alerting, audit trail |
| **A10** Mishandling of Exceptional Conditions | Terbatas: kebocoran pesan error / stack trace | Perilaku *fail-open* dan ketahanan saat gagal |

---

## Cara Instalasi & Menjalankan

### Kali Linux / Ubuntu / macOS
```bash
git clone https://github.com/maul2arajak/ModernScanWeb-AI.git
cd ModernScanWeb-AI
chmod +x run_demo.sh modernscan.py install_tools.sh
./run_demo.sh
```
Buka di browser: **`http://127.0.0.1:8000`**  
*(Gunakan `./run_demo.sh --lan` bila ingin membuka dashboard dari browser host Windows ke VM Kali Linux.)*

### Windows
Jalankan **`run_demo.bat`** (klik dua kali atau lewat CMD), lalu buka **`http://127.0.0.1:8000`**.

### Docker
```bash
docker compose up --build
```
Lalu buka URL bertoken (`http://127.0.0.1:8000/?token=...`) yang muncul di `docker compose logs`.

### Tool Eksternal (Opsional — Kali/Ubuntu)
```bash
./install_tools.sh
```

### Pemakaian CLI (`modernscan.py`)
```bash
pip install -e .
modernscan contoh.com --builtin-only                  # hanya 19 pemeriksaan bawaan (pasif)
modernscan contoh.com --authorized -m web             # tambah tool eksternal (wajib izin)
modernscan contoh.com --authorized -m teliti          # audit mendalam (lama)
modernscan contoh.com --builtin-only --fail-on HIGH   # untuk gerbang CI/CD
modernscan --code ./proyek-anda                       # audit secret & dependensi kode lokal
```

---

## Struktur Proyek
```text
app/                Server web FastAPI (API scan, Stop Scan, Gemini BYOK, skor, SQLite)
engine/
  checks/           19 pemeriksaan bawaan pasif (satu file/folder per topik)
  alat/             Integrasi tool eksternal (nmap, nuclei, sqlmap, ZAP, dll.)
  katalog/          Katalog 12 kategori, evaluasi status tes, pemetaan CWE/OWASP
  laporan/          Generator laporan HTML (Dark Mode), JSON, Markdown, SARIF, webhook
  runner.py         Titik masuk CLI & penjadwal paralel
static/             Dashboard web (HTML, CSS Dark/Light, JS modular)
docs/               ARSITEKTUR.md, PERBANDINGAN.md, PORTOFOLIO.md, & screenshots/
tests/              Suite unit test (pytest)
```
Detail teknis & cara menambah modul pemeriksaan: [`docs/ARSITEKTUR.md`](docs/ARSITEKTUR.md) dan [`docs/PERBANDINGAN.md`](docs/PERBANDINGAN.md).

---

## Menjalankan Tes & Pemeriksaan Kualitas
```bash
pip install -r requirements.txt -r requirements-dev.txt -c constraints.txt
ruff check --select E9,F app engine tests
bandit -q -r app engine -lll
pytest -q --cov=app --cov=engine --cov-fail-under=70
```

## Lisensi & Kontribusi
Dirilis di bawah lisensi **MIT** ([`LICENSE`](LICENSE)). Lihat [`ETIKA_PENGGUNAAN.md`](ETIKA_PENGGUNAAN.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), dan [`SECURITY.md`](SECURITY.md).

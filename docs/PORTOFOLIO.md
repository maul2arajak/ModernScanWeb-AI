# ModernScanWeb — Panduan Portofolio Cybersecurity & DevSecOps

Dokumen ini merangkum arsitektur, fitur standar industri, contoh integrasi CI/CD & observability, serta metode benchmark akurasi untuk keperluan **portofolio kerja IT (AppSec / DevSecOps / Security Engineer / Backend)**.

---

## 1. Ringkasan Nilai Jual Proyek

**ModernScanWeb** adalah platform audit keamanan aplikasi web & API berbasis **Python (FastAPI + SQLAlchemy)** dan **Vanilla JS (CSP-Strict)** yang menggabungkan:

| Area Kompetensi IT | Implementasi Nyata di ModernScanWeb |
|---|---|
| **Application Security (AppSec)** | 12 kategori audit web, pemetaan **OWASP Top 10:2025** & **CWE**, modul **API Security** (GraphQL introspection/batching, OpenAPI/Swagger exposure, analisis JWT pasif), serta **Authenticated Scan** (Cookie & Custom Header). |
| **Workflow Tim Keamanan** | **Finding Triage** (`open`, `in_progress`, `fixed`, `false_positive`, `accepted_risk`), filter severity/status, perbandingan *diff* antar-scan, dan grafik tren skor historis. |
| **DevSecOps & CI/CD** | Ekspor standar **SARIF 2.1.0**, gerbang kegagalan `--fail-on`, **GitHub Action resmi** (`action.yml`), serta dukungan SAST/SCA/SBOM (`semgrep`, `trufflehog`, `osv-scanner`, `syft`, `grype`, `trivy`). |
| **Secure Coding & Backend** | Proteksi **SSRF** pada modul bawaan, pencegahan **command injection** (subprocess arglist tanpa shell), pencegahan **CRLF/header injection**, pencegahan **CSV injection**, dan **Content-Security-Policy (CSP)** ketat. |
| **Observability & SRE** | Endpoint `GET /health` (liveness + cek DB) dan `GET /metrics` (format **Prometheus** untuk Grafana/Kubernetes). |
| **AI Security Assistant (BYOK)** | Integrasi **Google Gemini API (Bring Your Own Key)** tanpa dependency tambahan: penyimpanan key fleksibel (`localStorage` browser via header `X-Gemini-Api-Key` atau file lokal `0o600`), **sensor/redaction otomatis** terhadap JWT/cookie/password/API key sebelum keluar ke cloud, validasi *false positive* + **triage 1-klik**, deteksi *attack chain*, cache lokal, dan chat tanya-jawab berbasis bukti scan (100% CSP-strict & XSS-safe). |
| **Pelaporan Eksekutif** | Laporan HTML berkontras tinggi dengan dukungan `@media print` (siap simpan sebagai **PDF Eksekutif**), plus JSON, CSV, SARIF, dan TXT. |

---

## 2. Contoh Integrasi CI/CD (GitHub Actions + Code Scanning)

Tambahkan workflow berikut di `.github/workflows/security-scan.yml` pada repositori target staging Anda:

```yaml
name: Security Audit (ModernScanWeb)

on:
  push:
    branches: [main]
  schedule:
    - cron: "0 2 * * 1" # Setiap Senin pukul 02:00 UTC

jobs:
  dast:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - name: Jalankan ModernScanWeb
        uses: maul2arajak/ModernScanWeb@main
        with:
          target: https://staging.domain-anda.com
          mode: fast
          builtin-only: "true"
          fail-on: HIGH
          output-dir: modernscan-reports

      - name: Unggah SARIF ke GitHub Security
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: modernscan-reports/
```

---

## 3. Monitoring Produksi (Prometheus & Health Check)

- **Health Check:** `GET /health` mengembalikan status aplikasi, koneksi database, dan `uptime_seconds` (dapat dipakai langsung pada `HEALTHCHECK` Docker / `livenessProbe` Kubernetes).
- **Prometheus Scrape:** Tambahkan konfigurasi berikut di `prometheus.yml`:

```yaml
scrape_configs:
  - job_name: "modernscanweb"
    metrics_path: "/metrics"
    static_configs:
      - targets: ["127.0.0.1:8000"]
```

Metrik yang diekspos:
- `modernscan_uptime_seconds`
- `modernscan_scans_total`
- `modernscan_scans_by_status{status="..."}`
- `modernscan_findings_total`
- `modernscan_findings_by_severity{severity="..."}`

---

## 4. Panduan Benchmark Akurasi (Nilai Plus Saat Wawancara Kerja)

Perekrut bidang *Cybersecurity* sangat menghargai bukti pengukuran akurasi terhadap aplikasi rentan standar industri. Jalankan lab lokal secara legal lalu catat hasilnya:

1. **Jalankan OWASP Juice Shop secara lokal:**
   ```bash
   docker run --rm -p 3000:3000 bkimminich/juice-shop
   ```
2. **Jalankan ModernScanWeb terhadap lab lokal:**
   ```bash
   python modernscan.py http://127.0.0.1:3000 --builtin-only --authorized -o reports/benchmark-juiceshop
   ```
3. **Dokumentasikan hasil pengukuran:**
   - Catat skor, jumlah temuan per severity, waktu eksekusi, serta klasifikasi **True Positive** vs **False Positive** menggunakan fitur **Triage** di dashboard.
   - Lampirkan tangkapan layar dashboard (Mode Terang & Mode Gelap), grafik tren skor, dan contoh laporan PDF/SARIF di README GitHub Anda.

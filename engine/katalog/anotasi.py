"""Memberi tiap temuan kategori, id tes, dan status tampilan (in-place)."""

import re

from engine.config import (
    M_CLOAKING, M_COMPLIANCE, M_CORS, M_CRAWLER, M_DNS, M_DNSSEC, M_DORK, M_ERRORS, M_EXTERNAL,
    M_FORMS, M_HTTP, M_PATHS, M_SEO, M_SOFTWARE, M_TLS,
)
from engine.cwe import tambah_cwe

from .kategori import KATEGORI_LAINNYA
from .status import INFORMASI, SEVERITY_KE_STATUS
from .tes import TES

POLA_TES = {t.id: re.compile(t.pola, re.I) for t in TES if t.pola}

# Kategori bawaan tiap modul, dipakai bila temuan tidak cocok dengan tes mana pun.
KATEGORI_MODUL = {
    M_ERRORS: "error", M_TLS: "enkripsi", M_HTTP: "header", M_CORS: "header", M_PATHS: "file-direktori",
    M_DORK: "file-direktori", M_DNS: "email", M_DNSSEC: "dns", M_FORMS: "perangkat-lunak",
    M_COMPLIANCE: "kepatuhan", M_CLOAKING: "cloaking", M_SEO: "mesin-pencari",
    M_EXTERNAL: "konten-eksternal", M_SOFTWARE: "perangkat-lunak", M_CRAWLER: "file-direktori",
}

# Temuan crawler dipetakan menurut jenisnya, bukan semuanya ke "file-direktori": cookie jatuh ke kategori cookie,
# header ke header, dst. Urutan penting: aturan pertama yang cocok dipakai.
ATURAN_KATEGORI_CRAWLER = (
    (re.compile(r"^Cookie sesi", re.I), "cookie"),
    (re.compile(r"tanpa (?:X-Content-Type-Options|X-Frame-Options|Content-Security-Policy)|dapat di-iframe", re.I), "header"),
    (re.compile(r"HTTP polos|dilayani lewat HTTP|mengirim data ke http://", re.I), "enkripsi"),
    (re.compile(r"form|CSRF|login|auth|terproteksi|method", re.I), "perangkat-lunak"),
)


def kategori_crawler(detail):
    """Kategori skor untuk satu temuan modul crawler berdasarkan teksnya."""
    for pola, kategori in ATURAN_KATEGORI_CRAWLER:
        if pola.search(detail or ""):
            return kategori
    return "perangkat-lunak"  # info umum (jumlah halaman, batas crawl) bukan temuan berkas/folder


def status_dari_severity(severity):
    return SEVERITY_KE_STATUS.get(str(severity).upper(), INFORMASI)


def anotasi_temuan(findings):
    """Tambahkan 'category', 'test_id', dan 'status' ke tiap temuan (in-place)."""
    for f in findings:
        f["status"] = status_dari_severity(f.get("severity"))
        f["category"] = KATEGORI_MODUL.get(f.get("module"), KATEGORI_LAINNYA)
        if f.get("module") == M_CRAWLER:
            f["category"] = kategori_crawler(f.get("detail", ""))
        f["test_id"] = None
        for t in TES:
            if t.modul == f.get("module") and t.id in POLA_TES and POLA_TES[t.id].search(f.get("detail", "")):
                f["category"], f["test_id"] = t.kategori, t.id
                break
    tambah_cwe(findings)
    return findings

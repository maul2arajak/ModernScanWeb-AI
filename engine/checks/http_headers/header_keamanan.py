"""Header keamanan: HSTS, CSP, anti-clickjacking, nosniff, Referrer/Permissions-Policy, kebocoran versi server, header usang."""

import re

from engine.config import M_HTTP, SECURITY_HEADERS
from engine.http_client import mk

TIDAK_TERDETEKSI = "Tidak terdeteksi"
HSTS_MIN_DETIK = 15552000  # 180 hari

# Header keamanan yang sudah usang: tidak lagi berguna atau malah berisiko.
HEADER_USANG = {
    "X-XSS-Protection": "filter XSS browser sudah dihapus dari browser modern dan pernah menimbulkan celah",
    "Expect-CT": "Certificate Transparency sudah wajib di browser modern; header ini dihapus",
    "Public-Key-Pins": "HPKP sudah dihapus dari browser karena berisiko mengunci situs sendiri",
    "Feature-Policy": "sudah digantikan standar yang lebih baru",
}

_CSP_UNSAFE = re.compile(r"(script-src|default-src)[^;]*'unsafe-(inline|eval)'", re.I)
_CSP_LONGGAR = re.compile(r"(script-src|default-src)[^;]*(?:\s|^)(\*|https?:|data:)(?:\s|;|$)", re.I)


def baris_ringkasan(r, h, server, powered):
    """Bagian atas laporan modul: URL akhir, status, server, dan daftar header keamanan yang ada/hilang."""
    baris = [f"Final URL      : {r.url}", f"Status Code    : {r.status}", f"Server         : {server}",
             f"X-Powered-By   : {powered}", "", "[Security Headers]"]
    for nama in SECURITY_HEADERS:
        nilai = h.get(nama)
        baris.append(f"  [OK]      {nama}: {nilai}" if nilai else f"  [MISSING] {nama}")
    return baris


def _cek_hsts(h):
    hsts = h.get("Strict-Transport-Security")
    if not hsts:
        return [mk("MEDIUM", M_HTTP, "Header keamanan hilang: Strict-Transport-Security",
                   "Tambahkan: Strict-Transport-Security: max-age=31536000; includeSubDomains")]
    m = re.search(r"max-age=(\d+)", hsts, re.I)
    if not m or int(m.group(1)) < HSTS_MIN_DETIK:
        return [mk("LOW", M_HTTP, f"HSTS max-age terlalu pendek: {hsts}",
                   "Gunakan max-age minimal 15552000 (180 hari), idealnya 31536000.")]
    return []


def _cek_csp(csp):
    if not csp:
        return [mk("MEDIUM", M_HTTP, "Header keamanan hilang: Content-Security-Policy",
                   "Mulai dengan CSP ketat (default-src 'self') dan longgarkan seperlunya; mitigasi XSS.")]
    if _CSP_UNSAFE.search(csp):
        return [mk("LOW", M_HTTP, "CSP mengizinkan 'unsafe-inline'/'unsafe-eval' pada script",
                   "Gunakan nonce atau hash untuk script inline.")]
    return []


def _cek_perlindungan_browser(h, csp):
    temuan = []
    if not h.get("X-Frame-Options") and not (csp and "frame-ancestors" in csp.lower()):
        temuan.append(mk("LOW", M_HTTP, "Tidak ada perlindungan clickjacking (X-Frame-Options / frame-ancestors)",
                         "Tambahkan X-Frame-Options: DENY atau CSP frame-ancestors 'none'."))
    if (h.get("X-Content-Type-Options") or "").lower() != "nosniff":
        temuan.append(mk("LOW", M_HTTP, "X-Content-Type-Options: nosniff tidak diset",
                         "Tambahkan header X-Content-Type-Options: nosniff."))
    if not h.get("Referrer-Policy"):
        temuan.append(mk("LOW", M_HTTP, "Header keamanan hilang: Referrer-Policy",
                         "Tambahkan: Referrer-Policy: strict-origin-when-cross-origin (atau no-referrer)."))
    if not h.get("Permissions-Policy"):
        temuan.append(mk("INFO", M_HTTP, "Header Permissions-Policy tidak diset",
                         "Batasi fitur browser yang tidak dipakai, mis. Permissions-Policy: camera=(), microphone=(), geolocation=()."))
    return temuan


def _cek_csp_longgar(csp):
    if csp and _CSP_LONGGAR.search(csp):
        return [mk("LOW", M_HTTP, "CSP terlalu longgar: script-src/default-src memakai wildcard atau skema umum",
                   "Ganti wildcard (*, https:, data:) dengan daftar host yang eksplisit, nonce, atau hash.")]
    return []


def _cek_kebocoran_versi(server, powered):
    temuan = []
    if server != TIDAK_TERDETEKSI and re.search(r"\d", server):
        temuan.append(mk("LOW", M_HTTP, f"Versi server terungkap di header: {server}",
                         "Sembunyikan versi (nginx: server_tokens off; Apache: ServerTokens Prod)."))
    if powered != TIDAK_TERDETEKSI:
        temuan.append(mk("LOW", M_HTTP, f"X-Powered-By terungkap: {powered}",
                         "Hapus header X-Powered-By dari konfigurasi framework/server."))
    return temuan


def periksa_header(h, is_https, server, powered):
    """Temuan dari header keamanan utama (urutan tetap: HSTS, CSP, perlindungan browser, CSP longgar, versi)."""
    csp = h.get("Content-Security-Policy")
    temuan = _cek_hsts(h) if is_https else []
    temuan += _cek_csp(csp)
    temuan += _cek_perlindungan_browser(h, csp)
    temuan += _cek_csp_longgar(csp)
    temuan += _cek_kebocoran_versi(server, powered)
    return temuan


def periksa_header_usang(h):
    """(baris_laporan, temuan) untuk header keamanan yang sudah usang."""
    baris, temuan = [], []
    for nama in (n for n in HEADER_USANG if h.get(n)):
        baris.append(f"  [USANG]   {nama}: {h.get(nama)}")
        temuan.append(mk("INFO", M_HTTP, f"Header keamanan usang dipakai: {nama} ({HEADER_USANG[nama]})",
                         f"Hapus header {nama}; andalkan Content-Security-Policy dan header modern lain."))
    return baris, temuan

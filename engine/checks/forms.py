"""Pemeriksaan form/CSRF, mixed content, dan indikasi rate limiting."""

import re
import time
import urllib.parse

from engine.config import M_FORMS
from engine.http_client import fetch_url, mk, result

_MIXED_AKTIF = re.compile(r'<(?:script|iframe|link)\b[^>]+(?:src|href)=["\'](http://[^"\']+)["\']', re.I)
_MIXED_PASIF = re.compile(r'<img\b[^>]+src=["\'](http://[^"\']+)["\']', re.I)
_POLA_CSRF = re.compile(r'name=["\'][^"\']*(csrf|xsrf|_token|authenticity_token|nonce|__requestverificationtoken)[^"\']*["\']', re.I)
_FORM = re.compile(r"<form\b([^>]*)>([\s\S]*?)</form>", re.I)


def _contoh(daftar):
    """Maksimal 3 URL unik, diurutkan, untuk ditampilkan di pesan temuan."""
    return ", ".join(sorted(set(daftar))[:3])


def _periksa_mixed_content(body, hasil):
    """Aset HTTP di halaman HTTPS. `hasil` = (baris, temuan) yang diisi di tempat."""
    baris, temuan = hasil
    aktif, pasif = _MIXED_AKTIF.findall(body), _MIXED_PASIF.findall(body)
    if aktif:
        baris.append(f"  [WARN]    Mixed Content aktif (script/css/iframe HTTP): {len(aktif)}")
        temuan.append(mk("MEDIUM", M_FORMS, f"Mixed Content aktif ditemukan di halaman HTTPS: {_contoh(aktif)}",
                         "Ubah seluruh URL script, stylesheet, dan iframe menjadi https:// agar tidak bisa disisipi kode berbahaya di jaringan."))
    if pasif:
        baris.append(f"  [INFO]    Mixed Content pasif (gambar HTTP): {len(pasif)}")
        temuan.append(mk("LOW", M_FORMS, f"Mixed Content gambar (HTTP) ditemukan di halaman HTTPS: {_contoh(pasif)}",
                         "Ganti seluruh tautan gambar ke https:// untuk menjaga integritas halaman HTTPS."))
    if not aktif and not pasif:
        baris.append("  [OK]      Mixed Content: Tidak ditemukan aset HTTP pada halaman HTTPS")


def _hitung_masalah_form(body, is_https):
    """(jumlah form, form POST tanpa token CSRF, form yang mengirim data lewat HTTP polos)."""
    forms = _FORM.findall(body)
    csrf_hilang = tidak_aman = 0
    for attrs, isi in forms:
        m_method = re.search(r'method=["\']?([a-zA-Z]+)', attrs, re.I)
        method = m_method.group(1).upper() if m_method else "GET"
        m_action = re.search(r'action=["\']([^"\']*)["\']', attrs, re.I)
        action = m_action.group(1).strip().lower() if m_action else ""
        punya_password = bool(re.search(r'type=["\']?password', isi, re.I))
        if method == "POST" and not _POLA_CSRF.search(isi):
            csrf_hilang += 1
        if action.startswith("http://") or (punya_password and not is_https and not action.startswith("https://")):
            tidak_aman += 1
    return len(forms), csrf_hilang, tidak_aman


def _periksa_form(body, is_https, hasil):
    baris, temuan = hasil
    jumlah, csrf_hilang, tidak_aman = _hitung_masalah_form(body, is_https)
    baris.append(f"  [INFO]    Total form HTML terdeteksi: {jumlah}")
    if csrf_hilang:
        baris.append(f"  [WARN]    Form POST tanpa indikasi CSRF token: {csrf_hilang}")
        temuan.append(mk("MEDIUM", M_FORMS, f"Ditemukan {csrf_hilang} form POST tanpa field CSRF token tersembunyi",
                         "Tambahkan anti-CSRF token (mis. @csrf di Laravel, csurf/csrf-csrf di Express) dan atur cookie SameSite=Lax/Strict."))
    if tidak_aman:
        baris.append(f"  [WARN]    Form/login mengirim data lewat HTTP tidak terenkripsi: {tidak_aman}")
        temuan.append(mk("HIGH", M_FORMS, f"Ditemukan {tidak_aman} form yang mengirim data/password lewat HTTP polos",
                         "Pastikan halaman dan atribut action form selalu menggunakan HTTPS."))


def _periksa_rate_limit(headers, hasil):
    """Pasif, tanpa flooding: hanya membaca header respons utama."""
    baris, temuan = hasil
    kunci = {k.lower() for k in (headers.keys() if headers else [])}
    rl = [k for k in kunci if "ratelimit" in k or "rate-limit" in k or k == "retry-after"]
    if rl:
        baris.append(f"  [OK]      Rate-Limit Headers terdeteksi: {', '.join(sorted(rl))}")
        return
    baris.append("  [INFO]    Rate-Limit Headers tidak tampak pada respons utama")
    temuan.append(mk("INFO", M_FORMS, "Header Rate Limiting (X-RateLimit-* / RateLimit-*) tidak terdeteksi",
                     "Terapkan rate limiting pada endpoint login, form, dan API (mis. limit_req di Nginx atau throttle middleware di Laravel/Express)."))


def check_forms_mixed_ratelimit(base_url, timeout=10, custom_headers=None):
    """Tes keamanan Form/CSRF dasar, Mixed Content (HTTP di halaman HTTPS), dan header Rate Limiting."""
    t0 = time.time()
    try:
        r = fetch_url(base_url, timeout=timeout, headers=custom_headers)
    except Exception as exc:
        return result(M_FORMS, "ERROR", t0, f"Gagal mengambil halaman: {exc}", [])

    url_akhir = r.url or base_url
    body = r.body or ""
    is_https = urllib.parse.urlparse(url_akhir).scheme == "https"
    hasil = ([f"URL diperiksa: {url_akhir} (HTTP {r.status})"], [])
    if is_https:
        _periksa_mixed_content(body, hasil)
    _periksa_form(body, is_https, hasil)
    _periksa_rate_limit(r.headers, hasil)
    baris, temuan = hasil
    return result(M_FORMS, "OK", t0, "\n".join(baris), temuan)

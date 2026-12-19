"""Membaca atribut cookie (HttpOnly, SameSite, Secure) tanpa terpengaruh besar-kecil huruf.

Masalah yang diselesaikan: http.cookiejar hanya menormalkan huruf kecil untuk atribut standar lama (secure, path, ...).
HttpOnly dan SameSite disimpan apa adanya, jadi header `httponly; samesite=lax` (gaya PHP/Laravel/Symfony)
tidak terbaca oleh has_nonstandard_attr("HttpOnly"), padahal RFC 6265 menyatakan nama atribut tidak peka huruf.
"""

import re

# Cookie yang SENGAJA bisa dibaca JavaScript agar token CSRF dikirim balik lewat header (Laravel/Angular XSRF-TOKEN,
# Django csrftoken). Mewajibkan HttpOnly di sini justru merusak mekanismenya.
COOKIE_TOKEN_CSRF_RE = re.compile(r"^(?:x?-?xsrf|x?-?csrf)(?:[-_]?token)?$", re.I)


def baca_atribut(cookie):
    """Dict atribut cookie dengan kunci huruf kecil. Nilai None berarti atribut tanpa nilai (mis. HttpOnly)."""
    mentah = getattr(cookie, "_rest", None) or {}
    return {str(k).lower(): v for k, v in mentah.items()}


def ringkas_cookie(cookie):
    """Bentuk dict yang dipakai analisis_cookie_sesi: name, secure, httponly, samesite (huruf asli nilai atau None)."""
    atribut = baca_atribut(cookie)
    return {
        "name": cookie.name,
        "secure": bool(cookie.secure),
        "httponly": "httponly" in atribut,
        "samesite": atribut.get("samesite") or None,
    }


def cookie_csrf_sengaja_terbaca_js(nama):
    return bool(COOKIE_TOKEN_CSRF_RE.match(nama or ""))

"""Atribut keamanan cookie dari header Set-Cookie (HttpOnly, Secure, SameSite)."""

import re

from engine.config import M_HTTP
from engine.http_client import mk

_COOKIE_SESI = re.compile(r"sess|auth|token|sid|jwt|login", re.I)


def _urai_cookie(mentah):
    """(nama, himpunan atribut huruf kecil, nilai SameSite huruf kecil atau '')."""
    bagian = [p.strip() for p in mentah.split(";")]
    nama = bagian[0].split("=", 1)[0].strip()
    atribut = {p.split("=", 1)[0].strip().lower() for p in bagian[1:]}
    samesite = next((x.split("=", 1)[1].strip().lower() for x in bagian[1:]
                     if x.lower().startswith("samesite=") and "=" in x), "")
    return nama, atribut, samesite


def periksa_cookie(cookies, is_https):
    """(baris_laporan, temuan). `cookies` = semua header Set-Cookie (get_all agar tidak saling menimpa)."""
    if not cookies:
        return [], []
    baris, temuan = ["", "[Cookies]"], []
    for mentah in cookies:
        nama, atribut, samesite = _urai_cookie(mentah)
        kurang = []
        if "httponly" not in atribut:
            kurang.append("No HttpOnly")
        if is_https and "secure" not in atribut:
            kurang.append("No Secure")
        if "samesite" not in atribut:
            kurang.append("No SameSite")
        if samesite == "none" and "secure" not in atribut:
            temuan.append(mk("MEDIUM", M_HTTP, f"Cookie '{nama}' memakai SameSite=None tanpa Secure",
                             "Browser modern menolak cookie SameSite=None tanpa Secure; tambahkan atribut Secure."))
        if kurang:
            ringkas = ", ".join(kurang)
            baris.append(f"  [WEAK] {nama} ({ringkas})")
            temuan.append(mk("MEDIUM" if _COOKIE_SESI.search(nama) else "LOW", M_HTTP,
                             f"Cookie '{nama}' lemah: {ringkas}",
                             "Set atribut HttpOnly; Secure; SameSite=Lax (atau Strict) pada cookie."))
        else:
            baris.append(f"  [OK]   {nama}")
    return baris, temuan

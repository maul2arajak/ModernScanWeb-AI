"""Versi perangkat lunak web: CMS yang terungkap, pustaka JavaScript usang, server/runtime EOL.

Semua keputusan memakai tabel kecil di tiap file (tanpa akses jaringan selain halaman target dan OSV).
Tabel sengaja pendek dan hanya berisi fakta yang pasti; untuk basis kerentanan lengkap pakai
nuclei/wpscan (mode web/full dengan --authorized).

    server_eol.py    server/runtime EOL (Apache, PHP, IIS, OpenSSL)
    cms.py           meta generator, versi WordPress, enumerasi pengguna WordPress
    pustaka_js.py    jQuery, Bootstrap, AngularJS, lodash, moment (OSV + tabel lokal)
    email_terbuka.py alamat email yang terlihat
"""

import time

from engine import osv  # noqa: F401  (di-patch oleh test lewat engine.checks.software.osv)
from engine.config import M_SOFTWARE
from engine.http_client import fetch_url, mk, result

from .cms import periksa_generator, periksa_pengguna_wordpress, periksa_versi_wordpress
from .email_terbuka import periksa_email
from .pustaka_js import periksa_pustaka
from .server_eol import periksa_server
from .umum import HasilCek

MAKS_BODY = 400000
MAKS_TEKNOLOGI_DITAMPILKAN = 12


def _ringkasan_teknologi(hasil: HasilCek):
    unik = sorted(set(hasil.dikenal))
    if unik:
        hasil.temuan.append(mk("INFO", M_SOFTWARE, f"Teknologi terdeteksi: {', '.join(unik[:MAKS_TEKNOLOGI_DITAMPILKAN])}",
                               "Informasi ini terlihat oleh siapa pun; pastikan semuanya versi terbaru."))
    elif len(hasil.baris) == 1:
        hasil.baris.append("  [OK]      Tidak ada versi perangkat lunak yang terungkap.")


def check_software_versions(host, base_url, timeout=10, custom_headers=None):
    t0 = time.time()
    try:
        r = fetch_url(base_url, timeout=timeout, headers=custom_headers)
    except Exception as exc:
        return result(M_SOFTWARE, "ERROR", t0, f"<{type(exc).__name__} {exc}>")

    body = (r.body or "")[:MAKS_BODY]
    hasil = HasilCek(baris=[f"URL diperiksa: {r.url} (HTTP {r.status})"])
    periksa_server(r.headers, hasil)
    generator = periksa_generator(body, hasil)
    periksa_versi_wordpress(body, generator, hasil)
    periksa_pustaka(body, r.url, hasil)
    periksa_email(body, hasil)
    periksa_pengguna_wordpress(body, r.url, timeout, custom_headers, hasil)
    _ringkasan_teknologi(hasil)

    res = result(M_SOFTWARE, "OK", t0, "\n".join(hasil.baris), hasil.temuan)
    res["http_status"] = r.status
    return res

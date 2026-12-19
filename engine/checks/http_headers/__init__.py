"""Pemeriksaan header HTTP, cookie, WAF/CDN, deteksi teknologi, dan SRI.

    header_keamanan.py  HSTS, CSP, clickjacking, nosniff, versi server, header usang
    cookie.py           HttpOnly / Secure / SameSite
    waf_cdn.py          deteksi WAF dan CDN
    teknologi.py        deteksi CMS/framework/server
    sri.py              Subresource Integrity

`check_http_basics` di bawah hanya merangkai semuanya; tiap pemeriksaan mengembalikan (baris_laporan, temuan).
"""

import time
import urllib.parse

from engine.config import M_HTTP
from engine.http_client import fetch_url, result

from .cookie import periksa_cookie
from .header_keamanan import TIDAK_TERDETEKSI, baris_ringkasan, periksa_header, periksa_header_usang
from .sri import periksa_sri
from .teknologi import deteksi_teknologi
from .waf_cdn import deteksi_waf_cdn, periksa_waf

__all__ = ["check_http_basics", "deteksi_waf_cdn"]


def check_http_basics(host, base_url, timeout=10, custom_headers=None):
    t0 = time.time()
    try:
        r = fetch_url(base_url, timeout=timeout, headers=custom_headers)
        h = r.headers
        is_https = urllib.parse.urlparse(r.url).scheme == "https"
        server = h.get("Server") or TIDAK_TERDETEKSI
        powered = h.get("X-Powered-By") or TIDAK_TERDETEKSI
        cookies = h.get_all("Set-Cookie") or []

        baris = baris_ringkasan(r, h, server, powered)
        temuan = periksa_header(h, is_https, server, powered)

        baris_usang, temuan_usang = periksa_header_usang(h)
        baris_waf, temuan_waf = periksa_waf(h, cookies)
        baris_cookie, temuan_cookie = periksa_cookie(cookies, is_https)
        baris += baris_usang + baris_waf + baris_cookie
        temuan += temuan_usang + temuan_waf + temuan_cookie

        teknologi = deteksi_teknologi(h, server, powered, r.body, cookies)
        if teknologi:
            baris += ["", f"[Detected Tech]: {', '.join(sorted(teknologi))}"]
        temuan += periksa_sri(r.body, r.url, host)

        res = result(M_HTTP, "OK", t0, "\n".join(baris), temuan)
        res["techs"] = sorted(teknologi)
        res["http_status"] = r.status
        return res
    except Exception as exc:
        return result(M_HTTP, "ERROR", t0, f"<{type(exc).__name__} {exc}>")

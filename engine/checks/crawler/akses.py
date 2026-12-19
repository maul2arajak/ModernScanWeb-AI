"""Lapisan HTTP crawler: sesi, pengambilan halaman dengan redirect manual (tiap hop dicek), pembacaan isi, sitemap."""

import re
from urllib.parse import urldefrag, urljoin, urlparse

import requests
import urllib3

from engine.config import CONFIG, MAX_BODY, USER_AGENT
from engine.http_client import guard_url

from .aturan_url import MAKS_SITEMAP, SKIP_PATH_RE

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)  # sama seperti http_client (lab self-signed)

MAX_REDIRECTS = 5
MAKS_FILE_SITEMAP = 5  # sitemap index: maksimal 5 file


def host_situs(url):
    host = (urlparse(url).hostname or "").lower()
    return host[4:] if host.startswith("www.") else host


def bersihkan_url(url):
    return urldefrag(url)[0].rstrip("/")


def sesi_baru(headers=None):
    s = requests.Session()
    s.verify = False
    s.headers.update({"User-Agent": USER_AGENT})
    s.headers.update(headers or {})
    if CONFIG.get("proxy"):
        s.proxies = {"http": CONFIG["proxy"], "https": CONFIG["proxy"]}
    return s


def baca_isi(resp):
    raw = b""
    for chunk in resp.iter_content(65536):
        raw += chunk
        if len(raw) >= MAX_BODY:
            break
    return raw.decode(resp.encoding or "utf-8", errors="replace")


def ambil_halaman(session, url, base_site, timeout, method="GET", data=None):
    """Request dengan redirect manual (tiap hop dicek guard + satu situs).

    Mengembalikan (url_akhir, status, header, teks) untuk respons HTML, atau None bila gagal/bukan HTML/keluar situs.
    Status 4xx tetap dikembalikan bila `method` bukan GET (perlu untuk menilai login), selain itu None.
    """
    for _ in range(MAX_REDIRECTS + 1):
        guard_url(url)
        resp = session.request(method, url, data=data, timeout=timeout, allow_redirects=False, stream=True)
        try:
            if resp.is_redirect and resp.headers.get("Location"):
                url = urljoin(url, resp.headers["Location"])
                if host_situs(url) != base_site or urlparse(url).scheme not in ("http", "https"):
                    return None
                method, data = "GET", None  # redirect pasca-POST selalu GET
                continue
            if "text/html" not in resp.headers.get("Content-Type", "").lower():
                return None
            if resp.status_code >= 400 and method == "GET":
                return None
            return url, resp.status_code, dict(resp.headers), baca_isi(resp)
        finally:
            resp.close()
    return None


def _baca_sitemap(session, url, timeout):
    guard_url(url)
    resp = session.request("GET", url, timeout=timeout, allow_redirects=False, stream=True)
    try:
        return baca_isi(resp) if resp.status_code == 200 else ""
    finally:
        resp.close()


def url_dari_sitemap(session, base_url, base_site, timeout):
    """URL satu situs dari /sitemap.xml (termasuk halaman yang tidak punya tautan masuk)."""
    antre, hasil = [urljoin(base_url, "/sitemap.xml")], []
    for _ in range(MAKS_FILE_SITEMAP):
        if not antre:
            break
        try:
            teks = _baca_sitemap(session, antre.pop(0), timeout)
        except Exception:  # sitemap bersifat tambahan; kegagalan tidak menghentikan crawl
            continue
        for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", teks)[:MAKS_SITEMAP]:
            loc = loc.replace("&amp;", "&")
            p = urlparse(loc)
            if p.scheme not in ("http", "https") or host_situs(loc) != base_site or SKIP_PATH_RE.search(p.path):
                continue
            (antre if p.path.endswith(".xml") else hasil).append(loc)
    return hasil[:MAKS_SITEMAP]

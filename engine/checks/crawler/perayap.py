"""Perayap (crawler) satu situs: BFS dengan batas halaman/kedalaman, tanpa keluar situs, tanpa tautan logout/delete.

Pembantu ada di file lain: akses.py (HTTP, sitemap), aturan_url.py (apa yang diikuti dan berapa banyak),
form_get.py (form pencarian), target_uji.py (memilih target untuk sqlmap/wapiti).
"""

import hashlib
import time
from collections import deque
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from .akses import ambil_halaman, bersihkan_url, host_situs, sesi_baru, url_dari_sitemap
from .atribut_cookie import ringkas_cookie
from .aturan_url import AUTH_PATHS, MAKS_FORM_GET, PembatasHalaman, boleh_diikuti
from .form_get import tanda_tangan_url, url_form_get
from .metode_form import cari_form_password


def _antrian_awal(base_url, awal, base_site, probe_auth_paths, session, timeout):
    """Antrean BFS awal: (url, kedalaman, tebakan). Halaman tebakan tidak mengurangi jatah halaman."""
    antrean = deque([(base_url, 0, False)])
    antrean.extend((u, 0, False) for u in awal if host_situs(u) == base_site)  # alamat yang diketik pengguna
    if probe_auth_paths:  # kandidat halaman login/auth
        antrean.extend((urljoin(base_url, path), 1, True) for path in AUTH_PATHS)
    antrean.extend((u, 1, False) for u in url_dari_sitemap(session, base_url, base_site, timeout))
    return antrean


def _tautan_halaman(soup, url_halaman, base_site):
    """Tautan <a> satu situs yang aman diikuti (bukan logout/hapus/berkas statis)."""
    hasil = []
    for a in soup.find_all("a", href=True):
        tujuan = urljoin(url_halaman, a["href"])
        if urlparse(tujuan).scheme in ("http", "https") and host_situs(tujuan) == base_site and boleh_diikuti(tujuan):
            hasil.append(tujuan)
    return hasil


def _form_get_baru(forms, url_halaman, base_site, terlihat):
    """URL form GET aman yang belum pernah diikuti. `terlihat` (set tanda tangan) diperbarui di tempat."""
    hasil = []
    for f in forms:
        if len(terlihat) >= MAKS_FORM_GET:
            break
        tujuan = url_form_get(f, url_halaman, base_site)
        if tujuan and tanda_tangan_url(tujuan) not in terlihat:
            terlihat.add(tanda_tangan_url(tujuan))
            hasil.append(tujuan)
    return hasil


def _alasan_berhenti(terpakai, max_pages, mulai, batas_detik):
    if terpakai >= max_pages:
        return f"batas {max_pages} halaman tercapai"
    if batas_detik and time.monotonic() - mulai > batas_detik:
        return f"batas waktu crawl {int(batas_detik)} detik tercapai"
    return None


def crawl_site(base_url: str, max_pages: int = 30, max_depth: int = 2, timeout: int = 8,
               headers: dict | None = None, session=None, probe_auth_paths: bool = True,
               awal: tuple = (), batas_detik: float | None = None) -> dict:
    base_site = host_situs(base_url)
    session = session or sesi_baru(headers)
    mulai, pembatas = time.monotonic(), PembatasHalaman()
    visited, seen_final, seen_body, form_get_terlihat = set(), set(), set(), set()
    queue = _antrian_awal(base_url, awal, base_site, probe_auth_paths, session, timeout)

    pages, login_pages, requests_made, terpakai, berhenti = [], [], 0, 0, None
    while queue:
        berhenti = _alasan_berhenti(terpakai, max_pages, mulai, batas_detik)
        if berhenti:
            break
        url, depth, tebakan = queue.popleft()
        clean_url = bersihkan_url(url)
        if clean_url in visited or depth > max_depth:
            continue
        visited.add(clean_url)
        if not pembatas.izinkan(clean_url, tebakan):
            continue
        requests_made += 1
        terpakai += 0 if tebakan else 1
        try:
            got = ambil_halaman(session, clean_url, base_site, timeout)
        except (requests.RequestException, OSError):
            continue
        if not got:
            continue
        final_url, status, resp_headers, text = got

        # Hindari duplikat: redirect ke halaman yang sama, atau SPA yang membalas 200 untuk path tebakan apa pun.
        final_clean = bersihkan_url(final_url)
        digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
        if final_clean in seen_final or digest in seen_body:
            continue
        seen_final.add(final_clean)
        visited.add(final_clean)
        seen_body.add(digest)

        soup = BeautifulSoup(text, "html.parser")
        forms = soup.find_all("form")
        has_password = cari_form_password(soup) is not None
        page = {"url": final_url, "status": status, "forms_count": len(forms), "is_login_or_auth": has_password,
                "html": text, "headers": resp_headers}
        pages.append(page)
        if has_password:
            login_pages.append(page)

        if depth < max_depth:
            for tujuan in _form_get_baru(forms, final_url, base_site, form_get_terlihat):
                queue.append((tujuan, depth + 1, False))
            for tujuan in _tautan_halaman(soup, final_url, base_site):
                queue.append((tujuan, depth + 1, False))

    return {"total_pages": len(pages), "pages": pages, "login_pages": login_pages,
            "requests_made": requests_made, "cookies": [ringkas_cookie(c) for c in session.cookies],
            "berhenti": berhenti, "dilewati_varian": pembatas.dilewati}

"""Aturan URL crawler: apa yang tidak boleh diikuti dan berapa banyak halaman serupa yang cukup diambil.

Semuanya fungsi/kelas murni tanpa jaringan, sehingga mudah diuji sendiri.
"""

import re
from urllib.parse import urlparse

AUTH_PATHS = ["/login", "/signin", "/auth/login", "/register", "/signup", "/forgot-password", "/admin", "/admin/login"]

SKIP_EXT = {".jpg", ".jpeg", ".png", ".gif", ".svg", ".webp", ".ico", ".css", ".js", ".map", ".woff", ".woff2",
            ".ttf", ".pdf", ".zip", ".gz", ".tar", ".mp3", ".mp4", ".avi", ".mov", ".doc", ".docx", ".xls", ".xlsx"}

# Tautan GET yang bisa punya efek samping (keluar sesi, hapus data): jangan diikuti.
SKIP_PATH_RE = re.compile(r"log-?out|sign-?out|delete|remove|destroy", re.I)

# Form GET yang aman dikirim otomatis (pencarian/filter). Yang berefek samping (unduh, verifikasi) dilewati.
FORM_GET_SKIP_RE = re.compile(r"log-?out|sign-?out|delete|remove|destroy|download|unduh|export|verify|confirm|unsubscribe", re.I)

MAKS_VARIAN = 3             # /produk?id=1..1000 cukup 3 contoh
MAKS_SLUG_PER_INDUK = 4     # /game/hades-ii, /game/elden-ring, ... memakai template sama: cukup 4 contoh
MAKS_ANAK_PER_INDUK = 8     # /admin/users, /admin/orders: halaman berbeda, jatah lebih longgar
MAKS_FORM_GET = 10
MAKS_SITEMAP = 500

_SLUG_RE = re.compile(r"[-_]|\d")


def kunci_varian(url):
    """(path, nama-nama parameter) untuk URL berquery, atau None. Dipakai membatasi variasi nilai parameter."""
    p = urlparse(url)
    return (p.path, tuple(sorted(k.split("=")[0] for k in p.query.split("&")))) if p.query else None


def kunci_induk(url):
    """(path induk, apakah segmen terakhir berbentuk slug/ID) untuk path minimal dua segmen; selain itu None."""
    seg = [x for x in urlparse(url).path.split("/") if x]
    if len(seg) < 2:
        return None
    return "/" + "/".join(seg[:-1]), bool(_SLUG_RE.search(seg[-1]))


def boleh_diikuti(url):
    """False untuk tautan berefek samping (logout/hapus) dan berkas statis."""
    path = urlparse(url).path
    return not (SKIP_PATH_RE.search(path) or any(path.lower().endswith(e) for e in SKIP_EXT))


class PembatasHalaman:
    """Menghitung varian URL yang sudah diambil dan menolak yang berlebihan.

    `izinkan(url, tebakan)` dipanggil sekali per URL baru. Halaman tebakan (path login umum) tidak dibatasi per induk.
    `dilewati` menghitung berapa URL yang ditolak, untuk laporan.
    """

    def __init__(self):
        self.dilewati = 0
        self._varian, self._anak = {}, {}

    def izinkan(self, url, tebakan=False):
        kunci = kunci_varian(url)
        if kunci:
            self._varian[kunci] = self._varian.get(kunci, 0) + 1
            if self._varian[kunci] > MAKS_VARIAN:
                self.dilewati += 1
                return False
        induk = None if tebakan else kunci_induk(url)
        if induk:
            self._anak[induk] = self._anak.get(induk, 0) + 1
            batas = MAKS_SLUG_PER_INDUK if induk[1] else MAKS_ANAK_PER_INDUK
            if self._anak[induk] > batas:
                self.dilewati += 1
                return False
        return True

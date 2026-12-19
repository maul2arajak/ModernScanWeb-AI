"""Penanda CMS di HTML: meta generator, versi WordPress dari parameter ?ver=, dan enumerasi pengguna WordPress."""

import json
import re
import urllib.parse
from collections import Counter

from engine.config import M_SOFTWARE
from engine.http_client import fetch_url, mk

from .umum import HasilCek

_GENERATOR = (re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)[\"']", re.I),
              re.compile(r"<meta[^>]+content=[\"']([^\"']+)[\"'][^>]+name=[\"']generator[\"']", re.I))
_VER_WORDPRESS = re.compile(r"wp-(?:includes|admin)/[^\"'\s>]*\?ver=(\d+\.\d+(?:\.\d+)?)")
_PENANDA_WORDPRESS = re.compile(r"wp-(?:content|includes)/")


def _meta_generator(body):
    for pola in _GENERATOR:
        m = pola.search(body)
        if m:
            return m.group(1)
    return None


def periksa_generator(body, hasil: HasilCek):
    """Meta generator berversi. Mengembalikan teks generator (dipakai langkah WordPress) atau None."""
    gen = _meta_generator(body)
    if gen and re.search(r"\d", gen):
        teks = gen.strip()[:80]
        hasil.dikenal.append(teks)
        hasil.baris.append(f"  [WARN]    meta generator: {teks}")
        hasil.temuan.append(mk("LOW", M_SOFTWARE, f"Versi perangkat lunak terungkap lewat meta generator: {teks}",
                               "Hapus tag meta generator (WordPress: remove_action('wp_head', 'wp_generator'))."))
    return gen


def periksa_versi_wordpress(body, gen, hasil: HasilCek):
    """Versi WordPress dari ?ver= pada aset inti (tetap bocor walau generator dihapus)."""
    wp = Counter(_VER_WORDPRESS.findall(body))
    if wp and not (gen and "wordpress" in gen.lower()):
        versi = wp.most_common(1)[0][0]
        hasil.dikenal.append(f"WordPress {versi}")
        hasil.baris.append(f"  [WARN]    versi WordPress dari aset: {versi}")
        hasil.temuan.append(mk("LOW", M_SOFTWARE, f"Versi WordPress {versi} terungkap lewat parameter ?ver= pada aset inti",
                               "Sembunyikan versi dari URL aset (mis. plugin pengamanan) dan jaga WordPress tetap terbaru; "
                               "cek kerentanan lengkap dengan wpscan."))


def _enum_wp_users(base, timeout, custom_headers):
    """Baca daftar slug pengguna dari /wp-json/wp/v2/users; kosong bila endpoint tertutup."""
    try:
        r = fetch_url(urllib.parse.urljoin(base, "wp-json/wp/v2/users?per_page=10"), timeout=min(timeout, 8),
                      headers=custom_headers)
        if r.status == 200 and (r.body or "").lstrip().startswith("["):
            return [str(u.get("slug")) for u in json.loads(r.body) if isinstance(u, dict) and u.get("slug")]
    except Exception:
        pass
    return []


def periksa_pengguna_wordpress(body, url, timeout, custom_headers, hasil: HasilCek):
    """Enumerasi pengguna lewat REST API publik (hanya bila situs terdeteksi WordPress)."""
    if not _PENANDA_WORDPRESS.search(body):
        return
    hasil.baris.append("  [CMS]     WordPress terdeteksi")
    users = _enum_wp_users(url, timeout, custom_headers)
    if not users:
        hasil.baris.append("  [OK]      daftar pengguna WordPress tidak terbuka")
        return
    hasil.baris.append(f"  [WARN]    pengguna WordPress terlihat: {', '.join(users[:5])}")
    # INFO saja: endpoint yang sama sudah dihitung (dengan penalti) oleh modul file sensitif,
    # sehingga skor tidak dikenai penalti dua kali untuk satu penyebab.
    hasil.temuan.append(mk("INFO", M_SOFTWARE,
                           f"Username WordPress dapat dienumerasi lewat REST API: {', '.join(users[:5])} "
                           "(penalti dihitung di modul file sensitif)",
                           "Batasi endpoint /wp-json/wp/v2/users untuk pengunjung anonim (plugin keamanan atau filter rest_endpoints)."))

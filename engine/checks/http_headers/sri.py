"""Subresource Integrity: script pihak ketiga tanpa atribut integrity.

Mixed content diperiksa di modul forms agar tidak dihitung dua kali.
"""

import re
import urllib.parse

from engine.config import M_HTTP
from engine.http_client import mk

MAKS_HOST_DITAMPILKAN = 5


def periksa_sri(body, url_halaman, host):
    hosts = set()
    for tag in re.findall(r"<script\b[^>]*>", body, re.I):
        m = re.search(r"\bsrc=[\"']((?:https?:)?//[^\"']+)", tag, re.I)
        if m and "integrity=" not in tag.lower():
            host_luar = urllib.parse.urlparse(urllib.parse.urljoin(url_halaman, m.group(1))).hostname
            if host_luar and host_luar != host:
                hosts.add(host_luar)
    if not hosts:
        return []
    tampil = ", ".join(sorted(hosts)[:MAKS_HOST_DITAMPILKAN])
    return [mk("LOW", M_HTTP, f"Script eksternal tanpa Subresource Integrity (SRI): {tampil}",
               "Tambahkan atribut integrity + crossorigin pada <script> pihak ketiga, atau host sendiri.")]

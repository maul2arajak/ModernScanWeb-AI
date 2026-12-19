"""Server/runtime yang sudah EOL, dibaca dari header Server dan X-Powered-By."""

import re

from engine.config import M_SOFTWARE
from engine.http_client import mk

from .umum import HasilCek, ver

# pola pada header -> (nama, batas minimal yang masih didukung, catatan)
EOL_SERVER = [
    ("Apache", re.compile(r"Apache/(\d+\.\d+(?:\.\d+)?)", re.I), (2, 4, 0), "Apache 2.2 dan lebih lama sudah EOL sejak 2017"),
    ("PHP", re.compile(r"PHP/(\d+\.\d+(?:\.\d+)?)", re.I), (8, 1, 0), "PHP 8.0 dan lebih lama tidak lagi menerima perbaikan keamanan"),
    ("Microsoft-IIS", re.compile(r"Microsoft-IIS/(\d+\.\d+)", re.I), (10, 0, 0),
     "IIS di bawah 10 berjalan di Windows Server yang sudah EOL"),
    ("OpenSSL", re.compile(r"OpenSSL/(\d+\.\d+\.\d+)", re.I), (1, 1, 1), "OpenSSL 1.0.x dan lebih lama sudah EOL"),
]

_PRODUK_BERVERSI = re.compile(r"([A-Za-z][A-Za-z0-9.+_-]*)/(\d[\w.\-]*)")


def periksa_server(headers, hasil: HasilCek):
    sig = " ".join(filter(None, [headers.get("Server"), headers.get("X-Powered-By")]))
    hasil.dikenal += [f"{m.group(1)} {m.group(2)}" for m in _PRODUK_BERVERSI.finditer(sig)]
    for nama, rx, minimum, catatan in EOL_SERVER:
        m = rx.search(sig)
        if not m:
            continue
        if ver(m.group(1)) < minimum:
            hasil.baris.append(f"  [EOL]     {nama} {m.group(1)}")
            hasil.temuan.append(mk("MEDIUM", M_SOFTWARE, f"{nama} {m.group(1)} tidak lagi didukung: {catatan}",
                                   f"Perbarui {nama} ke versi yang masih menerima patch keamanan."))
        else:
            hasil.baris.append(f"  [OK]      {nama} {m.group(1)} masih didukung")

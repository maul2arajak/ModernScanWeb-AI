"""Orkestrator: menentukan nama file laporan lalu memanggil penulis tiap format sesuai pilihan `--format`."""

import datetime
import os
import re

from .data import DataLaporan
from .format_html import tulis_html
from .format_json import tulis_json, tulis_sarif
from .format_md import tulis_markdown

# format -> (ekstensi, fungsi penulis). `--format all` menjalankan semuanya, urutannya menentukan urutan hasil.
PENULIS = {
    "json": (".json", tulis_json),
    "sarif": (".sarif", tulis_sarif),
    "md": (".md", tulis_markdown),
    "html": (".html", tulis_html),
}


def nama_dasar_unik(reports_dir, host):
    """report_<host>_<waktu>, diberi akhiran _2, _3, ... bila file dengan nama itu sudah ada."""
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    host_aman = re.sub(r"[^A-Za-z0-9_.-]", "_", host or "code")
    nama, n = f"report_{host_aman}_{ts}", 1
    while any(os.path.exists(os.path.join(reports_dir, nama + ext)) for ext, _ in PENULIS.values()):
        n += 1
        nama = f"report_{host_aman}_{ts}_{n}"
    return nama


def generate_reports(reports_dir, host, base_url, mode, duration, modules, findings, fmt):
    """Tulis laporan ke `reports_dir` dan kembalikan daftar path file yang dibuat."""
    os.makedirs(reports_dir, exist_ok=True)
    nama = nama_dasar_unik(reports_dir, host)
    data = DataLaporan(host, base_url, mode, duration, modules, findings)
    dibuat = []
    for nama_format, (ekstensi, tulis) in PENULIS.items():
        if fmt in ("all", nama_format):
            path = os.path.join(reports_dir, nama + ekstensi)
            tulis(path, data)
            dibuat.append(path)
    return dibuat

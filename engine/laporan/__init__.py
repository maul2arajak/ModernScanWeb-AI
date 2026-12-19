"""Paket laporan. Pintu publik: import dari sini, mis. `from engine.laporan import generate_reports`.

    warna.py        kode warna terminal
    data.py         DataLaporan: ringkasan yang dihitung sekali dan dipakai semua format
    format_json.py  laporan JSON dan SARIF
    format_md.py    laporan Markdown
    format_html.py  laporan HTML    (gayanya ada di tema_html.py)
    terminal.py     ringkasan di terminal
    webhook.py      webhook dan gerbang CI/CD
    penulis.py      generate_reports: memilih format dan menamai file
"""

from .data import STATUS_LABEL, DataLaporan, label_yakin, skor_total
from .penulis import generate_reports
from .terminal import print_durations, print_kategori, print_summary
from .warna import Color
from .webhook import check_ci_threshold, send_webhook

__all__ = [
    "Color", "DataLaporan", "STATUS_LABEL", "check_ci_threshold", "generate_reports", "label_yakin",
    "print_durations", "print_kategori", "print_summary", "send_webhook", "skor_total",
]

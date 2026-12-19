"""Laporan JSON (lengkap, untuk mesin) dan SARIF (untuk GitHub Code Scanning / IDE)."""

import datetime
import json

from engine.config import VERSION
from engine.sarif import ke_sarif


def _tulis_json(path, isi):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(isi, f, indent=2, ensure_ascii=False)


def tulis_json(path, d):
    """`d` adalah DataLaporan."""
    _tulis_json(path, {
        "tool": "ModernScanWeb",
        "target": {"host": d.host, "url": d.base_url},
        "mode": d.mode,
        "generated_at": datetime.datetime.now().isoformat(),
        "duration_seconds": d.duration,
        "summary": {"total_modules": len(d.modules), "ok": d.jumlah_ok, "skipped": d.jumlah_dilewati,
                    "errors": d.jumlah_error, "total_findings": len(d.findings),
                    "score": d.skor, "grade": d.nilai},
        "categories": d.kategori,
        "findings": d.findings,
        "modules": d.modules,
    })


def tulis_sarif(path, d):
    _tulis_json(path, ke_sarif(d.base_url or d.host or "-", d.findings))

"""Satu scan di latar belakang: tandai berjalan -> jalankan engine -> baca laporan -> simpan ke database.

    proses_scan.py  menjalankan engine sebagai proses anak
    hasil_scan.py   membaca laporan JSON engine
"""

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path

from app.config import MAX_CONCURRENT_SCANS, REPORTS_ROOT
from app.database import SessionLocal
from app.hasil_scan import ambil_temuan, celah_cakupan, hitung_severity, severity_baku
from app.models import ScanFinding, ScanJob
from app.proses_scan import HasilProses, batas_waktu, jalankan_engine, susun_perintah

SCAN_SEMAPHORE = asyncio.Semaphore(MAX_CONCURRENT_SCANS)
REPORTS_ROOT.mkdir(parents=True, exist_ok=True)


def _tandai_berjalan(job_id: str) -> bool:
    """Ubah status job menjadi running. False bila job sudah tidak ada (mis. dihapus pengguna)."""
    db = SessionLocal()
    try:
        job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
        if not job:
            return False
        job.status = "running"
        job.started_at = datetime.now(timezone.utc)
        db.commit()
        return True
    finally:
        db.close()


def _cari_laporan(folder: Path) -> tuple[Path | None, Path | None]:
    """(file JSON, file HTML) hasil scan. JSON sementara `partial.json` dipakai bila scan terputus."""
    json_files = sorted(folder.glob("report_*.json")) or sorted(folder.glob("partial.json"))
    html_files = sorted(folder.glob("*.html"))
    return (json_files[0] if json_files else None), (html_files[0] if html_files else None)


def _simpan_hasil(job_id: str, proses: HasilProses, json_path: Path | None, html_path: Path | None) -> None:
    temuan = ambil_temuan(json_path) if json_path else []
    jumlah = hitung_severity(temuan)
    db = SessionLocal()
    try:
        job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
        if not job:
            return
        for item in temuan:
            db.add(ScanFinding(job_id=job_id, severity=severity_baku(item),
                               module=str(item.get("module", "ModernScanWeb"))[:120],
                               detail=str(item.get("detail", "")), recommendation=item.get("fix")))
        job.status = proses.status
        job.return_code = proses.return_code
        job.incomplete_modules = json.dumps(celah_cakupan(json_path) if json_path else [])
        job.raw_output = proses.stdout
        job.error_output = proses.stderr
        job.report_json_path = str(json_path) if json_path else None
        job.report_html_path = str(html_path) if html_path else None
        job.total_findings = sum(jumlah.values())
        job.critical_count, job.high_count, job.medium_count = jumlah["CRITICAL"], jumlah["HIGH"], jumlah["MEDIUM"]
        job.low_count, job.info_count = jumlah["LOW"], jumlah["INFO"]
        job.finished_at = datetime.now(timezone.utc)
        db.commit()
    finally:
        db.close()


async def run_scan_job(
    job_id: str,
    target: str,
    mode: str,
    builtin_only: bool,
    authorized: bool,
    no_dns: bool,
    cookie: str | None = None,
    custom_headers: list[str] | None = None,
):
    """Jalankan satu scan di latar belakang."""
    folder = REPORTS_ROOT / job_id
    folder.mkdir(parents=True, exist_ok=True)
    async with SCAN_SEMAPHORE:
        if not _tandai_berjalan(job_id):
            return
        batas_scan, tool_timeout = batas_waktu(mode)
        cmd = susun_perintah(
            target, mode, builtin_only, authorized, no_dns, tool_timeout, folder,
            cookie=cookie, custom_headers=custom_headers,
        )
        proses = await jalankan_engine(cmd, batas_scan)
        json_path, html_path = _cari_laporan(folder)
        _simpan_hasil(job_id, proses, json_path, html_path)

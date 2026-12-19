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
ACTIVE_SCAN_TASKS: dict[str, asyncio.Task] = {}
CANCELLED_JOBS: set[str] = set()


def _tandai_berjalan(job_id: str) -> bool:
    """Ubah status job menjadi running. False bila job sudah tidak ada atau sudah dibatalkan."""
    db = SessionLocal()
    try:
        job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
        if not job or job.status == "cancelled" or job_id in CANCELLED_JOBS:
            return False
        job.status = "running"
        job.started_at = datetime.now(timezone.utc)
        db.commit()
        return True
    finally:
        db.close()


def _tandai_dihentikan(job_id: str, folder: Path | None = None) -> None:
    """Tandai job sebagai dihentikan oleh pengguna dan simpan temuan parsial jika ada."""
    json_path, html_path = _cari_laporan(folder) if folder and folder.exists() else (None, None)
    temuan = ambil_temuan(json_path) if json_path else []
    jumlah = hitung_severity(temuan)
    db = SessionLocal()
    try:
        job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
        if not job:
            return
        if temuan and not job.findings:
            for item in temuan:
                db.add(ScanFinding(
                    job_id=job_id,
                    severity=severity_baku(item),
                    module=str(item.get("module", "ModernScanWeb-AI"))[:120],
                    detail=str(item.get("detail", "")),
                    recommendation=item.get("fix"),
                ))
            job.total_findings = sum(jumlah.values())
            job.critical_count, job.high_count, job.medium_count = (
                jumlah["CRITICAL"], jumlah["HIGH"], jumlah["MEDIUM"]
            )
            job.low_count, job.info_count = jumlah["LOW"], jumlah["INFO"]
        job.status = "cancelled"
        job.error_output = "Pemindaian dihentikan oleh pengguna."
        if json_path and not job.report_json_path:
            job.report_json_path = str(json_path)
        if html_path and not job.report_html_path:
            job.report_html_path = str(html_path)
        job.finished_at = datetime.now(timezone.utc)
        db.commit()
    finally:
        db.close()


def cancel_scan_job(job_id: str) -> bool:
    """Hentikan scan yang sedang antre atau berjalan beserta seluruh proses anaknya."""
    CANCELLED_JOBS.add(job_id)
    folder = REPORTS_ROOT / job_id
    _tandai_dihentikan(job_id, folder)
    task = ACTIVE_SCAN_TASKS.get(job_id)
    if task is not None and not task.done():
        task.cancel()
        return True
    return True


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
                               module=str(item.get("module", "ModernScanWeb-AI"))[:120],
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
    current_task = asyncio.current_task()
    if current_task is not None:
        ACTIVE_SCAN_TASKS[job_id] = current_task
    try:
        async with SCAN_SEMAPHORE:
            if job_id in CANCELLED_JOBS or not _tandai_berjalan(job_id):
                if job_id in CANCELLED_JOBS:
                    _tandai_dihentikan(job_id, folder)
                return
            batas_scan, tool_timeout = batas_waktu(mode)
            cmd = susun_perintah(
                target, mode, builtin_only, authorized, no_dns, tool_timeout, folder,
                cookie=cookie, custom_headers=custom_headers,
            )
            proses = await jalankan_engine(cmd, batas_scan)
            if job_id in CANCELLED_JOBS:
                _tandai_dihentikan(job_id, folder)
                return
            json_path, html_path = _cari_laporan(folder)
            _simpan_hasil(job_id, proses, json_path, html_path)
    except asyncio.CancelledError:
        _tandai_dihentikan(job_id, folder)
    finally:
        ACTIVE_SCAN_TASKS.pop(job_id, None)
        CANCELLED_JOBS.discard(job_id)

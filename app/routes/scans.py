"""Mulai scan, riwayat, detail, perbandingan, ekspor CSV, unduh laporan, dan hapus riwayat."""

import asyncio
import csv
import io
import json
import shutil
import uuid
from pathlib import Path
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse, Response
from sqlalchemy.orm import Session

import app.config as app_cfg
from app.database import get_db
from app.models import ScanFinding, ScanJob
from app.scanner import cancel_scan_job, run_scan_job
from app.scoring import grade_from_score, score_from_counts
from app.schemas import (
    DeleteResultResponse,
    FindingResponse,
    FindingTriageRequest,
    ScanCreateRequest,
    ScanDetailResponse,
    ScanSummaryResponse,
)
from app.security import enforce_rate_limit, validate_target
from engine.katalog import anotasi_temuan, rangkum_kategori
from engine.owasp import rangkum_owasp
from engine.sarif import ke_sarif

router = APIRouter(prefix="/api/scans", tags=["Pemindaian"])

ACTIVE_STATUSES = ("queued", "running")


def _get_job(db: Session, job_id: str) -> ScanJob:
    job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Data pemindaian tidak ditemukan.")
    return job


def _remove_report_dir(job_id: str) -> None:
    """Hapus reports/<job_id>. Tidak boleh keluar dari folder reports."""
    root = app_cfg.REPORTS_ROOT.resolve()
    target = (root / job_id).resolve()
    if target.parent == root and target.is_dir():
        shutil.rmtree(target, ignore_errors=True)


def _delete_job(db: Session, job: ScanJob) -> None:
    job_id = job.id
    db.delete(job)
    db.commit()
    _remove_report_dir(job_id)


@router.post("", response_model=ScanSummaryResponse)
async def create_scan(
    req: ScanCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    enforce_rate_limit(request)
    safe_target = await asyncio.to_thread(validate_target, req.target)

    if not req.authorized:
        raise HTTPException(
            status_code=400,
            detail="Wajib mencentang pernyataan izin & etika sebelum memulai pemindaian.",
        )

    effective_mode = req.mode
    effective_builtin = req.builtin_only

    if app_cfg.SAFE_ACADEMIC_MODE:
        if req.mode in ("sqlmap", "full", "teliti") or not req.builtin_only:
            raise HTTPException(
                status_code=403,
                detail="Mode Pasif aktif: hanya pemeriksaan bawaan yang diizinkan. Klik tombol mode di dashboard untuk mengaktifkan semua mode.",
            )
        effective_mode = "fast"
        effective_builtin = True

    job_id = str(uuid.uuid4())
    job = ScanJob(
        id=job_id,
        target=safe_target,
        mode=effective_mode,
        builtin_only=effective_builtin,
        status="queued",
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    asyncio.create_task(
        run_scan_job(
            job_id=job_id,
            target=safe_target,
            mode=effective_mode,
            builtin_only=effective_builtin,
            authorized=False if app_cfg.SAFE_ACADEMIC_MODE else req.authorized,
            no_dns=req.no_dns,
            cookie=req.cookie,
            custom_headers=req.custom_headers,
        )
    )
    return job


@router.get("/stats")
def get_scan_stats(limit: int = 12, db: Session = Depends(get_db)):
    """Statistik tren skor & distribusi temuan untuk grafik dashboard."""
    completed = (
        db.query(ScanJob)
        .filter(ScanJob.status == "completed")
        .order_by(ScanJob.created_at.desc())
        .limit(max(1, min(limit, 30)))
        .all()
    )
    trend = []
    for job in reversed(completed):
        score = score_from_counts(job.critical_count, job.high_count, job.medium_count, job.low_count)
        trend.append({
            "id": job.id,
            "target": job.target,
            "score": score,
            "grade": grade_from_score(score),
            "total_findings": job.total_findings,
            "created_at": job.created_at.isoformat() if job.created_at else None,
        })

    total_scans = db.query(ScanJob).count()
    severities = {
        sev: db.query(ScanFinding).filter(ScanFinding.severity == sev).count()
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
    }
    avg_score = round(sum(t["score"] for t in trend) / len(trend), 1) if trend else None
    return {
        "total_scans": total_scans,
        "completed_scans": len(completed),
        "average_score": avg_score,
        "severities": severities,
        "trend": trend,
    }


@router.get("", response_model=List[ScanSummaryResponse])
def list_scans(limit: int = 20, db: Session = Depends(get_db)):
    return (
        db.query(ScanJob)
        .order_by(ScanJob.created_at.desc())
        .limit(max(1, min(limit, 100)))
        .all()
    )


@router.delete("", response_model=DeleteResultResponse)
def delete_all_scans(db: Session = Depends(get_db)):
    """Hapus semua riwayat. Scan yang sedang jalan dilewati."""
    deleted = skipped = 0
    for job in db.query(ScanJob).all():
        if job.status in ACTIVE_STATUSES:
            skipped += 1
            continue
        _delete_job(db, job)
        deleted += 1
    return DeleteResultResponse(deleted=deleted, skipped_active=skipped)


@router.post("/{job_id}/stop", response_model=ScanSummaryResponse)
def stop_scan(job_id: str, db: Session = Depends(get_db)):
    """Hentikan pemindaian yang sedang antre atau berjalan."""
    job = _get_job(db, job_id)
    if job.status not in ACTIVE_STATUSES:
        raise HTTPException(
            status_code=409,
            detail="Pemindaian ini sudah selesai atau tidak sedang berjalan.",
        )
    cancel_scan_job(job_id)
    db.expire_all()
    refreshed = _get_job(db, job_id)
    return refreshed


@router.get("/{job_id}", response_model=ScanDetailResponse)
def get_scan(job_id: str, db: Session = Depends(get_db)):
    job = _get_job(db, job_id)
    resp = ScanDetailResponse.model_validate(job)
    resp.has_html_report = bool(job.report_html_path and Path(job.report_html_path).exists())
    resp.has_json_report = bool(job.report_json_path and Path(job.report_json_path).exists())
    return resp


@router.patch("/{job_id}/findings/{finding_id}", response_model=FindingResponse)
def update_finding_triage(
    job_id: str,
    finding_id: int,
    req: FindingTriageRequest,
    db: Session = Depends(get_db),
):
    """Perbarui status triage dan catatan analis pada satu temuan."""
    _get_job(db, job_id)
    finding = (
        db.query(ScanFinding)
        .filter(ScanFinding.id == finding_id, ScanFinding.job_id == job_id)
        .first()
    )
    if not finding:
        raise HTTPException(status_code=404, detail="Temuan tidak ditemukan.")
    finding.triage_status = req.triage_status
    if req.triage_note is not None:
        finding.triage_note = req.triage_note.strip() or None
    db.commit()
    db.refresh(finding)
    return finding


@router.get("/{job_id}/categories")
def get_categories(job_id: str, db: Session = Depends(get_db)):
    """Hasil per kategori (skor, nilai, status tiap tes) dari laporan JSON scan.

    Laporan sementara (scan terhenti karena timeout) belum punya kategori, jadi dihitung ulang dari modulnya.
    """
    job = _get_job(db, job_id)
    path = Path(job.report_json_path) if job.report_json_path else None
    if not path or not path.exists():
        return {"available": False, "categories": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        cats = data.get("categories") or rangkum_kategori(data.get("modules", []), data.get("findings", []))
    except (OSError, ValueError, AttributeError, TypeError):
        return {"available": False, "categories": []}
    return {"available": True, "categories": cats, "owasp": rangkum_owasp(cats)}


def _finding_key(f) -> tuple:
    return (f.module, f.detail)


def _finding_dict(f) -> dict:
    return {"severity": f.severity, "module": f.module, "detail": f.detail}


def _score(job: ScanJob) -> int:
    return score_from_counts(job.critical_count, job.high_count, job.medium_count, job.low_count)


@router.get("/{job_id}/compare")
def compare_scan(job_id: str, db: Session = Depends(get_db)):
    """Bandingkan dengan scan selesai sebelumnya untuk target yang sama:
    temuan baru, yang sudah diperbaiki, dan perubahan skor."""
    job = _get_job(db, job_id)
    prev = (
        db.query(ScanJob)
        .filter(
            ScanJob.target == job.target,
            ScanJob.status == "completed",
            ScanJob.created_at < job.created_at,
            ScanJob.id != job.id,
        )
        .order_by(ScanJob.created_at.desc())
        .first()
    )
    if not prev:
        return {"has_previous": False}

    now_map = {_finding_key(f): f for f in job.findings}
    old_map = {_finding_key(f): f for f in prev.findings}
    new = [_finding_dict(f) for k, f in now_map.items() if k not in old_map]
    fixed = [_finding_dict(f) for k, f in old_map.items() if k not in now_map]
    return {
        "has_previous": True,
        "previous_id": prev.id,
        "previous_date": prev.created_at.isoformat() + "Z" if prev.created_at.tzinfo is None else prev.created_at.isoformat(),
        "new": new,
        "fixed": fixed,
        "unchanged": len(now_map) - len(new),
        "score_delta": _score(job) - _score(prev),
    }


def _csv_safe(value) -> str:
    """Cegah CSV injection: sel yang diawali = + - @ dibaca Excel sebagai rumus."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


@router.get("/{job_id}/export.csv")
def export_csv(job_id: str, db: Session = Depends(get_db)):
    job = _get_job(db, job_id)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["severity", "module", "detail", "recommendation"])
    for f in job.findings:
        writer.writerow([f.severity, _csv_safe(f.module), _csv_safe(f.detail), _csv_safe(f.recommendation)])
    return Response(
        content="﻿" + buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="modernscanweb-temuan-{job_id[:8]}.csv"'},
    )


@router.get("/{job_id}/export.sarif")
def export_sarif(job_id: str, db: Session = Depends(get_db)):
    """Ekspor temuan dalam format SARIF 2.1.0 (untuk GitHub Code Scanning dan alat CI)."""
    job = _get_job(db, job_id)
    temuan = [{"severity": f.severity, "module": f.module, "detail": f.detail, "fix": f.recommendation}
              for f in job.findings]
    anotasi_temuan(temuan)
    return Response(
        content=json.dumps(ke_sarif(job.target, temuan), indent=2, ensure_ascii=False),
        media_type="application/sarif+json",
        headers={"Content-Disposition": f'attachment; filename="modernscanweb-{job_id[:8]}.sarif"'},
    )


_ECS_SEVERITY = {"CRITICAL": 95, "HIGH": 75, "MEDIUM": 50, "LOW": 25, "INFO": 10}


@router.get("/{job_id}/export.siem")
def export_siem(job_id: str, db: Session = Depends(get_db)):
    """Ekspor temuan format Elastic Common Schema (ECS) NDJSON untuk tim SOC (Elastic/Wazuh/Splunk/Sentinel)."""
    job = _get_job(db, job_id)
    ts = (job.finished_at or job.created_at)
    ts_iso = (ts.isoformat() + "Z") if ts and ts.tzinfo is None else (ts.isoformat() if ts else "")
    lines = []
    for f in job.findings:
        event = {
            "@timestamp": ts_iso,
            "ecs": {"version": "8.11"},
            "event": {
                "kind": "alert",
                "category": ["vulnerability", "web"],
                "type": ["info"],
                "severity": _ECS_SEVERITY.get(f.severity, 10),
                "module": "modernscanweb",
                "dataset": "modernscanweb.findings",
            },
            "url": {"full": job.target},
            "rule": {"name": f.module},
            "vulnerability": {
                "severity": f.severity,
                "description": f.detail,
            },
            "modernscan": {
                "job_id": job.id,
                "mode": job.mode,
                "finding_id": f.id,
                "triage_status": f.triage_status or "open",
                "triage_note": f.triage_note,
                "recommendation": f.recommendation,
            },
        }
        lines.append(json.dumps(event, ensure_ascii=False))
    content = ("\n".join(lines) + "\n") if lines else ""
    return Response(
        content=content,
        media_type="application/x-ndjson; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="modernscanweb-siem-{job_id[:8]}.ndjson"'},
    )


@router.delete("/{job_id}", response_model=DeleteResultResponse)
def delete_scan(job_id: str, db: Session = Depends(get_db)):
    """Hapus satu riwayat beserta temuan dan laporannya."""
    job = _get_job(db, job_id)
    if job.status in ACTIVE_STATUSES:
        raise HTTPException(
            status_code=409,
            detail="Pemindaian masih berjalan. Tunggu sampai selesai sebelum dihapus.",
        )
    _delete_job(db, job)
    return DeleteResultResponse(deleted=1)


@router.get("/{job_id}/report/{fmt}")
def download_report(job_id: str, fmt: str, db: Session = Depends(get_db)):
    job = _get_job(db, job_id)

    if fmt == "html" and job.report_html_path and Path(job.report_html_path).exists():
        return FileResponse(
            job.report_html_path,
            media_type="text/html",
            filename=f"modernscanweb-laporan-{job_id[:8]}.html",
        )
    if fmt == "json" and job.report_json_path and Path(job.report_json_path).exists():
        return FileResponse(
            job.report_json_path,
            media_type="application/json",
            filename=f"modernscanweb-laporan-{job_id[:8]}.json",
        )

    raise HTTPException(status_code=404, detail="File laporan belum tersedia.")

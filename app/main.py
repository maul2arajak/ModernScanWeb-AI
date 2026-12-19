"""Server FastAPI: daftar rute, tampilkan dashboard, cetak banner saat start."""

from contextlib import asynccontextmanager
import os
import time
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy import text

import app.config as app_cfg
from app.access import get_token, require_token
from app.config import APP_NAME, APP_VERSION, STATIC_DIR
from app.database import SessionLocal, init_db
from app.models import ScanFinding, ScanJob
from app.routes import ai, scans

APP_STARTED_AT = time.monotonic()

ASCII_ART = r"""
  __  __           _                  ____                  __        __   _                 _      ___ 
 |  \/  | ___   __| | ___ _ __ _ __  / ___|  ___ __ _ _ __  \ \      / /__| |__             / \    |_ _|
 | |\/| |/ _ \ / _` |/ _ \ '__| '_ \ \___ \ / __/ _` | '_ \  \ \ /\ / / _ \ '_ \   _____   / _ \    | | 
 | |  | | (_) | (_| |  __/ |  | | | | ___) | (_| (_| | | | |  \ V  V /  __/ |_) | |_____| / ___ \   | | 
 |_|  |_|\___/ \__,_|\___|_|  |_| |_||____/ \___\__,_|_| |_|   \_/\_/ \___|_.__/         /_/   \_\ |___|
 ======================================================================================================="""


def _banner() -> str:
    mode_label = (
        "MODE PASIF (Hanya Cek Bawaan)"
        if app_cfg.SAFE_ACADEMIC_MODE
        else "SEMUA MODE AKTIF (Lokal / Lab Penuh)"
    )
    lines = [
        ASCII_ART,
        "                                   Alat Cek Keamanan Website",
        f"  [ {APP_NAME}  |  {mode_label} ]",
    ]
    return "\n".join(lines) + "\n"


def _mark_stale_jobs() -> int:
    """Scan yang masih queued/running saat server mati tidak akan selesai, jadi ditandai gagal."""
    db = SessionLocal()
    try:
        stale = db.query(ScanJob).filter(ScanJob.status.in_(("queued", "running"))).all()
        for job in stale:
            job.status = "failed"
            job.error_output = (job.error_output or "") + "Server dimulai ulang sebelum pemindaian selesai."
            job.finished_at = datetime.now(timezone.utc)
        db.commit()
        return len(stale)
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    stale = _mark_stale_jobs()
    print(_banner())
    port = os.getenv("PORT", "8000")
    print(f"  Komputer ini       : http://127.0.0.1:{port}  (tanpa token)")
    print(f"  Perangkat lain/Docker: http://<IP-server>:{port}/?token={get_token()}\n")
    if stale:
        print(f"  [i] {stale} pemindaian yang menggantung ditandai gagal.\n")
    yield


app = FastAPI(title=APP_NAME, lifespan=lifespan)


app.middleware("http")(require_token)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    )
    return response


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
app.include_router(scans.router)
app.include_router(ai.router)


@app.get("/")
def serve_home():
    """Halaman dashboard."""
    return FileResponse(STATIC_DIR / "index.html")


def _config_payload() -> dict:
    return {
        "app_name": APP_NAME,
        "version": APP_VERSION,
        "safe_academic_mode": app_cfg.SAFE_ACADEMIC_MODE,
        "allow_local_lab": app_cfg.ALLOW_LOCAL_LAB,
        "allow_mode_switch": app_cfg.ALLOW_MODE_SWITCH,
    }


class ModeUpdateRequest(BaseModel):
    safe_academic_mode: bool


@app.post("/api/config/mode")
def update_mode(req: ModeUpdateRequest):
    """Ganti mode pasif/penuh secara langsung tanpa restart server."""
    if not app_cfg.ALLOW_MODE_SWITCH:
        raise HTTPException(status_code=403, detail="Ganti mode dinonaktifkan.")
    app_cfg.SAFE_ACADEMIC_MODE = bool(req.safe_academic_mode)
    return _config_payload()


@app.get("/api/config")
def get_config():
    """Status mode untuk frontend."""
    return _config_payload()


@app.get("/health")
def health_check():
    """Probe kesehatan standar DevSecOps/Kubernetes (cek aplikasi + koneksi DB)."""
    db_status = "ok"
    db = SessionLocal()
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_status = "error"
    finally:
        db.close()
    return {
        "status": "ok" if db_status == "ok" else "degraded",
        "database": db_status,
        "uptime_seconds": round(time.monotonic() - APP_STARTED_AT, 1),
    }


@app.get("/metrics", response_class=PlainTextResponse)
def prometheus_metrics():
    """Metrik format Prometheus untuk integrasi Grafana/Kubernetes."""
    db = SessionLocal()
    try:
        total_scans = db.query(ScanJob).count()
        status_counts = {
            st: db.query(ScanJob).filter(ScanJob.status == st).count()
            for st in ("queued", "running", "completed", "failed", "timeout")
        }
        total_findings = db.query(ScanFinding).count()
        sev_counts = {
            sev: db.query(ScanFinding).filter(ScanFinding.severity == sev).count()
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        }
    finally:
        db.close()

    lines = [
        "# HELP modernscan_uptime_seconds Waktu aktif server ModernScanWeb-AI dalam detik.",
        "# TYPE modernscan_uptime_seconds gauge",
        f"modernscan_uptime_seconds {time.monotonic() - APP_STARTED_AT:.1f}",
        "# HELP modernscan_scans_total Total seluruh pemindaian yang tercatat.",
        "# TYPE modernscan_scans_total counter",
        f"modernscan_scans_total {total_scans}",
        "# HELP modernscan_scans_by_status Jumlah pemindaian berdasarkan status.",
        "# TYPE modernscan_scans_by_status gauge",
    ]
    for st, cnt in status_counts.items():
        lines.append(f'modernscan_scans_by_status{{status="{st}"}} {cnt}')
    lines.extend([
        "# HELP modernscan_findings_total Total seluruh temuan keamanan.",
        "# TYPE modernscan_findings_total counter",
        f"modernscan_findings_total {total_findings}",
        "# HELP modernscan_findings_by_severity Jumlah temuan berdasarkan tingkat bahaya.",
        "# TYPE modernscan_findings_by_severity gauge",
    ])
    for sev, cnt in sev_counts.items():
        lines.append(f'modernscan_findings_by_severity{{severity="{sev}"}} {cnt}')
    return "\n".join(lines) + "\n"

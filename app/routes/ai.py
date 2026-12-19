"""Endpoint API untuk Asisten Analisis Keamanan Gemini (BYOK)."""

import asyncio
from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.ai_gemini import (
    GeminiServiceError,
    analyze_scan_with_gemini,
    chat_about_scan_with_gemini,
    delete_local_api_key,
    get_key_status,
    list_available_gemini_models,
    load_cached_analysis,
    resolve_api_key,
    save_local_api_key,
    test_gemini_connection,
)
from app.database import get_db
from app.models import ScanJob
from app.security import enforce_rate_limit

router = APIRouter(prefix="/api/ai", tags=["Asisten AI (Gemini BYOK)"])


class ApiKeySaveRequest(BaseModel):
    api_key: str = Field(..., min_length=16, max_length=256)
    model: Optional[str] = Field(default=None, max_length=64)


class ApiKeyTestRequest(BaseModel):
    api_key: Optional[str] = Field(default=None, max_length=256)
    model: Optional[str] = Field(default=None, max_length=64)


class AiAnalyzeRequest(BaseModel):
    model: Optional[str] = Field(default=None, max_length=64)
    force: bool = False


class ChatTurn(BaseModel):
    role: Literal["user", "assistant", "model"]
    content: str = Field(..., min_length=1, max_length=4000)


class AiChatRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=2000)
    model: Optional[str] = Field(default=None, max_length=64)
    history: List[ChatTurn] = Field(default_factory=list, max_length=12)


def _get_job(db: Session, job_id: str) -> ScanJob:
    job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Data pemindaian tidak ditemukan.")
    return job


@router.get("/status")
def ai_status():
    """Status konfigurasi API key lokal & daftar model Gemini yang tersedia."""
    return get_key_status()


@router.post("/key")
def save_ai_key(req: ApiKeySaveRequest):
    """Simpan Gemini API key milik pengguna ke file lokal database/.gemini_key (izin 0o600)."""
    try:
        status = save_local_api_key(req.api_key, req.model)
    except GeminiServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return {
        "saved": True,
        "message": "API Key Gemini berhasil disimpan secara lokal di perangkat ini.",
        **status,
    }


@router.delete("/key")
def remove_ai_key():
    """Hapus Gemini API key yang tersimpan di server lokal."""
    try:
        status = delete_local_api_key()
    except GeminiServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return {
        "deleted": True,
        "message": "API Key Gemini lokal telah dihapus.",
        **status,
    }


@router.post("/models")
async def fetch_ai_models(
    req: ApiKeyTestRequest,
    request: Request,
    x_gemini_api_key: Optional[str] = Header(default=None, alias="X-Gemini-Api-Key"),
):
    """Muat daftar model Gemini yang aktif langsung dari API key pengguna."""
    enforce_rate_limit(request)
    raw_key = (req.api_key or "").strip() or None
    if not raw_key:
        raw_key, _ = resolve_api_key(x_gemini_api_key)
    if not raw_key:
        raise HTTPException(
            status_code=400,
            detail="Belum ada API Key Gemini. Tempel API key Anda terlebih dahulu.",
        )
    try:
        models = await asyncio.to_thread(list_available_gemini_models, raw_key)
        return {"models": models}
    except GeminiServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc


@router.post("/test")
async def test_ai_key(
    req: ApiKeyTestRequest,
    request: Request,
    x_gemini_api_key: Optional[str] = Header(default=None, alias="X-Gemini-Api-Key"),
):
    """Uji koneksi API key Gemini (dari body, header browser, file lokal, atau .env)."""
    enforce_rate_limit(request)
    raw_key = (req.api_key or "").strip() or None
    if not raw_key:
        raw_key, _ = resolve_api_key(x_gemini_api_key)
    if not raw_key:
        raise HTTPException(
            status_code=400,
            detail="Belum ada API Key Gemini. Tempel API key Anda terlebih dahulu di pengaturan AI.",
        )
    try:
        return await asyncio.to_thread(test_gemini_connection, raw_key, req.model)
    except GeminiServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc


@router.get("/scans/{job_id}")
def get_cached_ai_analysis(job_id: str, db: Session = Depends(get_db)):
    """Ambil hasil analisis AI yang sudah di-cache untuk pemindaian ini (tanpa memanggil Gemini)."""
    _get_job(db, job_id)
    cached = load_cached_analysis(job_id)
    if not cached:
        return {"available": False, "job_id": job_id}
    return {"available": True, **{**cached, "cached": True}}


@router.post("/scans/{job_id}/analyze")
async def analyze_scan(
    job_id: str,
    req: AiAnalyzeRequest,
    request: Request,
    x_gemini_api_key: Optional[str] = Header(default=None, alias="X-Gemini-Api-Key"),
    db: Session = Depends(get_db),
):
    """Jalankan analisis keamanan terstruktur menggunakan Gemini API key milik pengguna."""
    enforce_rate_limit(request)
    job = _get_job(db, job_id)
    if job.status in ("queued", "running"):
        raise HTTPException(
            status_code=409,
            detail="Pemindaian masih berlangsung. Tunggu hingga selesai sebelum menjalankan analisis AI.",
        )

    # Muat relasi findings terlebih dahulu
    findings_loaded = list(job.findings)
    if job.status in ("failed", "cancelled") and not findings_loaded:
        raise HTTPException(
            status_code=400,
            detail="Pemindaian ini berhenti tanpa temuan untuk dianalisis.",
        )

    # Jika sudah ada cache dan user tidak meminta analisis ulang, kembalikan langsung (hemat kuota)
    if not req.force:
        cached = load_cached_analysis(job_id)
        if cached:
            return {"available": True, **{**cached, "cached": True}}

    api_key, _ = resolve_api_key(x_gemini_api_key)
    if not api_key:
        raise HTTPException(
            status_code=400,
            detail="API Key Gemini belum diatur. Klik 'Pengaturan AI' di kanan atas untuk menempel API key Anda sendiri.",
        )

    try:
        result = await asyncio.to_thread(
            analyze_scan_with_gemini,
            job,
            api_key,
            req.model,
            req.force,
        )
    except GeminiServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    return {"available": True, **result}


@router.post("/scans/{job_id}/chat")
async def chat_about_scan(
    job_id: str,
    req: AiChatRequest,
    request: Request,
    x_gemini_api_key: Optional[str] = Header(default=None, alias="X-Gemini-Api-Key"),
    db: Session = Depends(get_db),
):
    """Tanya-jawab lanjutan mengenai temuan dan langkah perbaikan dari pemindaian ini."""
    enforce_rate_limit(request)
    job = _get_job(db, job_id)
    if job.status in ("queued", "running"):
        raise HTTPException(
            status_code=409,
            detail="Pemindaian masih berlangsung. Tunggu hingga selesai sebelum bertanya ke asisten AI.",
        )

    findings_loaded = list(job.findings)
    if job.status in ("failed", "cancelled") and not findings_loaded:
        raise HTTPException(
            status_code=400,
            detail="Pemindaian ini berhenti tanpa temuan untuk didiskusikan.",
        )

    api_key, _ = resolve_api_key(x_gemini_api_key)
    if not api_key:
        raise HTTPException(
            status_code=400,
            detail="API Key Gemini belum diatur. Klik 'Pengaturan AI' di kanan atas untuk menempel API key Anda sendiri.",
        )

    history_dicts = [t.model_dump() for t in req.history]
    try:
        return await asyncio.to_thread(
            chat_about_scan_with_gemini,
            job,
            req.question,
            api_key,
            req.model,
            history_dicts,
        )
    except GeminiServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

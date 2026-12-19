"""Asisten Analisis Keamanan berbasis Google Gemini (BYOK — Bring Your Own Key).

Fitur utama:
- Mendukung API Key per pengguna (dari browser via header X-Gemini-Api-Key,
  file lokal database/.gemini_key, atau variabel lingkungan GEMINI_API_KEY).
- Sensor otomatis (redaction) terhadap token, cookie, password, API key, dan private key
  sebelum konteks temuan dikirim ke API Gemini.
- Analisis terstruktur (ringkasan eksekutif, deteksi stack, prioritas perbaikan,
  korelasi risiko / attack chain, evaluasi false positive per temuan, dan checklist manual).
- Tanya-jawab interaktif (chat) berbasis bukti hasil pemindaian.
- Cache lokal di reports/<job_id>/ai_analysis.json agar hemat kuota API.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests

import app.config as app_cfg
from app.scoring import grade_from_score, score_from_counts

GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta"
DEFAULT_MODEL = "gemini-3.5-flash-lite"

ALLOWED_MODELS: List[Dict[str, str]] = [
    {
        "id": "gemini-3.5-flash-lite",
        "label": "Gemini 3.5 Flash-Lite (Disarankan — cepat & hemat kuota)",
    },
    {
        "id": "gemini-3.8-flash",
        "label": "Gemini 3.8 Flash (Cepat & paling baru)",
    },
    {
        "id": "gemini-3.5-flash",
        "label": "Gemini 3.5 Flash (Cepat & akurat)",
    },
    {
        "id": "gemini-3.1-pro-preview",
        "label": "Gemini 3.1 Pro Preview (Analisis paling mendalam)",
    },
]
ALLOWED_MODEL_IDS = {m["id"] for m in ALLOWED_MODELS}
_VALID_MODEL_ID_RE = re.compile(r"^gemini-[a-z0-9][a-z0-9._-]{1,60}$")
_EXCLUDED_MODEL_KEYWORDS = (
    "embedding",
    "imagen",
    "veo",
    "tts",
    "live",
    "image",
    "robotics",
    "computer-use",
    "aqa",
    "audio",
)


class GeminiServiceError(Exception):
    """Kesalahan saat memanggil atau memproses respons Gemini API."""

    def __init__(self, message: str, status_code: int = 502):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _key_file_path() -> Path:
    return app_cfg.BASE_DIR / "database" / ".gemini_key"


def _prefs_file_path() -> Path:
    return app_cfg.BASE_DIR / "database" / ".gemini_prefs.json"


def normalize_model(model: Optional[str]) -> str:
    """Pastikan nama model valid & aman (cegah path/URL injection)."""
    candidate = (model or "").strip()
    if not candidate:
        saved = load_saved_model()
        env_model = os.getenv("GEMINI_MODEL", "").strip()
        candidate = saved or env_model or DEFAULT_MODEL
    if not _VALID_MODEL_ID_RE.fullmatch(candidate) or ".." in candidate:
        raise GeminiServiceError(
            f"Model '{candidate}' tidak valid. Pilih salah satu dari daftar model Gemini resmi.",
            status_code=400,
        )
    return candidate


def mask_api_key(key: Optional[str]) -> Optional[str]:
    """Tampilkan potongan aman API key untuk UI tanpa membocorkan key asli."""
    if not key:
        return None
    clean = key.strip()
    if len(clean) <= 10:
        return "*" * len(clean)
    return f"{clean[:4]}...{clean[-4:]}"


def validate_api_key_format(key: str) -> str:
    clean = (key or "").strip()
    if not clean:
        raise GeminiServiceError("API Key Gemini belum diisi.", status_code=400)
    if len(clean) < 16 or len(clean) > 256 or any(ch.isspace() for ch in clean):
        raise GeminiServiceError(
            "Format API Key Gemini tidak valid (tidak boleh mengandung spasi dan minimal 16 karakter).",
            status_code=400,
        )
    return clean


def save_local_api_key(key: str, model: Optional[str] = None) -> Dict[str, Any]:
    """Simpan API key milik pengguna ke database/.gemini_key dengan izin terbatas (0o600)."""
    clean_key = validate_api_key_format(key)
    chosen_model = normalize_model(model) if model else load_saved_model() or DEFAULT_MODEL

    path = _key_file_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(clean_key)

    _save_prefs({"model": chosen_model})
    return get_key_status()


def delete_local_api_key() -> Dict[str, Any]:
    """Hapus file API key lokal."""
    path = _key_file_path()
    try:
        if path.exists():
            path.unlink()
    except OSError as exc:
        raise GeminiServiceError(f"Gagal menghapus file API key lokal: {exc}", status_code=500) from exc
    return get_key_status()


def _save_prefs(prefs: Dict[str, Any]) -> None:
    path = _prefs_file_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(prefs, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        pass


def load_saved_model() -> Optional[str]:
    path = _prefs_file_path()
    try:
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            model = str(data.get("model") or "").strip()
            if (
                _VALID_MODEL_ID_RE.fullmatch(model)
                and ".." not in model
                and not model.startswith(("gemini-2.0", "gemini-2.5"))
            ):
                return model
    except (OSError, ValueError, TypeError):
        pass
    return None


def _read_local_key_file() -> Optional[str]:
    path = _key_file_path()
    try:
        if path.exists():
            val = path.read_text(encoding="utf-8").strip()
            return val or None
    except OSError:
        pass
    return None


def resolve_api_key(header_key: Optional[str] = None) -> Tuple[Optional[str], str]:
    """Urutan prioritas BYOK:
    1. Header X-Gemini-Api-Key dari browser (tidak disimpan di server)
    2. File lokal database/.gemini_key (disimpan via dashboard localhost)
    3. Environment variable GEMINI_API_KEY (file .env)
    """
    if header_key and header_key.strip():
        return header_key.strip(), "browser_header"
    local_key = _read_local_key_file()
    if local_key:
        return local_key, "local_file"
    env_key = os.getenv("GEMINI_API_KEY", "").strip()
    if env_key:
        return env_key, "env"
    return None, "none"


def get_key_status() -> Dict[str, Any]:
    """Ringkasan status API key server-side (tidak pernah mengembalikan key penuh)."""
    local_key = _read_local_key_file()
    env_key = os.getenv("GEMINI_API_KEY", "").strip() or None
    active_key = local_key or env_key
    source = "local_file" if local_key else ("env" if env_key else "none")
    env_model = os.getenv("GEMINI_MODEL", "").strip()
    default_model = load_saved_model() or (
        env_model
        if env_model and _VALID_MODEL_ID_RE.fullmatch(env_model)
        else DEFAULT_MODEL
    )
    return {
        "server_key_configured": bool(active_key),
        "source": source,
        "masked_key": mask_api_key(active_key),
        "default_model": default_model,
        "models": ALLOWED_MODELS,
    }


# ---------------------------------------------------------------------------
# Sensor / Redaction Data Sensitif sebelum keluar ke API Gemini
# ---------------------------------------------------------------------------

_REDACTION_PATTERNS: List[Tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
        "[REDACTED_GOOGLE_KEY]",
    ),
    (
        re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16})\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        re.compile(r"(?i)\b(authorization\s*:\s*(?:bearer|basic|token)\s+)([^\s,;\"'<>]+)"),
        r"\1[REDACTED_CREDENTIAL]",
    ),
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|db_pass|private[_-]?key)"
            r"(\s*[:=]\s*['\"]?)([^\s'\",;}{]{4,})(['\"]?)"
        ),
        r"\1\2[REDACTED_SECRET]\4",
    ),
]

_COOKIE_HEADER_RE = re.compile(r"(?i)\b((?:set-)?cookie\s*:\s*)([^\r\n]+)")
_COOKIE_PAIR_RE = re.compile(r"([A-Za-z0-9_.-]+)=([^;\s]+)")
_COOKIE_ATTRS = {"path", "domain", "expires", "max-age", "samesite", "priority", "partitioned"}


def _redact_cookie_headers(text: str) -> Tuple[str, int]:
    """Sensor seluruh nilai cookie pada header Cookie / Set-Cookie (termasuk multi-cookie)."""
    hits = 0

    def _replace_header(match: re.Match[str]) -> str:
        nonlocal hits
        prefix, body = match.group(1), match.group(2)

        def _replace_pair(pm: re.Match[str]) -> str:
            nonlocal hits
            name = pm.group(1)
            if name.lower() in _COOKIE_ATTRS:
                return pm.group(0)
            hits += 1
            return f"{name}=[REDACTED_COOKIE]"

        return prefix + _COOKIE_PAIR_RE.sub(_replace_pair, body)

    return _COOKIE_HEADER_RE.sub(_replace_header, text), hits


def redact_sensitive_text(text: Optional[str]) -> Tuple[str, int]:
    """Sensor token/cookie/password/private key agar tidak terkirim ke layanan AI eksternal."""
    if not text:
        return "", 0
    redacted = str(text)
    total_hits = 0
    redacted, cookie_hits = _redact_cookie_headers(redacted)
    total_hits += cookie_hits
    for pattern, replacement in _REDACTION_PATTERNS:
        redacted, count = pattern.subn(replacement, redacted)
        total_hits += count
    return redacted, total_hits


def _safe_strip_secret(message: str, secret: Optional[str]) -> str:
    if secret and secret in message:
        return message.replace(secret, "[REDACTED]")
    return message


# ---------------------------------------------------------------------------
# Cache lokal analisis AI di reports/<job_id>/ai_analysis.json
# ---------------------------------------------------------------------------

def _cache_path(job_id: str) -> Optional[Path]:
    if not job_id or "/" in job_id or "\\" in job_id or ".." in job_id:
        return None
    root = app_cfg.REPORTS_ROOT.resolve()
    job_dir = (root / job_id).resolve()
    if job_dir.parent != root:
        return None
    return job_dir / "ai_analysis.json"


def load_cached_analysis(job_id: str) -> Optional[Dict[str, Any]]:
    path = _cache_path(job_id)
    if not path or not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "analysis" in data:
            return data
    except (OSError, ValueError, TypeError):
        return None
    return None


def save_cached_analysis(job_id: str, payload: Dict[str, Any]) -> None:
    path = _cache_path(job_id)
    if not path:
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Persiapan konteks scan (ter-sanitasi) untuk prompt Gemini
# ---------------------------------------------------------------------------

def build_sanitized_scan_context(job: Any) -> Tuple[Dict[str, Any], int]:
    """Susun konteks temuan yang ringkas, faktual, dan sudah disensor datanya."""
    redacted_total = 0

    score = (
        score_from_counts(job.critical_count, job.high_count, job.medium_count, job.low_count)
        if job.status == "completed"
        else None
    )
    grade = grade_from_score(score) if score is not None else None

    findings_list = []
    # Prioritaskan severity tinggi & batasi 60 temuan agar prompt tetap fokus dan hemat token
    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    sorted_findings = sorted(
        list(job.findings or []),
        key=lambda f: (sev_rank.get((f.severity or "INFO").upper(), 5), f.id or 0),
    )
    for f in sorted_findings[:60]:
        detail_clean, c1 = redact_sensitive_text(f.detail)
        rec_clean, c2 = redact_sensitive_text(f.recommendation or "")
        note_clean, c3 = redact_sensitive_text(f.triage_note or "")
        redacted_total += c1 + c2 + c3
        findings_list.append({
            "finding_id": f.id,
            "severity": f.severity,
            "module": f.module,
            "detail": detail_clean[:700],
            "recommendation": rec_clean[:400],
            "triage_status": f.triage_status or "open",
            "triage_note": note_clean[:200] if note_clean else None,
        })

    # Ambil ringkasan modul/kategori/teknologi dari report JSON bila tersedia
    extra_meta: Dict[str, Any] = {}
    if getattr(job, "report_json_path", None):
        report_path = Path(job.report_json_path)
        if report_path.exists():
            try:
                raw_json = json.loads(report_path.read_text(encoding="utf-8", errors="replace"))
                cats = raw_json.get("categories") or []
                if isinstance(cats, list) and cats:
                    extra_meta["categories"] = [
                        {
                            "name": c.get("name") or c.get("title") or c.get("id"),
                            "score": c.get("score"),
                            "grade": c.get("grade"),
                        }
                        for c in cats[:15]
                        if isinstance(c, dict)
                    ]
                # Ambil potongan kecil evidence dari modul (tanpa kirim dump besar)
                mods = raw_json.get("modules") or []
                tech_hints: List[str] = []
                for m in mods[:25]:
                    if not isinstance(m, dict):
                        continue
                    name = str(m.get("name") or m.get("module") or "")
                    snippet = str(m.get("summary") or m.get("output") or "")[:300]
                    snippet_clean, c_mod = redact_sensitive_text(snippet)
                    redacted_total += c_mod
                    if name and snippet_clean:
                        tech_hints.append(f"{name}: {snippet_clean}")
                if tech_hints:
                    extra_meta["module_signals"] = tech_hints[:12]
            except (OSError, ValueError, TypeError):
                pass

    incomplete = []
    if getattr(job, "incomplete_modules", None):
        try:
            incomplete = json.loads(job.incomplete_modules) if isinstance(job.incomplete_modules, str) else list(job.incomplete_modules)
        except ValueError:
            incomplete = []

    target_clean, c_tgt = redact_sensitive_text(job.target)
    redacted_total += c_tgt

    context = {
        "scan_id": job.id,
        "target": target_clean,
        "mode": job.mode,
        "builtin_only": bool(job.builtin_only),
        "status": job.status,
        "score": score,
        "grade": grade,
        "counts": {
            "total": job.total_findings,
            "critical": job.critical_count,
            "high": job.high_count,
            "medium": job.medium_count,
            "low": job.low_count,
            "info": job.info_count,
        },
        "incomplete_modules": incomplete[:20],
        "findings_analyzed": len(findings_list),
        "findings_total": len(job.findings or []),
        "findings": findings_list,
    }
    if extra_meta:
        context["report_signals"] = extra_meta

    return context, redacted_total


# ---------------------------------------------------------------------------
# Panggilan REST API Google Gemini (tanpa dependency tambahan)
# ---------------------------------------------------------------------------

def _handle_gemini_http_error(resp: requests.Response, api_key: str) -> None:
    try:
        err_json = resp.json()
        raw_msg = err_json.get("error", {}).get("message") or resp.text
    except ValueError:
        raw_msg = resp.text or f"HTTP {resp.status_code}"
    raw_msg = _safe_strip_secret(str(raw_msg)[:300], api_key)

    if resp.status_code in (400, 401, 403):
        lower = raw_msg.lower()
        if "api key" in lower or "permission" in lower or resp.status_code in (401, 403):
            raise GeminiServiceError(
                "API Key Gemini tidak valid atau tidak memiliki izin akses. Periksa kembali key Anda di Google AI Studio.",
                status_code=401,
            )
        raise GeminiServiceError(f"Permintaan ditolak Gemini API: {raw_msg}", status_code=400)
    if resp.status_code == 404:
        raise GeminiServiceError(
            f"Model Gemini tidak ditemukan atau belum tersedia untuk API key Anda ({raw_msg}). Coba ganti model lain.",
            status_code=404,
        )
    if resp.status_code == 429:
        raise GeminiServiceError(
            "Kuota / batas laju (rate limit) API Key Gemini Anda sedang penuh. Tunggu sebentar atau ganti ke model Flash-Lite.",
            status_code=429,
        )
    raise GeminiServiceError(f"Gemini API mengalami gangguan (HTTP {resp.status_code}): {raw_msg}", status_code=502)


def _extract_gemini_text(data: Dict[str, Any]) -> str:
    candidates = data.get("candidates") or []
    if not candidates:
        block = (data.get("promptFeedback") or {}).get("blockReason")
        if block:
            raise GeminiServiceError(f"Respons diblokir oleh filter keamanan Gemini ({block}).", status_code=502)
        raise GeminiServiceError("Gemini tidak mengembalikan jawaban.", status_code=502)

    parts = (candidates[0].get("content") or {}).get("parts") or []
    texts = [str(p.get("text", "")) for p in parts if isinstance(p, dict) and p.get("text")]
    combined = "\n".join(texts).strip()
    if not combined:
        raise GeminiServiceError("Respons Gemini kosong.", status_code=502)
    return combined


def _call_gemini_generate(
    api_key: str,
    model: str,
    payload: Dict[str, Any],
    timeout: int = 60,
) -> str:
    url = f"{GEMINI_API_BASE}/models/{model}:generateContent"
    headers = {
        "Content-Type": "application/json",
        "x-goog-api-key": api_key,
    }
    try:
        resp = requests.post(url, headers=headers, json=payload, timeout=timeout)
    except requests.Timeout as exc:
        raise GeminiServiceError(
            "Waktu tunggu koneksi ke Gemini API habis. Coba ulangi beberapa saat lagi.",
            status_code=504,
        ) from exc
    except requests.RequestException as exc:
        safe_err = _safe_strip_secret(str(exc), api_key)
        raise GeminiServiceError(
            f"Gagal terhubung ke Gemini API (pastikan perangkat terhubung internet): {safe_err}",
            status_code=502,
        ) from exc

    if not resp.ok:
        _handle_gemini_http_error(resp, api_key)

    try:
        body = resp.json()
    except ValueError as exc:
        raise GeminiServiceError("Respons Gemini API bukan JSON yang valid.", status_code=502) from exc

    return _extract_gemini_text(body)


def list_available_gemini_models(api_key: str) -> List[Dict[str, str]]:
    """Ambil daftar model Gemini teks yang aktif & mendukung generateContent untuk API key ini."""
    clean_key = validate_api_key_format(api_key)
    url = f"{GEMINI_API_BASE}/models?pageSize=100"
    try:
        resp = requests.get(url, headers={"x-goog-api-key": clean_key}, timeout=15)
    except requests.Timeout as exc:
        raise GeminiServiceError("Koneksi ke Gemini API timeout saat memuat daftar model.", status_code=504) from exc
    except requests.RequestException as exc:
        safe_err = _safe_strip_secret(str(exc), clean_key)
        raise GeminiServiceError(f"Gagal terhubung ke Gemini API: {safe_err}", status_code=502) from exc

    if not resp.ok:
        _handle_gemini_http_error(resp, clean_key)

    try:
        body = resp.json()
    except ValueError:
        return list(ALLOWED_MODELS)

    known_labels = {m["id"]: m["label"] for m in ALLOWED_MODELS}
    discovered: List[Dict[str, str]] = []
    seen: set[str] = set()
    for item in body.get("models") or []:
        if not isinstance(item, dict):
            continue
        methods = item.get("supportedGenerationMethods") or []
        if "generateContent" not in methods:
            continue
        raw_name = str(item.get("name") or "").strip()
        model_id = raw_name.removeprefix("models/")
        if not _VALID_MODEL_ID_RE.fullmatch(model_id):
            continue
        lower_id = model_id.lower()
        if any(kw in lower_id for kw in _EXCLUDED_MODEL_KEYWORDS):
            continue
        if model_id in seen:
            continue
        seen.add(model_id)
        display = str(item.get("displayName") or "").strip()
        label = known_labels.get(model_id) or (f"{display} ({model_id})" if display else model_id)
        discovered.append({"id": model_id, "label": label})

    if not discovered:
        return list(ALLOWED_MODELS)

    # Prioritaskan model Gemini 3.5+ / 3.x di urutan atas
    def _sort_key(entry: Dict[str, str]) -> Tuple[int, str]:
        mid = entry["id"]
        if mid == DEFAULT_MODEL:
            return (0, mid)
        if mid in ALLOWED_MODEL_IDS:
            return (1, mid)
        if mid.startswith("gemini-3.5") or mid.startswith("gemini-3."):
            return (2, mid)
        if mid.startswith("gemini-3"):
            return (3, mid)
        if mid.startswith("gemini-2.5"):
            return (5, mid)
        return (6, mid)

    discovered.sort(key=_sort_key)
    return discovered[:20]


def test_gemini_connection(api_key: str, model: Optional[str] = None) -> Dict[str, Any]:
    """Uji validitas API key dan ketersediaan model lewat generateContent ringan."""
    clean_key = validate_api_key_format(api_key)
    chosen_model = normalize_model(model)
    url = f"{GEMINI_API_BASE}/models/{chosen_model}:generateContent"
    ping_payload = {
        "contents": [{"role": "user", "parts": [{"text": "Balas singkat: OK"}]}],
        "generationConfig": {"maxOutputTokens": 64},
    }
    try:
        resp = requests.post(
            url,
            headers={
                "Content-Type": "application/json",
                "x-goog-api-key": clean_key,
            },
            json=ping_payload,
            timeout=20,
        )
    except requests.Timeout as exc:
        raise GeminiServiceError("Koneksi ke Gemini API timeout saat menguji key.", status_code=504) from exc
    except requests.RequestException as exc:
        safe_err = _safe_strip_secret(str(exc), clean_key)
        raise GeminiServiceError(f"Gagal terhubung ke Gemini API: {safe_err}", status_code=502) from exc

    if not resp.ok:
        _handle_gemini_http_error(resp, clean_key)

    available_models: List[Dict[str, str]] = []
    try:
        available_models = list_available_gemini_models(clean_key)
    except GeminiServiceError:
        pass

    return {
        "ok": True,
        "model": chosen_model,
        "display_name": chosen_model,
        "masked_key": mask_api_key(clean_key),
        "models": available_models or list(ALLOWED_MODELS),
        "message": f"Koneksi berhasil! Model {chosen_model} aktif dan siap digunakan.",
    }


# ---------------------------------------------------------------------------
# Analisis Terstruktur Hasil Pemindaian
# ---------------------------------------------------------------------------

_ANALYSIS_SCHEMA: Dict[str, Any] = {
    "type": "OBJECT",
    "properties": {
        "executive_summary": {"type": "STRING"},
        "risk_posture": {
            "type": "STRING",
            "enum": ["Kritis", "Tinggi", "Sedang", "Rendah", "Baik"],
        },
        "detected_stack": {
            "type": "ARRAY",
            "items": {"type": "STRING"},
        },
        "top_priorities": {
            "type": "ARRAY",
            "items": {
                "type": "OBJECT",
                "properties": {
                    "rank": {"type": "INTEGER"},
                    "title": {"type": "STRING"},
                    "impact": {"type": "STRING"},
                    "why_now": {"type": "STRING"},
                    "concrete_fix": {"type": "STRING"},
                    "code_snippet": {"type": "STRING"},
                },
                "required": ["rank", "title", "impact", "why_now", "concrete_fix"],
            },
        },
        "attack_chains": {
            "type": "ARRAY",
            "items": {
                "type": "OBJECT",
                "properties": {
                    "title": {"type": "STRING"},
                    "involved_findings": {"type": "ARRAY", "items": {"type": "STRING"}},
                    "scenario": {"type": "STRING"},
                    "mitigation": {"type": "STRING"},
                },
                "required": ["title", "scenario", "mitigation"],
            },
        },
        "finding_assessments": {
            "type": "ARRAY",
            "items": {
                "type": "OBJECT",
                "properties": {
                    "finding_id": {"type": "INTEGER"},
                    "verdict": {
                        "type": "STRING",
                        "enum": ["valid", "likely_false_positive", "needs_manual_check"],
                    },
                    "confidence": {
                        "type": "STRING",
                        "enum": ["tinggi", "sedang", "rendah"],
                    },
                    "reason": {"type": "STRING"},
                    "suggested_triage": {
                        "type": "STRING",
                        "enum": ["open", "in_progress", "false_positive", "accepted_risk"],
                    },
                    "tailored_fix": {"type": "STRING"},
                },
                "required": ["finding_id", "verdict", "confidence", "reason", "suggested_triage", "tailored_fix"],
            },
        },
        "manual_verification_checklist": {
            "type": "ARRAY",
            "items": {
                "type": "OBJECT",
                "properties": {
                    "area": {"type": "STRING"},
                    "what_to_check": {"type": "STRING"},
                    "how_to_test": {"type": "STRING"},
                },
                "required": ["area", "what_to_check", "how_to_test"],
            },
        },
        "disclaimer": {"type": "STRING"},
    },
    "required": [
        "executive_summary",
        "risk_posture",
        "detected_stack",
        "top_priorities",
        "attack_chains",
        "finding_assessments",
        "manual_verification_checklist",
        "disclaimer",
    ],
}

_ANALYZE_SYSTEM_INSTRUCTION = (
    "Anda adalah Senior Application Security (AppSec) Engineer yang menganalisis hasil "
    "pemindaian keamanan dari ModernScanWeb-AI dalam Bahasa Indonesia yang jelas, objektif, dan profesional.\n"
    "Aturan KETAT untuk menjaga akurasi:\n"
    "1. Berpijak HANYA pada bukti yang ada di data JSON hasil pemindaian. JANGAN mengarang kerentanan "
    "atau mengklaim eksploitasi yang tidak terbukti di data.\n"
    "2. Evaluasi setiap temuan secara kritis: bedakan mana yang 'valid' (nyata berisiko), "
    "'likely_false_positive' (misal temuan informasional/generik atau proteksi alternatif sudah terlihat), "
    "atau 'needs_manual_check' (butuh verifikasi manual untuk memastikan dampaknya).\n"
    "3. Sesuaikan solusi perbaikan dan potongan konfigurasi/kode dengan teknologi/stack yang benar-benar "
    "terlihat di data scan (jika stack tidak terlihat jelas, sebutkan secara jujur dan berikan contoh paling umum).\n"
    "4. Identifikasi korelasi risiko (attack_chains) hanya jika benar-benar ada 2+ temuan yang saling memperkuat.\n"
    "5. Gunakan finding_id yang PERSIS sama dengan data input pada finding_assessments.\n"
    "6. Jika tidak ada temuan kerentanan, berikan ringkasan positif namun tetap ingatkan keterbatasan scan otomatis "
    "dan isi manual_verification_checklist."
)


def _parse_json_response(raw_text: str) -> Dict[str, Any]:
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except ValueError:
        match = re.search(r"\{[\s\S]*\}", cleaned)
        if match:
            try:
                parsed = json.loads(match.group(0))
                if isinstance(parsed, dict):
                    return parsed
            except ValueError:
                pass
    raise GeminiServiceError("Format JSON analisis dari Gemini tidak dapat dibaca. Silakan coba ulang.", status_code=502)


def _normalize_analysis(raw: Dict[str, Any], valid_finding_ids: set[int]) -> Dict[str, Any]:
    """Pastikan seluruh field struktur analisis lengkap & aman untuk dirender frontend."""
    assessments = []
    for item in raw.get("finding_assessments") or []:
        if not isinstance(item, dict):
            continue
        fid = item.get("finding_id")
        try:
            fid_int = int(fid)
        except (TypeError, ValueError):
            continue
        if valid_finding_ids and fid_int not in valid_finding_ids:
            continue
        verdict = item.get("verdict")
        if verdict not in ("valid", "likely_false_positive", "needs_manual_check"):
            verdict = "needs_manual_check"
        confidence = item.get("confidence")
        if confidence not in ("tinggi", "sedang", "rendah"):
            confidence = "sedang"
        triage = item.get("suggested_triage")
        if triage not in ("open", "in_progress", "false_positive", "accepted_risk"):
            triage = "false_positive" if verdict == "likely_false_positive" else "open"
        assessments.append({
            "finding_id": fid_int,
            "verdict": verdict,
            "confidence": confidence,
            "reason": str(item.get("reason") or "").strip(),
            "suggested_triage": triage,
            "tailored_fix": str(item.get("tailored_fix") or "").strip(),
        })

    priorities = []
    for idx, p in enumerate(raw.get("top_priorities") or [], start=1):
        if not isinstance(p, dict):
            continue
        try:
            rank_val = int(p.get("rank")) if p.get("rank") is not None else idx
        except (TypeError, ValueError):
            rank_val = idx
        priorities.append({
            "rank": rank_val,
            "title": str(p.get("title") or "").strip(),
            "impact": str(p.get("impact") or "").strip(),
            "why_now": str(p.get("why_now") or "").strip(),
            "concrete_fix": str(p.get("concrete_fix") or "").strip(),
            "code_snippet": str(p.get("code_snippet") or "").strip(),
        })

    chains = []
    for c in raw.get("attack_chains") or []:
        if not isinstance(c, dict):
            continue
        chains.append({
            "title": str(c.get("title") or "").strip(),
            "involved_findings": [str(x) for x in (c.get("involved_findings") or []) if x],
            "scenario": str(c.get("scenario") or "").strip(),
            "mitigation": str(c.get("mitigation") or "").strip(),
        })

    checklist = []
    for m in raw.get("manual_verification_checklist") or []:
        if not isinstance(m, dict):
            continue
        checklist.append({
            "area": str(m.get("area") or "").strip(),
            "what_to_check": str(m.get("what_to_check") or "").strip(),
            "how_to_test": str(m.get("how_to_test") or "").strip(),
        })

    posture = str(raw.get("risk_posture") or "Sedang").strip()
    if posture not in ("Kritis", "Tinggi", "Sedang", "Rendah", "Baik"):
        posture = "Sedang"

    return {
        "executive_summary": str(raw.get("executive_summary") or "").strip(),
        "risk_posture": posture,
        "detected_stack": [str(s).strip() for s in (raw.get("detected_stack") or []) if str(s).strip()],
        "top_priorities": priorities[:6],
        "attack_chains": chains[:5],
        "finding_assessments": assessments,
        "manual_verification_checklist": checklist[:8],
        "disclaimer": str(
            raw.get("disclaimer")
            or "Analisis AI ini membantu mempercepat triage dan perbaikan berdasarkan hasil scan otomatis. "
               "Tetap lakukan verifikasi manual pada sistem milik sendiri sebelum menerapkan perubahan di produksi."
        ).strip(),
    }


def analyze_scan_with_gemini(
    job: Any,
    api_key: str,
    model: Optional[str] = None,
    force: bool = False,
) -> Dict[str, Any]:
    """Jalankan analisis AI terstruktur untuk satu hasil scan (dengan cache lokal)."""
    if not force:
        cached = load_cached_analysis(job.id)
        if cached:
            return {**cached, "cached": True}

    clean_key = validate_api_key_format(api_key)
    chosen_model = normalize_model(model)
    context, redacted_count = build_sanitized_scan_context(job)
    valid_ids = {f["finding_id"] for f in context["findings"] if f.get("finding_id") is not None}

    user_prompt = (
        "Analisis hasil pemindaian keamanan website berikut ini secara akurat, objektif, dan terstruktur.\n"
        "Berikan hasil dalam format JSON sesuai skema.\n\n"
        f"DATA PEMINDAIAN (SUDAH DISENSOR):\n{json.dumps(context, ensure_ascii=False, indent=2)}"
    )

    payload = {
        "systemInstruction": {"parts": [{"text": _ANALYZE_SYSTEM_INSTRUCTION}]},
        "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
        "generationConfig": {
            "temperature": 0.2,
            "responseMimeType": "application/json",
            "responseSchema": _ANALYSIS_SCHEMA,
        },
    }

    raw_text = _call_gemini_generate(clean_key, chosen_model, payload, timeout=75)
    parsed = _parse_json_response(raw_text)
    normalized = _normalize_analysis(parsed, valid_ids)

    result = {
        "job_id": job.id,
        "model": chosen_model,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "redacted_count": redacted_count,
        "findings_analyzed": context["findings_analyzed"],
        "findings_total": context["findings_total"],
        "cached": False,
        "analysis": normalized,
    }
    save_cached_analysis(job.id, result)
    return result


# ---------------------------------------------------------------------------
# Chat Tanya-Jawab Interaktif Berbasis Konteks Scan
# ---------------------------------------------------------------------------

_CHAT_SYSTEM_INSTRUCTION = (
    "Anda adalah Asisten Keamanan Aplikasi Web (AppSec) bawaan ModernScanWeb-AI.\n"
    "Jawab pertanyaan pengguna dalam Bahasa Indonesia yang ringkas, akurat, teknis namun mudah dipahami.\n"
    "Aturan ketat:\n"
    "1. Jawab HANYA berdasarkan data hasil pemindaian yang diberikan (jangan mengarang temuan baru yang tidak ada di data).\n"
    "2. Jika pengguna meminta kode/konfigurasi perbaikan (Nginx, Apache, Express, Laravel, Django, Cloudflare, dll.), "
    "berikan konfigurasi yang aman dan siap pakai (defensif).\n"
    "3. JANGAN memberikan payload eksploitasi berbahaya atau instruksi serangan terhadap sistem pihak ketiga; "
    "fokus pada verifikasi defensif, pemahaman risiko, dan perbaikan.\n"
    "4. Gunakan format teks rapi (poin bernomor atau blok kode ``` ... ``` bila relevan)."
)


def chat_about_scan_with_gemini(
    job: Any,
    question: str,
    api_key: str,
    model: Optional[str] = None,
    history: Optional[List[Dict[str, str]]] = None,
) -> Dict[str, Any]:
    """Jawab pertanyaan lanjutan pengguna tentang hasil pemindaian aktif."""
    clean_key = validate_api_key_format(api_key)
    chosen_model = normalize_model(model)
    clean_question, q_redacted = redact_sensitive_text((question or "").strip())
    if not clean_question:
        raise GeminiServiceError("Pertanyaan tidak boleh kosong.", status_code=400)

    context, ctx_redacted = build_sanitized_scan_context(job)
    context_preamble = (
        "Konteks hasil pemindaian ModernScanWeb-AI (data sensitif sudah disensor):\n"
        f"{json.dumps(context, ensure_ascii=False)}"
    )

    contents: List[Dict[str, Any]] = [
        {"role": "user", "parts": [{"text": context_preamble}]},
        {
            "role": "model",
            "parts": [
                {
                    "text": (
                        "Baik, saya sudah membaca hasil pemindaian tersebut. "
                        "Silakan ajukan pertanyaan mengenai temuan, validasi risiko, atau cara perbaikannya."
                    )
                }
            ],
        },
    ]

    # Pastikan giliran user/model selalu berselang-seling sesuai aturan Gemini API
    for turn in (history or [])[-8:]:
        role = "model" if turn.get("role") in ("assistant", "model") else "user"
        msg_clean, _ = redact_sensitive_text(str(turn.get("content") or "")[:1500])
        msg_clean = msg_clean.strip()
        if not msg_clean:
            continue
        last_role = contents[-1]["role"]
        if role == last_role:
            # Gabungkan pesan berurutan dengan peran yang sama agar tidak ditolak HTTP 400
            contents[-1]["parts"][0]["text"] += "\n\n" + msg_clean
        else:
            contents.append({"role": role, "parts": [{"text": msg_clean}]})

    if contents[-1]["role"] == "user":
        contents[-1]["parts"][0]["text"] += "\n\n" + clean_question[:2000]
    else:
        contents.append({"role": "user", "parts": [{"text": clean_question[:2000]}]})

    payload = {
        "systemInstruction": {"parts": [{"text": _CHAT_SYSTEM_INSTRUCTION}]},
        "contents": contents,
        "generationConfig": {
            "temperature": 0.3,
            "maxOutputTokens": 4096,
        },
    }

    answer = _call_gemini_generate(clean_key, chosen_model, payload, timeout=60)
    return {
        "job_id": job.id,
        "model": chosen_model,
        "redacted_count": ctx_redacted + q_redacted,
        "answer": answer,
        "answered_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }

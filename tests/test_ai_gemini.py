"""Uji fitur Asisten Analisis AI Gemini (BYOK): redaction, key management, analisis, cache, dan chat."""

import json
import uuid
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

import app.ai_gemini as ai_mod
import app.config as cfg
from app.database import SessionLocal
from app.main import app
from app.models import ScanFinding, ScanJob


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(cfg, "REPORTS_ROOT", tmp_path / "reports")
    monkeypatch.setattr(cfg, "BASE_DIR", tmp_path)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    with TestClient(app) as c:
        yield c


def _seed_scan(status="completed"):
    jid = str(uuid.uuid4())
    db = SessionLocal()
    try:
        db.add(
            ScanJob(
                id=jid,
                target="https://demo-app.example",
                mode="web",
                builtin_only=True,
                status=status,
                total_findings=2,
                high_count=1,
                medium_count=1,
                created_at=datetime.now(timezone.utc),
            )
        )
        f1 = ScanFinding(
            job_id=jid,
            severity="HIGH",
            module="CORS",
            detail="Header CORS merefleksikan Origin dengan credentials. Cookie: sessionid=rahasia123456",
            recommendation="Batasi allowlist Origin.",
        )
        f2 = ScanFinding(
            job_id=jid,
            severity="MEDIUM",
            module="Headers",
            detail="Header Content-Security-Policy tidak ditemukan pada server Nginx.",
            recommendation="Tambahkan CSP.",
        )
        db.add_all([f1, f2])
        db.commit()
        db.refresh(f1)
        db.refresh(f2)
        return jid, [f1.id, f2.id]
    finally:
        db.close()


def _fake_gemini_response(text_payload: str, status_code: int = 200):
    mock_resp = MagicMock()
    mock_resp.ok = 200 <= status_code < 300
    mock_resp.status_code = status_code
    mock_resp.text = text_payload
    mock_resp.json.return_value = {
        "candidates": [{"content": {"parts": [{"text": text_payload}]}}]
    }
    return mock_resp


def test_redaction_menyensor_data_sensitif():
    raw = (
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF12345 "
        "Cookie: sessionid=supersecret999; csrftoken=csrfsecret888; Path=/; SameSite=Lax "
        "api_key=AIzaSyDummyKeyValue1234567890abcd "
        "password=MyPassword123!"
    )
    cleaned, count = ai_mod.redact_sensitive_text(raw)
    assert count >= 5
    assert "supersecret999" not in cleaned
    assert "csrfsecret888" not in cleaned
    assert "Path=/" in cleaned  # atribut non-rahasia tetap dipertahankan
    assert "AIzaSyDummyKeyValue1234567890abcd" not in cleaned
    assert "MyPassword123!" not in cleaned
    assert "eyJhbGciOiJIUzI1NiI" not in cleaned


def test_normalisasi_rank_non_angka_tidak_crash():
    norm = ai_mod._normalize_analysis(
        {
            "executive_summary": "Ringkasan.",
            "risk_posture": "Sedang",
            "top_priorities": [
                {"rank": "#1", "title": "Fix", "impact": "x", "why_now": "y", "concrete_fix": "z"}
            ],
        },
        set(),
    )
    assert norm["top_priorities"][0]["rank"] == 1


def test_allowlist_model_menolak_injeksi_path():
    assert ai_mod.normalize_model("gemini-3.5-flash-lite") == "gemini-3.5-flash-lite"
    assert ai_mod.normalize_model("gemini-2.5-flash") == "gemini-2.5-flash"
    with pytest.raises(ai_mod.GeminiServiceError) as exc:
        ai_mod.normalize_model("../v1/evil")
    assert exc.value.status_code == 400
    with pytest.raises(ai_mod.GeminiServiceError) as exc2:
        ai_mod.normalize_model("gemini-3..evil")
    assert exc2.value.status_code == 400


def test_simpan_status_dan_hapus_key_lokal(client):
    st0 = client.get("/api/ai/status").json()
    assert st0["server_key_configured"] is False
    assert st0["source"] == "none"

    dummy_key = "AIzaSyTestLocalKey1234567890XYZ"
    saved = client.post("/api/ai/key", json={"api_key": dummy_key, "model": "gemini-2.5-flash"})
    assert saved.status_code == 200
    body = saved.json()
    assert body["server_key_configured"] is True
    assert body["source"] == "local_file"
    assert dummy_key not in json.dumps(body)  # key asli tidak pernah dibocorkan
    assert body["masked_key"].startswith("AIza") and body["masked_key"].endswith("0XYZ")

    deleted = client.delete("/api/ai/key")
    assert deleted.status_code == 200
    assert deleted.json()["server_key_configured"] is False


def test_analisis_ai_byok_header_dan_cache(client):
    jid, fids = _seed_scan("completed")

    # Sebelum analisis, cache belum ada
    pre = client.get(f"/api/ai/scans/{jid}").json()
    assert pre["available"] is False

    # Tanpa key harus menolak 400
    no_key = client.post(f"/api/ai/scans/{jid}/analyze", json={})
    assert no_key.status_code == 400

    structured = {
        "executive_summary": "Ditemukan risiko CORS dan hilangnya CSP pada server Nginx.",
        "risk_posture": "Tinggi",
        "detected_stack": ["Nginx"],
        "top_priorities": [
            {
                "rank": 1,
                "title": "Batasi CORS Allowlist",
                "impact": "Pencurian data sesi lintas-origin",
                "why_now": "Temuan HIGH aktif bersama cookie sesi",
                "concrete_fix": "Gunakan allowlist domain eksplisit.",
                "code_snippet": "add_header Access-Control-Allow-Origin https://app.example;",
            }
        ],
        "attack_chains": [
            {
                "title": "CORS Longgar + Tanpa CSP",
                "involved_findings": ["CORS", "Headers"],
                "scenario": "Situs eksternal dapat membaca respons terautentikasi.",
                "mitigation": "Kunci origin CORS dan aktifkan CSP.",
            }
        ],
        "finding_assessments": [
            {
                "finding_id": fids[0],
                "verdict": "valid",
                "confidence": "tinggi",
                "reason": "Refleksi Origin dengan credentials berisiko nyata.",
                "suggested_triage": "open",
                "tailored_fix": "Tetapkan allowlist origin di konfigurasi aplikasi.",
            },
            {
                "finding_id": fids[1],
                "verdict": "needs_manual_check",
                "confidence": "sedang",
                "reason": "Periksa apakah CSP disuntikkan oleh CDN/reverse proxy.",
                "suggested_triage": "in_progress",
                "tailored_fix": "Tambahkan header CSP Report-Only di Nginx.",
            },
        ],
        "manual_verification_checklist": [
            {
                "area": "A01 Broken Access Control (IDOR)",
                "what_to_check": "Uji akses data antar pengguna.",
                "how_to_test": "Ganti ID objek dengan akun uji lain.",
            }
        ],
        "disclaimer": "Verifikasi manual tetap diperlukan.",
    }

    fake_resp = _fake_gemini_response(json.dumps(structured))
    with patch("app.ai_gemini.requests.post", return_value=fake_resp) as mock_post:
        res = client.post(
            f"/api/ai/scans/{jid}/analyze",
            headers={"X-Gemini-Api-Key": "AIzaSyBrowserKey1234567890ABCD"},
            json={"model": "gemini-2.5-flash", "force": False},
        )
        assert res.status_code == 200
        payload = res.json()
        assert payload["available"] is True
        assert payload["cached"] is False
        assert payload["redacted_count"] >= 1
        assert payload["analysis"]["risk_posture"] == "Tinggi"
        assert len(payload["analysis"]["finding_assessments"]) == 2

        # Pastikan cookie sensitif sudah disensor di payload yang dikirim ke Gemini
        sent_body = json.dumps(mock_post.call_args.kwargs["json"])
        assert "rahasia123456" not in sent_body
        assert "[REDACTED_COOKIE]" in sent_body
        # Pastikan key dikirim lewat header, bukan query string
        assert "AIzaSyBrowserKey1234567890ABCD" not in mock_post.call_args.args[0]
        assert mock_post.call_args.kwargs["headers"]["x-goog-api-key"] == "AIzaSyBrowserKey1234567890ABCD"

    # Panggilan kedua tanpa force harus memakai cache lokal (tidak memanggil requests.post)
    with patch("app.ai_gemini.requests.post") as mock_post2:
        res_cached = client.post(f"/api/ai/scans/{jid}/analyze", json={"force": False})
        assert res_cached.status_code == 200
        assert res_cached.json()["cached"] is True
        mock_post2.assert_not_called()


def test_chat_tanya_jawab_scan(client):
    jid, _ = _seed_scan("completed")
    fake_resp = _fake_gemini_response("Gunakan `add_header Content-Security-Policy` di Nginx Anda.")
    with patch("app.ai_gemini.requests.post", return_value=fake_resp):
        res = client.post(
            f"/api/ai/scans/{jid}/chat",
            headers={"X-Gemini-Api-Key": "AIzaSyBrowserKey1234567890ABCD"},
            json={
                "question": "Bagaimana cara pasang CSP di Nginx?",
                "model": "gemini-2.5-flash",
                "history": [{"role": "user", "content": "Halo"}],
            },
        )
    assert res.status_code == 200
    data = res.json()
    assert "Content-Security-Policy" in data["answer"]
    assert data["redacted_count"] >= 1


def test_default_model_dan_daftar_model_dinamis(client):
    st = client.get("/api/ai/status").json()
    assert st["default_model"] == "gemini-3.5-flash-lite"
    model_ids = [m["id"] for m in st["models"]]
    assert "gemini-3.5-flash-lite" in model_ids

    fake_models_resp = MagicMock()
    fake_models_resp.ok = True
    fake_models_resp.status_code = 200
    fake_models_resp.json.return_value = {
        "models": [
            {
                "name": "models/gemini-3.5-flash-lite",
                "displayName": "Gemini 3.5 Flash-Lite",
                "supportedGenerationMethods": ["generateContent"],
            },
            {
                "name": "models/gemini-3.5-flash",
                "displayName": "Gemini 3.5 Flash",
                "supportedGenerationMethods": ["generateContent"],
            },
            {
                "name": "models/text-embedding-004",
                "displayName": "Embedding",
                "supportedGenerationMethods": ["embedContent"],
            },
        ]
    }
    with patch("app.ai_gemini.requests.get", return_value=fake_models_resp):
        res = client.post(
            "/api/ai/models",
            headers={"X-Gemini-Api-Key": "AIzaSyBrowserKey1234567890ABCD"},
            json={},
        )
    assert res.status_code == 200
    ids = [m["id"] for m in res.json()["models"]]
    assert ids == ["gemini-3.5-flash-lite", "gemini-3.5-flash"]

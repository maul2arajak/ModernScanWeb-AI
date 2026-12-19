"""Unit test untuk fitur upgrade portofolio profesional ModernScanWeb:
- Modul API Security (JWT pasif, GraphQL introspection/batching, OpenAPI exposure)
- Validasi Authenticated Scan (cookie & custom headers anti-CRLF)
- Triage temuan (PATCH /api/scans/{job_id}/findings/{finding_id})
- Statistik tren (/api/scans/stats), /health, dan /metrics Prometheus
- Tema laporan HTML cetak-PDF
"""

import base64
import json
from unittest.mock import patch

from app.database import SessionLocal, init_db
from app.main import health_check, prometheus_metrics
from app.models import ScanFinding, ScanJob
from app.proses_scan import susun_perintah
from app.routes.scans import get_scan_stats, update_finding_triage
from app.schemas import FindingTriageRequest, ScanCreateRequest
from engine.checks.api_security import analyze_jwt, check_api_security
from engine.http_client import Resp
from engine.laporan.tema_html import CSS as HTML_REPORT_CSS


def _make_jwt(header: dict, payload: dict, sig: str = "sig123") -> str:
    h = base64.urlsafe_b64encode(json.dumps(header).encode()).decode().rstrip("=")
    p = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return f"{h}.{p}.{sig}"


def test_analyze_jwt_detects_alg_none_no_exp_and_sensitive_claims():
    bad_tok = _make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "1", "password": "rahasia"}, sig="")
    findings = analyze_jwt(bad_tok, source="Authorization")
    severities = {f["severity"] for f in findings}
    details = " ".join(f["detail"] for f in findings)
    assert "CRITICAL" in severities
    assert "MEDIUM" in severities
    assert "HIGH" in severities
    assert "CWE-345" in details and "CWE-613" in details and "CWE-200" in details


def test_check_api_security_graphql_openapi_and_jwt():
    good_tok = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "42", "exp": 1999999999})

    def fake_fetch(url, timeout=10, headers=None, method="GET", follow_redirects=True, data=None):
        if url.endswith("/graphql") and method == "POST":
            body = data.decode("utf-8") if data else ""
            if "__schema" in body:
                return Resp(200, {}, '{"data":{"__schema":{"queryType":{"name":"Query"}}}}', url)
            return Resp(200, {}, '[{"data":{"__typename":"Query"}},{"data":{"__typename":"Query"}}]', url)
        if url.endswith("/openapi.json"):
            return Resp(200, {}, '{"openapi":"3.1.0","paths":{"/users":{}}}', url)
        return Resp(404, {}, "not found", url)

    with patch("engine.checks.api_security.fetch_url", side_effect=fake_fetch):
        res = check_api_security("https://api.contoh.test", custom_headers={"Authorization": f"Bearer {good_tok}"})
    assert res["status"] == "OK"
    details = " ".join(f["detail"] for f in res["findings"])
    assert "GraphQL Introspection" in details
    assert "batching" in details
    assert "OpenAPI/Swagger" in details


def test_authenticated_scan_validation_and_command_builder():
    req = ScanCreateRequest(
        target="https://contoh.test",
        authorized=True,
        cookie="sid=abc123",
        custom_headers=["Authorization: Bearer token123", "X-Test: 1"],
    )
    cmd = susun_perintah(
        req.target, req.mode, req.builtin_only, req.authorized, req.no_dns, "60", "reports/test",
        cookie=req.cookie, custom_headers=req.custom_headers,
    )
    assert "--cookie" in cmd and "sid=abc123" in cmd
    assert cmd.count("--header") == 2

    # Tolak CRLF injection pada cookie & header
    for bad in ({"cookie": "a=1\r\nX-Evil: 1"}, {"custom_headers": ["X-Test: 1\nInjected: 2"]}):
        failed = False
        try:
            ScanCreateRequest(target="https://contoh.test", authorized=True, **bad)
        except Exception:
            failed = True
        assert failed, f"Seharusnya menolak CRLF pada {bad}"


def test_triage_stats_health_and_metrics_endpoints():
    init_db()
    job_id = "test-upgrade-job-001"
    db = SessionLocal()
    try:
        db.query(ScanFinding).filter(ScanFinding.job_id == job_id).delete()
        db.query(ScanJob).filter(ScanJob.id == job_id).delete()
        job = ScanJob(
            id=job_id, target="https://portfolio.test", mode="fast", builtin_only=True,
            status="completed", total_findings=1, high_count=1,
        )
        db.add(job)
        db.flush()
        finding = ScanFinding(
            job_id=job_id, severity="HIGH", module="API Security",
            detail="Contoh temuan uji", recommendation="Perbaiki segera",
        )
        db.add(finding)
        db.commit()
        db.refresh(finding)
        fid = finding.id
    finally:
        db.close()

    try:
        # 1. /health
        h = health_check()
        assert h["status"] == "ok" and h["database"] == "ok" and h["uptime_seconds"] >= 0

        # 2. /metrics (Prometheus)
        m = prometheus_metrics()
        assert "modernscan_scans_total" in m
        assert "modernscan_findings_by_severity" in m

        # 3. /api/scans/stats & PATCH triage
        db2 = SessionLocal()
        try:
            body = get_scan_stats(limit=12, db=db2)
            assert body["total_scans"] >= 1 and isinstance(body["trend"], list)

            updated = update_finding_triage(
                job_id=job_id,
                finding_id=fid,
                req=FindingTriageRequest(triage_status="false_positive", triage_note="Sudah dikonfirmasi aman di lab"),
                db=db2,
            )
            assert updated.triage_status == "false_positive"
            assert updated.triage_note == "Sudah dikonfirmasi aman di lab"
        finally:
            db2.close()
    finally:
        db = SessionLocal()
        try:
            db.query(ScanFinding).filter(ScanFinding.job_id == job_id).delete()
            db.query(ScanJob).filter(ScanJob.id == job_id).delete()
            db.commit()
        finally:
            db.close()


def test_html_report_theme_supports_print_pdf():
    assert "@media print" in HTML_REPORT_CSS
    assert "#0f172a" in HTML_REPORT_CSS

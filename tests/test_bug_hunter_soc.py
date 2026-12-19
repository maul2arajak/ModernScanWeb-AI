"""Unit test untuk fitur Bug Hunter, SOC/SIEM, dan integrasi Kali Linux ModernScanWeb."""

import json
from email.message import Message
from unittest.mock import patch

from app.database import SessionLocal, init_db
from app.models import ScanFinding, ScanJob
from app.routes.scans import export_siem
from engine.alat.kali_extra import parse_amass, parse_checkov, parse_hadolint
from engine.checks.js_secrets import check_js_secrets, scan_js_content
from engine.checks.policy_hygiene import analyze_csp_deep, check_policy_hygiene
from engine.http_client import Resp


def _hdrs(pairs: list[tuple[str, str]]) -> Message:
    m = Message()
    for k, v in pairs:
        m.add_header(k, v)
    return m


def test_js_secrets_detects_keys_sourcemap_and_endpoints_with_masking():
    sample_js = """
    const awsKey = "AKIA1234567890ABCDEF";
    const gKey = "AIzaSyA1234567890abcdefghijkLMNOPQRSTUV";
    fetch("/api/v1/admin/users");
    //# sourceMappingURL=app.bundle.js.map
    """
    findings, endpoints = scan_js_content(sample_js, "/static/app.js")
    details = " ".join(f["detail"] for f in findings)
    assert "AWS Access Key ID" in details
    assert "Google API Key" in details
    assert "AKIA1234567890ABCDEF" not in details  # kunci asli harus disamarkan!
    assert "Source Map" in details
    assert "/api/v1/admin/users" in endpoints


def test_check_js_secrets_end_to_end():
    html = '<html><script src="/assets/main.js"></script></html>'
    js_body = 'const fb="https://demo-app.firebaseio.com"; fetch("/api/v2/orders");'

    def fake_fetch(url, timeout=8, headers=None, method="GET", follow_redirects=True, data=None):
        if url.endswith("/assets/main.js"):
            return Resp(200, _hdrs([]), js_body, url)
        return Resp(200, _hdrs([]), html, url)

    with patch("engine.checks.js_secrets.fetch_url", side_effect=fake_fetch):
        res = check_js_secrets("https://shop.contoh.test")
    assert res["status"] == "OK"
    details = " ".join(f["detail"] for f in res["findings"])
    assert "Firebase" in details and "/api/v2/orders" in details


def test_policy_hygiene_csp_cache_ws_and_takeover():
    csp_findings = analyze_csp_deep("default-src * 'unsafe-inline' 'unsafe-eval'")
    sevs = {f["severity"] for f in csp_findings}
    assert "HIGH" in sevs and "MEDIUM" in sevs

    resp_headers = _hdrs([
        ("Content-Security-Policy", "script-src 'self' 'unsafe-inline'"),
        ("Set-Cookie", "sid=123; Path=/"),
        ("Cache-Control", "public, max-age=3600"),
    ])
    body = "<html>There isn't a GitHub Pages site here <script>new WebSocket('ws://live.contoh.test/ws')</script></html>"

    def fake_fetch(url, timeout=8, headers=None, method="GET", follow_redirects=True, data=None):
        if "cloudflare-dns.com" in url:
            return Resp(200, _hdrs([]), json.dumps({"Answer": [{"type": 5, "data": "olduser.github.io."}]}), url)
        return Resp(404, resp_headers, body, url)

    with patch("engine.checks.policy_hygiene.fetch_url", side_effect=fake_fetch):
        res = check_policy_hygiene("docs.contoh.test", "https://docs.contoh.test")
    assert res["status"] == "OK"
    details = " ".join(f["detail"] for f in res["findings"])
    assert "unsafe-inline" in details
    assert "Cache-Control" in details
    assert "ws://live.contoh.test/ws" in details
    assert "Subdomain Takeover" in details


def test_kali_extra_parsers_amass_checkov_hadolint():
    amass_out = "api.contoh.test\ndev.contoh.test\nother.domain.net\n"
    am = parse_amass(amass_out, root_domain="contoh.test")
    assert len(am) == 1 and "api.contoh.test" in am[0]["detail"] and "other.domain.net" not in am[0]["detail"]

    ckv_out = json.dumps({"results": {"failed_checks": [
        {"check_id": "CKV_DOCKER_2", "check_name": "Ensure HEALTHCHECK exists", "file_path": "/Dockerfile", "severity": "MEDIUM"}
    ]}})
    ck = parse_checkov(ckv_out)
    assert len(ck) == 1 and "CKV_DOCKER_2" in ck[0]["detail"]

    hl_out = json.dumps([{"code": "DL3002", "line": 4, "level": "warning", "message": "Last USER should not be root"}])
    hl = parse_hadolint(hl_out)
    assert len(hl) == 1 and hl[0]["severity"] == "MEDIUM" and "DL3002" in hl[0]["detail"]


def test_export_siem_ecs_ndjson():
    init_db()
    job_id = "test-siem-job-001"
    db = SessionLocal()
    try:
        db.query(ScanFinding).filter(ScanFinding.job_id == job_id).delete()
        db.query(ScanJob).filter(ScanJob.id == job_id).delete()
        job = ScanJob(
            id=job_id, target="https://soc.contoh.test", mode="fast", builtin_only=True,
            status="completed", total_findings=1, critical_count=1,
        )
        db.add(job)
        db.flush()
        db.add(ScanFinding(
            job_id=job_id, severity="CRITICAL", module="JS Secrets & Frontend Recon",
            detail="Terdeteksi AWS Access Key ID", recommendation="Rotasi kunci", triage_status="in_progress",
        ))
        db.commit()

        resp = export_siem(job_id=job_id, db=db)
        lines = [ln for ln in resp.body.decode("utf-8").splitlines() if ln.strip()]
        assert len(lines) == 1
        evt = json.loads(lines[0])
        assert evt["ecs"]["version"] == "8.11"
        assert evt["event"]["kind"] == "alert" and evt["event"]["severity"] == 95
        assert evt["vulnerability"]["severity"] == "CRITICAL"
        assert evt["modernscan"]["triage_status"] == "in_progress"
    finally:
        db.query(ScanFinding).filter(ScanFinding.job_id == job_id).delete()
        db.query(ScanJob).filter(ScanJob.id == job_id).delete()
        db.commit()
        db.close()

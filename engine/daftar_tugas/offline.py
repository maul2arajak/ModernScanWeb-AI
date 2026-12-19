"""Audit offline: folder kode (gitleaks, trivy, semgrep, ...), image container, dan impor laporan Burp."""

import os

from engine.alat import (
    import_burp_report,
    parse_semgrep,
    parse_trivy,
    run_checkov,
    run_external_tool,
    run_gitleaks,
    run_grype,
    run_hadolint,
    run_osv_scanner,
    run_syft,
    run_trufflehog,
)
from engine.http_client import skipped


def _gabung(nama, hasil):
    """Satukan beberapa hasil (folder + riwayat git) menjadi satu modul laporan."""
    status = next((s for s in ("ERROR", "SKIPPED", "OK") if any(r["status"] == s for r in hasil)), "OK")
    findings = [dict(f, module=nama) for r in hasil for f in r["findings"]]
    return {"name": nama, "status": status, "duration": round(sum(r["duration"] for r in hasil), 2),
            "output": "\n\n".join(f"{r['name']}: {r['output']}" for r in hasil), "findings": findings}


def _tugas_kode(args, path):
    tt = args.tool_timeout
    return [
        ("gitleaks", lambda: run_gitleaks(path, timeout=tt)),
        ("trivy", lambda: run_external_tool(
            "Dependency/IaC/Secret Scan (trivy)",
            ["trivy", "fs", "--quiet", "--format", "json", "--scanners", "vuln,secret,misconfig", path],
            timeout=tt, parser=parse_trivy, raw=False, hint="Pasang trivy: https://trivy.dev")),
        ("semgrep", lambda: run_external_tool(
            "SAST (semgrep)",
            ["semgrep", "scan", "--config", "auto", "--json", "--quiet", "--metrics", "off", path],
            timeout=max(tt, 600), parser=parse_semgrep, raw=False, hint="Pasang: pip install semgrep")),
        ("trufflehog", lambda: _gabung("Secret Scan (trufflehog)", run_trufflehog(path, timeout=tt))),
        ("osv-scanner", lambda: run_osv_scanner(path, timeout=tt)),
        ("syft", lambda: run_syft(path, args.reports_dir, timeout=tt)),
        ("grype", lambda: run_grype(path, timeout=max(tt, 600))),
        ("checkov", lambda: run_checkov(path, timeout=max(tt, 300))),
        ("hadolint", lambda: run_hadolint(path, timeout=min(tt, 120))),
    ]


def _tugas_image(args):
    tt = args.tool_timeout
    return [
        ("syft-image", lambda: run_syft(args.image, args.reports_dir, timeout=max(tt, 600), image=True)),
        ("grype-image", lambda: run_grype(args.image, timeout=max(tt, 900), image=True)),
    ]


def build_offline_tasks(args):
    tasks = []
    if args.code:
        path = os.path.abspath(args.code)
        if os.path.isdir(path):
            tasks += _tugas_kode(args, path)
        else:
            tasks.append(("code", lambda: skipped("Code Audit", f"Folder tidak ditemukan: {path}")))
    if args.image:
        tasks += _tugas_image(args)
    for i, path in enumerate(args.burp_import):
        tasks.append((f"burp-import-{i}", lambda p=path: import_burp_report(p)))
    return tasks

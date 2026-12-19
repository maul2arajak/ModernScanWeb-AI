"""Integrasi tool tambahan Kali Linux & DevSecOps: amass (recon pasif), checkov (IaC), hadolint (Dockerfile)."""

import json
import os
import re

from engine.alat.bantu import map_sev
from engine.alat.jalankan import run_external_tool
from engine.http_client import is_ip, mk, skipped

_SUB_RE = re.compile(r"\b([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)\b")


def parse_amass(out: str, root_domain: str = "") -> list[dict]:
    """Ambil daftar unik subdomain dari output teks `amass enum -passive`."""
    root = root_domain.lower().strip(".")
    subs = set()
    for line in out.splitlines():
        for match in _SUB_RE.findall(line.lower()):
            if root and (match == root or match.endswith("." + root)):
                subs.add(match)
            elif not root:
                subs.add(match)
    if not subs:
        return []
    ordered = sorted(subs)
    shown = ", ".join(ordered[:15]) + (f" (+{len(ordered) - 15} lainnya)" if len(ordered) > 15 else "")
    return [mk(
        "INFO",
        "",
        f"Amass menemukan {len(ordered)} aset/subdomain: {shown}",
        "Inventarisasi seluruh aset di SOC/CMDB dan pastikan tidak ada subdomain terlantar (dangling DNS).",
    )]


def run_amass_module(host: str, timeout: int = 180):
    """Jalankan `amass enum -passive` untuk pemetaan permukaan serangan (Bug Hunter / SOC)."""
    if is_ip(host) or "." not in host:
        return skipped("Passive Asset Enum (amass)", "Target berupa IP/localhost; amass membutuhkan nama domain.")
    return run_external_tool(
        "Passive Asset Enum (amass)",
        ["amass", "enum", "-passive", "-nocolor", "-d", host],
        timeout=timeout,
        parser=lambda out: parse_amass(out, root_domain=host),
        raw=False,
        hint="Pasang di Kali Linux: sudo apt install amass",
    )


_CKV_SEV = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "INFO": "INFO"}


def parse_checkov(out: str) -> list[dict]:
    """Parser output JSON dari `checkov -d <path> -o json` (IaC: Dockerfile, Kubernetes, Terraform)."""
    try:
        data = json.loads(out)
    except ValueError:
        return []
    blocks = data if isinstance(data, list) else [data]
    findings: list[dict] = []
    for block in blocks:
        if not isinstance(block, dict):
            continue
        failed = (block.get("results") or {}).get("failed_checks") or []
        for item in failed[:60]:
            cid = item.get("check_id", "CKV")
            name = item.get("check_name", "Misconfiguration IaC")
            file_path = item.get("file_path", "")
            sev = map_sev(item.get("severity") or "MEDIUM", _CKV_SEV, default="MEDIUM")
            findings.append(mk(
                sev,
                "",
                f"[{cid}] {name} ({file_path})",
                item.get("guideline") or "Perbaiki konfigurasi IaC sesuai rekomendasi Checkov.",
            ))
    return findings


def run_checkov(path: str, timeout: int = 300):
    """Jalankan Checkov pada direktori proyek (`--code`) untuk audit Dockerfile/K8s/Terraform."""
    return run_external_tool(
        "IaC Security Audit (checkov)",
        ["checkov", "-d", path, "-o", "json", "--quiet", "--soft-fail"],
        timeout=timeout,
        parser=parse_checkov,
        raw=False,
        hint="Pasang: pipx install checkov atau pip install checkov",
    )


def parse_hadolint(out: str) -> list[dict]:
    """Parser output JSON dari `hadolint -f json Dockerfile`."""
    try:
        items = json.loads(out)
    except ValueError:
        return []
    if not isinstance(items, list):
        return []
    level_map = {"error": "HIGH", "warning": "MEDIUM", "info": "LOW", "style": "INFO"}
    findings: list[dict] = []
    for it in items[:50]:
        sev = level_map.get(str(it.get("level", "")).lower(), "LOW")
        code = it.get("code", "DL")
        line = it.get("line", "?")
        msg = it.get("message", "Isu keamanan Dockerfile")
        findings.append(mk(
            sev,
            "",
            f"[{code}] Dockerfile baris {line}: {msg}",
            "Terapkan prinsip least privilege (non-root USER, pin versi image, minimalkan layer) pada Dockerfile.",
        ))
    return findings


def run_hadolint(path: str, timeout: int = 120):
    """Jalankan Hadolint bila direktori `--code` memiliki Dockerfile."""
    dockerfile = os.path.join(path, "Dockerfile")
    if not os.path.isfile(dockerfile):
        return skipped("Dockerfile Audit (hadolint)", "Tidak ditemukan file Dockerfile di folder target.")
    return run_external_tool(
        "Dockerfile Audit (hadolint)",
        ["hadolint", "-f", "json", dockerfile],
        timeout=timeout,
        parser=parse_hadolint,
        raw=False,
        hint="Pasang hadolint: https://github.com/hadolint/hadolint/releases",
    )

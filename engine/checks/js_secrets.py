"""Pemeriksaan pasif berkas JavaScript frontend: kebocoran API key/secret, source map terbuka, dan endpoint internal."""

import re
import time
from urllib.parse import urljoin, urlparse

from engine.http_client import fetch_url, mk, result

M_JS_SECRETS = "JS Secrets & Frontend Recon"

_SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)
_SOURCEMAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"<>]+)")
_ENDPOINT_RE = re.compile(r"""["'](/(?:api|v[1-9]|graphql|admin|internal|auth|oauth)/[A-Za-z0-9_./:-]{2,80})["']""")

# Pola secret bernilai tinggi untuk Bug Hunter / AppSec (nilai disamarkan di laporan)
_SECRET_PATTERNS = [
    ("AWS Access Key ID", "CRITICAL", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Stripe Live Secret Key", "CRITICAL", re.compile(r"\bsk_live_[0-9a-zA-Z]{20,}\b")),
    ("GitHub Personal Access Token", "CRITICAL", re.compile(r"\b(?:ghp_[0-9a-zA-Z]{30,}|github_pat_[0-9a-zA-Z_]{30,})\b")),
    ("Private Key PEM", "CRITICAL", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Google API Key", "HIGH", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Slack Token", "HIGH", re.compile(r"\bxox[baprs]-[0-9a-zA-Z-]{16,}\b")),
    ("Firebase Realtime DB URL", "MEDIUM", re.compile(r"https://[a-z0-9-]+\.firebaseio\.com\b", re.I)),
]


def _mask(val: str) -> str:
    if len(val) <= 10:
        return val[:3] + "***"
    return f"{val[:6]}...{val[-4:]}"


def scan_js_content(js_text: str, source_label: str) -> tuple[list[dict], list[str]]:
    """Analisis satu teks JavaScript dan kembalikan (findings, endpoints)."""
    findings: list[dict] = []
    seen_keys: set[tuple[str, str]] = set()

    for name, sev, pat in _SECRET_PATTERNS:
        for match in pat.findall(js_text):
            masked = _mask(match)
            key = (name, masked)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            cwe = "CWE-200" if sev == "MEDIUM" else "CWE-798"
            findings.append(mk(
                sev,
                M_JS_SECRETS,
                f"Terdeteksi {name} ({masked}) pada {source_label} [{cwe}]",
                "Segera cabut/rotasi kunci terkait dan pindahkan kredensial ke server backend (jangan pernah di-bundle di JS frontend).",
            ))

    smap = _SOURCEMAP_RE.search(js_text)
    if smap:
        findings.append(mk(
            "LOW",
            M_JS_SECRETS,
            f"Referensi Source Map ditemukan ({smap.group(1)[:80]}) pada {source_label} [CWE-540]",
            "Nonaktifkan publikasi file .js.map di lingkungan produksi agar source code frontend asli tidak terekspos.",
        ))

    endpoints = sorted(set(_ENDPOINT_RE.findall(js_text)))
    return findings, endpoints


def check_js_secrets(base_url: str, timeout: int = 8, custom_headers=None, max_scripts: int = 10):
    """Pindai halaman utama dan file JS same-origin secara pasif untuk kebocoran secret, source map, dan endpoint API."""
    t0 = time.time()
    lines = ["[JS Secrets & Frontend Recon]"]
    findings: list[dict] = []
    all_endpoints: set[str] = set()

    try:
        home = fetch_url(base_url, timeout=timeout, headers=custom_headers)
        base_host = (urlparse(base_url).hostname or "").lower()

        # 1. Periksa inline script / HTML terlebih dahulu
        inline_findings, inline_eps = scan_js_content(home.body, "HTML/inline script")
        findings.extend(inline_findings)
        all_endpoints.update(inline_eps)

        # 2. Kumpulkan file JS same-origin (maks max_scripts)
        scripts: list[str] = []
        for raw_src in _SCRIPT_SRC_RE.findall(home.body):
            full = urljoin(base_url.rstrip("/") + "/", raw_src)
            host = (urlparse(full).hostname or "").lower()
            if host == base_host and full not in scripts:
                scripts.append(full)
            if len(scripts) >= max_scripts:
                break

        lines.append(f"  File JS same-origin dipindai: {len(scripts)}")
        for js_url in scripts:
            try:
                resp = fetch_url(js_url, timeout=timeout, headers=custom_headers)
                if resp.status != 200 or not resp.body:
                    continue
                path_label = urlparse(js_url).path or js_url
                js_findings, js_eps = scan_js_content(resp.body, path_label)
                findings.extend(js_findings)
                all_endpoints.update(js_eps)
            except Exception:
                continue

        if all_endpoints:
            sample = ", ".join(sorted(all_endpoints)[:12])
            suffix = f" (+{len(all_endpoints) - 12} lainnya)" if len(all_endpoints) > 12 else ""
            lines.append(f"  [RECON] {len(all_endpoints)} endpoint API/internal di JS: {sample}{suffix}")
            findings.append(mk(
                "INFO",
                M_JS_SECRETS,
                f"Terdeteksi {len(all_endpoints)} path endpoint di berkas frontend JS: {sample}{suffix}",
                "Pastikan seluruh endpoint backend tersebut menerapkan autentikasi dan otorisasi (cegah IDOR/BOLA).",
            ))
        else:
            lines.append("  [OK]    Tidak ditemukan endpoint internal mencolok di JS.")

        if not any(f["severity"] in ("CRITICAL", "HIGH", "MEDIUM") for f in findings):
            lines.append("  [OK]    Tidak terdeteksi pola kebocoran API key/secret pada JS yang diperiksa.")
        return result(M_JS_SECRETS, "OK", t0, "\n".join(lines), findings)
    except Exception as exc:
        return result(M_JS_SECRETS, "ERROR", t0, f"[JS Secrets] Error: {exc}")

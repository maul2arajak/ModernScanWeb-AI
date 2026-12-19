"""Kirim ringkasan hasil scan ke webhook (Discord/Slack/Teams) dan gerbang CI/CD."""

import json
import sys
import urllib.request

from engine.config import SEVERITY_RANK, VERSION

URUTAN_SEVERITY = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def hitung_severity(findings):
    counts = {k: 0 for k in URUTAN_SEVERITY}
    for item in findings:
        sev = item.get("severity", "LOW").upper()
        if sev in counts:
            counts[sev] += 1
    return counts


def susun_pesan(target, findings, duration):
    counts = hitung_severity(findings)
    return (
        "**ModernScanWeb-AI Security Report**\n"
        f"**Target:** `{target}`\n"
        f"**Durasi:** {duration:.2f}s | **Total Temuan:** {len(findings)}\n"
        + "\n".join(f"- {sev}: {counts[sev]}" for sev in URUTAN_SEVERITY)
    )


def send_webhook(webhook_url, target, findings, duration):
    """Hanya https:// yang diterima agar ringkasan tidak terkirim tanpa enkripsi."""
    if not webhook_url.lower().startswith("https://"):
        print("[!] Webhook diabaikan: URL harus diawali https://")
        return
    teks = susun_pesan(target, findings, duration)
    payload = json.dumps({"content": teks, "text": teks}).encode("utf-8")
    req = urllib.request.Request(webhook_url, data=payload,
                                 headers={"Content-Type": "application/json", "User-Agent": f"ModernScanWeb-AI-v{VERSION}"})
    try:
        # Alasan nosec B310: skema https divalidasi di awal send_webhook
        with urllib.request.urlopen(req, timeout=10) as resp:  # nosec B310
            print(f"[+] Webhook terkirim (HTTP {resp.status}).")
    except Exception as exc:
        print(f"[!] Gagal mengirim webhook: {exc}")


def check_ci_threshold(findings, fail_on):
    """Gerbang CI/CD: keluar dengan kode 1 bila ada temuan dengan severity >= `fail_on`."""
    if not fail_on:
        return
    batas = SEVERITY_RANK[fail_on]
    kena = [f for f in findings if SEVERITY_RANK.get(f.get("severity", "").upper(), 0) >= batas]
    if kena:
        print(f"[!] CI/CD Gate Failed: Ditemukan {len(kena)} temuan >= {fail_on}.")
        sys.exit(1)

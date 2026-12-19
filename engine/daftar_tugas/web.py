"""Tool pengintaian web: subdomain, nikto, fuzzing direktori (ffuf/feroxbuster), dan wpscan untuk WordPress."""

import shutil

from engine.alat import (
    parse_subfinder,
    parse_wpscan,
    pick_wordlist,
    run_external_tool,
    run_feroxbuster_module,
    run_nikto_module,
)
from engine.http_client import skipped

from .umum import LUAS, TugasKonteks

PESAN_TANPA_WORDLIST = "Wordlist tidak ditemukan. Pasang paket 'dirb'/'seclists' atau berikan --wordlist."


def _ffuf(k: TugasKonteks):
    nama = "Directory Fuzzing (ffuf)"
    wordlist = pick_wordlist(k.args.wordlist)
    if not wordlist:
        return skipped(nama, PESAN_TANPA_WORDLIST)
    cmd = ["ffuf", "-u", f"{k.base_url.rstrip('/')}/FUZZ", "-w", wordlist, "-mc", "200,204,301,302,307,401,403",
           "-t", "20", "-s", "-ac"] + (["-x", k.px] if k.px else [])
    return run_external_tool(nama, cmd, timeout=min(k.tt, 180))


def _ferox(k: TugasKonteks):
    nama = "Recursive Directory Fuzzing (feroxbuster)"
    wordlist = pick_wordlist(k.args.wordlist)
    if not wordlist:
        return skipped(nama, PESAN_TANPA_WORDLIST)
    return run_feroxbuster_module(k.base_url, wordlist, timeout=k.tt, headers=k.custom_headers, proxy=k.px)


def _wpscan(k: TugasKonteks):
    cmd = ["wpscan", "--url", k.base_url, "--enumerate", "vp,vt,u", "--no-banner", "--disable-tls-checks", "--format", "json"]
    if k.args.wpscan_token:
        cmd += ["--api-token", k.args.wpscan_token]
    if k.px:
        cmd += ["--proxy", k.px]
    return run_external_tool("WordPress Audit (wpscan)", cmd, timeout=k.tt, parser=parse_wpscan, raw=False,
                             hint="Pasang wpscan (gem install wpscan / apt install wpscan).")


def tugas_recon_web(k: TugasKonteks):
    """Subdomain, nikto, ffuf, wpscan (mode web/full/teliti)."""
    if k.args.mode not in LUAS:
        return []
    tasks = [
        ("subfinder", k.butuh_domain("Subdomain Recon (subfinder)", lambda: run_external_tool(
            "Subdomain Recon (subfinder)", ["subfinder", "-d", k.domain, "-silent"], timeout=k.tt,
            parser=parse_subfinder, raw=False))),
        ("nikto", k.gate("Web Server Scan (nikto)", lambda: run_nikto_module(
            k.base_url, timeout=k.tt if k.teliti else min(k.tt, 300), proxy=k.px, headers=k.custom_headers))),
    ]
    # feroxbuster menggantikan ffuf bila ffuf tidak terpasang.
    if shutil.which("ffuf") or not shutil.which("feroxbuster"):
        tasks.append(("ffuf", k.gate("Directory Fuzzing (ffuf)", lambda: _ffuf(k))))
    if "WordPress" in k.techs:
        tasks.append(("wpscan", k.gate("WordPress Audit (wpscan)", lambda: _wpscan(k))))
    return tasks


def tugas_feroxbuster(k: TugasKonteks):
    """Dipakai bila diminta, atau otomatis pengganti saat ffuf tidak terpasang (mode luas)."""
    pengganti = k.args.mode in LUAS and not shutil.which("ffuf") and shutil.which("feroxbuster")
    if not (k.args.feroxbuster or pengganti):
        return []
    return [("feroxbuster", k.gate("Recursive Directory Fuzzing (feroxbuster)", lambda: _ferox(k)))]

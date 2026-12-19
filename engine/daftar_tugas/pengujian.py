"""Tool pengujian kerentanan aktif: dalfox, schemathesis, wapiti, nuclei, sqlmap, serta ZAP dan Burp."""

import os
import tempfile

from engine.alat import (
    M_BURP_API,
    bangun_perintah_nuclei,
    parse_nuclei,
    run_burp_scan,
    run_dalfox_module,
    run_external_tool,
    run_schemathesis,
    run_sqlmap_terarah,
    run_wapiti_module,
    run_zap_baseline,
)

from .umum import LUAS, TugasKonteks

MAKS_URL_NUCLEI = 100


def _jalankan_nuclei(k: TugasKonteks):
    """Bila crawler menemukan banyak halaman, pindai semuanya (-l), bukan hanya halaman utama (-u)."""
    urls = list(dict.fromkeys([k.base_url] + list(k.crawled)))[:MAKS_URL_NUCLEI]
    berkas = None
    try:
        if len(urls) > 1:
            berkas = tempfile.NamedTemporaryFile("w", prefix="nuclei_urls_", suffix=".txt", delete=False)
            berkas.write("\n".join(urls) + "\n")
            berkas.close()
            target_args = ["-l", berkas.name]
        else:
            target_args = ["-u", k.base_url]
        cmd = bangun_perintah_nuclei(target_args, teliti=k.teliti, techs=k.techs, proxy=k.px, headers=k.custom_headers)
        return run_external_tool("Template Vulnerability Scan (nuclei)", cmd, timeout=k.tt, parser=parse_nuclei, raw=False,
                                 hint="Pasang nuclei: https://github.com/projectdiscovery/nuclei")
    finally:
        if berkas:
            try:
                os.unlink(berkas.name)
            except OSError:
                pass


def tugas_pengujian(k: TugasKonteks):
    a, tasks = k.args, []
    url_param = k.target_uji.get("url_berparameter", [])
    if a.dalfox or a.mode in LUAS:
        tasks.append(("dalfox", k.gate("XSS Deep Scan (dalfox)", lambda: run_dalfox_module(
            url_param, timeout=k.tt, headers=k.custom_headers, proxy=k.px))))
    if a.openapi:
        tasks.append(("schemathesis", k.gate("API Test from OpenAPI (schemathesis)", lambda: run_schemathesis(
            a.openapi, k.base_url, timeout=k.tt, headers=k.custom_headers, proxy=k.px, semua_method=a.api_all_methods,
            contoh=100 if k.teliti else 20))))
    if a.wapiti or k.teliti:
        tasks.append(("wapiti", k.gate("Web Vulnerability Scan (wapiti)", lambda: run_wapiti_module(
            k.base_url, timeout=k.tt, headers=k.custom_headers, proxy=k.px))))
    if a.nuclei or a.mode in LUAS:
        tasks.append(("nuclei", k.gate("Template Vulnerability Scan (nuclei)", lambda: _jalankan_nuclei(k))))
    if a.sqlmap or a.mode in ("sqlmap", "full", "teliti"):
        tasks.append(("sqlmap", k.gate("SQL Injection Audit (sqlmap)", lambda: run_sqlmap_terarah(
            k.base_url, url_param, k.target_uji.get("halaman_form", []), cookie=a.cookie, extra_headers=k.custom_headers,
            level=a.sqlmap_level, risk=a.sqlmap_risk, timeout=k.tt))))
    return tasks


def tugas_zap_dan_burp(k: TugasKonteks):
    a, tasks = k.args, []
    if a.zap or a.mode == "full":
        tasks.append(("zap", k.gate("Baseline Scan (OWASP ZAP via Docker)", lambda: run_zap_baseline(
            k.base_url, timeout=max(k.tt, 300)))))
    if a.burp_api:
        tasks.append(("burp-api", k.gate(M_BURP_API, lambda: run_burp_scan(
            a.burp_api, a.burp_key, k.base_url, timeout=max(k.tt, 300)))))
    return tasks

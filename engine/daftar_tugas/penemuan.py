"""Fase 2a: tool penemuan (host hidup, port, URL, parameter). Hasilnya dipakai tool uji di fase 2b."""

from engine.alat import (
    pilih_endpoint,
    run_amass_module,
    run_arjun_module,
    run_httpx_module,
    run_katana_module,
    run_naabu_module,
)

from .umum import LUAS, TugasKonteks


def build_discovery_tasks(args, host, base_url, custom_headers, crawled=None):
    k = TugasKonteks(args, host, base_url, custom_headers=custom_headers, crawled=crawled or [])
    tasks, tt, px = [], k.tt, k.px
    luas = args.mode in LUAS

    if args.mode in ("fast", *LUAS) or args.httpx:
        tasks.append(("httpx", lambda: run_httpx_module(base_url, timeout=min(tt, 120), headers=custom_headers, proxy=px)))
    if luas or getattr(args, "amass", False):
        tasks.append(("amass", lambda: run_amass_module(host, timeout=min(tt, 180))))
    if luas or args.naabu:
        tasks.append(("naabu", k.gate("Fast Port Scan (naabu)", lambda: run_naabu_module(host, timeout=tt))))
    if luas or args.katana:
        tasks.append(("katana", k.gate("JavaScript-aware Crawl (katana)", lambda: run_katana_module(
            base_url, timeout=tt, headers=custom_headers, proxy=px))))
    if luas or args.arjun:
        tasks.append(("arjun", k.gate("Hidden Parameter Discovery (arjun)", lambda: run_arjun_module(
            pilih_endpoint(base_url, k.crawled), timeout=tt, headers=custom_headers))))
    return tasks

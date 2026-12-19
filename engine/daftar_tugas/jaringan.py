"""Tool tingkat jaringan/server: WAF, teknologi web, nmap, audit TLS, dan skrip kerentanan nmap + dnsrecon (mode full)."""

from engine.alat import (
    parse_dnsrecon,
    parse_nmap,
    parse_nmap_vuln,
    parse_sslscan,
    run_external_tool,
    run_nmap_dua_tahap,
    run_nmap_xml_module,
    run_sslyze_module,
    run_testssl_module,
)

from .umum import TugasKonteks

MODE_WEB_LIKE = ("fast", "web", "full", "teliti")


def _tugas_nmap(k: TugasKonteks):
    if k.teliti:
        # Semua port + versi lengkap + script default/vuln/TLS/metode HTTP, dibaca dari XML (lama tapi akurat).
        return ("nmap", k.gate("Nmap Full Ports + Scripts (XML)", lambda: run_nmap_dua_tahap(
            k.host, timeout=k.tt, scripts="default,vuln,ssl-enum-ciphers,http-methods")))
    nama = "Nmap Services (port dari naabu)" if k.ports else "Nmap Top 100 Ports & Services"
    daftar_port = ",".join(map(str, sorted({k.port, *k.ports[:200]}))) if k.ports else None
    return ("nmap", lambda: run_nmap_xml_module(
        k.host, penuh=False, timeout=k.tt, name=nama, scripts="ssl-enum-ciphers,ssl-cert,http-methods", ports=daftar_port))


def _tugas_tls(k: TugasKonteks):
    if k.scheme != "https":
        return []
    sslt = k.host if k.port == 443 else f"{k.host}:{k.port}"
    tasks = [
        ("sslscan", lambda: run_external_tool(
            "SSL/TLS Deep Audit (sslscan)", ["sslscan", "--no-colour", sslt], timeout=k.tt, parser=parse_sslscan)),
        ("sslyze", lambda: run_sslyze_module(k.host, k.port, timeout=k.tt)),
    ]
    if k.args.testssl or k.teliti:
        tasks.append(("testssl", lambda: run_testssl_module(k.host, k.port, timeout=max(k.tt, 300))))
    return tasks


def tugas_server_dan_tls(k: TugasKonteks):
    """WAF, tech stack, nmap, dan audit TLS (semua mode web-like)."""
    if k.args.mode not in MODE_WEB_LIKE:
        return []
    tasks = [
        ("waf", lambda: run_external_tool("WAF Detection (wafw00f)", ["wafw00f", k.base_url], timeout=min(k.tt, 120))),
        ("whatweb", lambda: run_external_tool(
            "Tech Stack (whatweb)", ["whatweb", "-a", "1", "--color=never", k.base_url], timeout=k.tt)),
        _tugas_nmap(k),
    ]
    return tasks + _tugas_tls(k)


def tugas_jaringan_full(k: TugasKonteks):
    """Skrip kerentanan nmap dan dnsrecon, hanya mode full."""
    if k.args.mode != "full":
        return []
    return [
        ("nmap-vuln", k.gate("Nmap Vulnerability Scripts", lambda: run_external_tool(
            "Nmap Vulnerability Scripts", ["nmap", "-sV", "--script", "vuln", "-T4", "--max-retries", "1", k.host],
            timeout=k.tt, parser=lambda o: parse_nmap(o) + parse_nmap_vuln(o)))),
        ("dnsrecon", k.butuh_domain("DNS Recon (dnsrecon)", k.gate("DNS Recon (dnsrecon)", lambda: run_external_tool(
            "DNS Recon (dnsrecon)", ["dnsrecon", "-d", k.domain], timeout=k.tt, parser=parse_dnsrecon)))),
    ]

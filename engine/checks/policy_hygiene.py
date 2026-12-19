"""Audit mendalam kebijakan browser, WebSocket, cache sensitif, dan indikasi Subdomain Takeover (CNAME dangling)."""

import json
import re
import time
import urllib.parse

from engine.http_client import fetch_url, is_ip, mk, result

M_POLICY = "CSP Deep, Cache & Takeover Hygiene"

_WS_INSECURE_RE = re.compile(r"""\bws://[A-Za-z0-9.-]+(?::\d+)?(?:/[^\s'"<>]*)?""", re.I)

# Fingerprint pasif layanan cloud yang umum mengalami dangling CNAME (subdomain takeover)
_TAKEOVER_SIGNATURES = (
    ("github.io", "There isn't a GitHub Pages site here", "GitHub Pages"),
    ("herokuapp.com", "No such app", "Heroku"),
    ("s3.amazonaws.com", "NoSuchBucket", "AWS S3"),
    ("s3-website", "NoSuchBucket", "AWS S3 Website"),
    ("azurewebsites.net", "404 Web Site not found", "Azure App Service"),
    ("netlify.app", "Not Found - Request ID", "Netlify"),
    ("fastly.net", "Fastly error: unknown domain", "Fastly"),
    ("myshopify.com", "Sorry, this shop is currently unavailable", "Shopify"),
)


def parse_csp(csp_header: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in csp_header.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        directives[tokens[0].lower()] = tokens[1:]
    return directives


def analyze_csp_deep(csp_header: str) -> list[dict]:
    """Audit direktif Content-Security-Policy secara mendalam."""
    if not csp_header:
        return []
    d = parse_csp(csp_header)
    findings: list[dict] = []
    script_src = d.get("script-src", d.get("default-src", []))
    script_low = [s.lower() for s in script_src]

    if "'unsafe-inline'" in script_low:
        findings.append(mk(
            "MEDIUM",
            M_POLICY,
            "CSP mengizinkan 'unsafe-inline' pada script-src/default-src (melemahkan proteksi XSS) [CWE-693]",
            "Hapus 'unsafe-inline' dan gunakan nonce acak per request atau hash SHA-256 untuk skrip inline.",
        ))
    if "'unsafe-eval'" in script_low:
        findings.append(mk(
            "MEDIUM",
            M_POLICY,
            "CSP mengizinkan 'unsafe-eval' pada script-src/default-src [CWE-693]",
            "Hapus 'unsafe-eval' dan hindari pemanggilan eval()/new Function() di kode frontend.",
        ))
    if "*" in script_low or "data:" in script_low:
        findings.append(mk(
            "HIGH",
            M_POLICY,
            "CSP menggunakan wildcard (*) atau skema data: pada script-src/default-src (mudah di-bypass untuk XSS) [CWE-693]",
            "Batasi script-src hanya ke 'self' dan domain CDN tepercaya yang eksplisit.",
        ))
    if "object-src" not in d and "'none'" not in [x.lower() for x in d.get("default-src", [])]:
        findings.append(mk(
            "LOW",
            M_POLICY,
            "CSP tidak menetapkan object-src 'none' (berisiko injeksi plugin/Flash/object) [CWE-693]",
            "Tambahkan direktif `object-src 'none'; base-uri 'self'` pada header CSP.",
        ))
    return findings


def _doh_cname(host: str, timeout: int = 5) -> list[str]:
    """Query record CNAME pasif lewat Cloudflare DNS-over-HTTPS."""
    if is_ip(host) or "." not in host:
        return []
    url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(host)}&type=CNAME"
    try:
        resp = fetch_url(url, timeout=timeout, headers={"Accept": "application/dns-json"})
        if resp.status != 200:
            return []
        data = json.loads(resp.body)
        return [str(a.get("data", "")).rstrip(".").lower() for a in data.get("Answer", []) if a.get("type") == 5]
    except Exception:
        return []


def check_policy_hygiene(host: str, base_url: str, timeout: int = 8, custom_headers=None, check_dns: bool = True):
    """Audit mendalam CSP, WebSocket tidak terenkripsi (ws://), Cache-Control sesi, dan indikasi CNAME takeover."""
    t0 = time.time()
    lines = ["[CSP Deep, Cache & Takeover Hygiene]"]
    findings: list[dict] = []

    try:
        resp = fetch_url(base_url, timeout=timeout, headers=custom_headers)

        # 1. Deep CSP Audit
        csp = resp.headers.get("Content-Security-Policy", "")
        if csp:
            csp_findings = analyze_csp_deep(csp)
            findings.extend(csp_findings)
            lines.append(f"  [CSP]   {len(csp_findings)} kelemahan direktif CSP ditemukan." if csp_findings else "  [OK]    Konfigurasi direktif CSP cukup ketat.")
        else:
            lines.append("  [INFO]  Header CSP belum terpasang (dilaporkan di modul HTTP Headers).")

        # 2. Cache-Control pada respons yang mengirim Set-Cookie
        set_cookies = resp.headers.get_all("Set-Cookie") if hasattr(resp.headers, "get_all") else []
        cc = resp.headers.get("Cache-Control", "").lower()
        if set_cookies and "no-store" not in cc and "private" not in cc:
            lines.append("  [WARN]  Respons mengirim Set-Cookie tanpa Cache-Control: no-store/private")
            findings.append(mk(
                "LOW",
                M_POLICY,
                "Halaman yang menyetel cookie tidak memiliki Cache-Control: no-store atau private (risiko cache exposure) [CWE-525]",
                "Tambahkan header `Cache-Control: no-store, private` pada halaman yang memuat sesi atau data pengguna.",
            ))

        # 3. WebSocket tidak terenkripsi (ws://)
        ws_hits = sorted(set(_WS_INSECURE_RE.findall(resp.body)))
        if ws_hits:
            sample = ", ".join(ws_hits[:3])
            lines.append(f"  [WARN]  Koneksi WebSocket tanpa enkripsi (ws://): {sample}")
            findings.append(mk(
                "MEDIUM",
                M_POLICY,
                f"Terdeteksi koneksi WebSocket tidak terenkripsi (ws://): {sample} [CWE-319]",
                "Gunakan `wss://` (WebSocket over TLS) agar lalu lintas real-time tidak bisa disadap (MitM).",
            ))

        # 4. Indikasi Dangling CNAME / Subdomain Takeover (Pasif)
        if check_dns:
            cnames = _doh_cname(host, timeout=min(timeout, 5))
            for cname in cnames:
                lines.append(f"  [DNS]   CNAME: {host} -> {cname}")
                for suffix, fingerprint, provider in _TAKEOVER_SIGNATURES:
                    if cname.endswith(suffix) and fingerprint.lower() in resp.body.lower():
                        lines.append(f"  [ALERT] Potensi Dangling CNAME / Subdomain Takeover ({provider})")
                        findings.append(mk(
                            "HIGH",
                            M_POLICY,
                            f"Indikasi Subdomain Takeover: CNAME mengarah ke {cname} ({provider}) dengan respons layanan tidak aktif [CWE-350]",
                            "Segera hapus DNS CNAME record yang sudah tidak terpakai atau klaim ulang resource pada layanan cloud terkait.",
                        ))

        return result(M_POLICY, "OK", t0, "\n".join(lines), findings)
    except Exception as exc:
        return result(M_POLICY, "ERROR", t0, f"[Policy Hygiene] Error: {exc}")

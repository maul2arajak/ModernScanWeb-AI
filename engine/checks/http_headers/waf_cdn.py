"""Deteksi WAF/CDN/lapisan anti-bot dari header respons dan cookie."""

from engine.config import M_HTTP
from engine.http_client import mk

# (nama, fungsi pendeteksi pada header/cookie). `sig` dan `ck` sudah huruf kecil.
WAF_CDN = [
    ("Cloudflare", lambda h, sig, ck: "cloudflare" in sig or bool(h.get("CF-Ray"))),
    ("Akamai", lambda h, sig, ck: "akamai" in sig or bool(h.get("X-Akamai-Transformed"))),
    ("Sucuri", lambda h, sig, ck: bool(h.get("X-Sucuri-ID")) or "sucuri" in sig),
    ("Imperva Incapsula", lambda h, sig, ck: bool(h.get("X-Iinfo")) or "incap_ses" in ck or "visid_incap" in ck),
    ("AWS CloudFront", lambda h, sig, ck: bool(h.get("X-Amz-Cf-Id")) or "cloudfront" in (h.get("Via") or "").lower()),
    ("Fastly", lambda h, sig, ck: "fastly" in (h.get("X-Served-By") or "").lower() or bool(h.get("Fastly-Debug-Digest"))),
    ("Vercel", lambda h, sig, ck: "vercel" in sig or bool(h.get("X-Vercel-Id"))),
    ("Netlify", lambda h, sig, ck: "netlify" in sig or bool(h.get("X-Nf-Request-Id"))),
    ("Azure Front Door", lambda h, sig, ck: bool(h.get("X-Azure-Ref"))),
    ("DDoS-Guard", lambda h, sig, ck: "ddos-guard" in sig),
    ("StackPath", lambda h, sig, ck: "stackpath" in sig),
    ("BunnyCDN", lambda h, sig, ck: "bunnycdn" in sig),
    ("Google Cloud CDN", lambda h, sig, ck: "google frontend" in sig or "gws" == sig.strip()),
]


def deteksi_waf_cdn(headers, cookies):
    """Daftar nama WAF/CDN yang terlihat dari header respons dan cookie."""
    sig = " ".join(filter(None, [headers.get("Server"), headers.get("X-Powered-By"), headers.get("Via")])).lower()
    ck = " ".join(cookies).lower()
    return [nama for nama, fn in WAF_CDN if fn(headers, sig, ck)]


def periksa_waf(h, cookies):
    """(baris_laporan, temuan) untuk bagian WAF/CDN."""
    waf = deteksi_waf_cdn(h, cookies)
    if waf:
        return ["", f"[WAF/CDN] {', '.join(waf)}"], []
    return ["", "[WAF/CDN] tidak terdeteksi"], [
        mk("INFO", M_HTTP, "Tidak terdeteksi WAF/CDN atau lapisan anti-bot di depan situs",
           "Letakkan situs di belakang WAF/CDN (mis. Cloudflare) dan tambahkan pembatasan laju "
           "untuk mengurangi scraping otomatis dan brute force.")]

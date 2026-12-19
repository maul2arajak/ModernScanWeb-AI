"""Deteksi teknologi dari header dan penanda khas di HTML (bukan sekadar kata umum)."""

# (nama, fungsi pendeteksi). `sig` = "server x-powered-by" huruf kecil, `body` = HTML huruf kecil, `ck` = cookie huruf kecil.
TEKNOLOGI = [
    ("Cloudflare", lambda h, sig, body, ck: "cloudflare" in sig or bool(h.get("CF-Ray"))),
    ("WordPress", lambda h, sig, body, ck: "wp-content" in body or "wp-includes" in body or 'content="wordpress' in body),
    ("Joomla", lambda h, sig, body, ck: "/media/jui/" in body or 'content="joomla' in body),
    ("Drupal", lambda h, sig, body, ck: "sites/default/files" in body or "drupal-settings-json" in body),
    ("Laravel", lambda h, sig, body, ck: "laravel_session" in ck),
    ("Next.js", lambda h, sig, body, ck: "/_next/" in body or "__next_data__" in body),
    ("React", lambda h, sig, body, ck: "data-reactroot" in body or "react-dom" in body),
    ("Nginx", lambda h, sig, body, ck: "nginx" in sig),
    ("Apache", lambda h, sig, body, ck: "apache" in sig),
    ("Microsoft-IIS", lambda h, sig, body, ck: "microsoft-iis" in sig),
    ("ASP.NET", lambda h, sig, body, ck: "asp.net" in sig or bool(h.get("X-AspNet-Version"))),
    ("PHP", lambda h, sig, body, ck: "php" in sig),
]

BATAS_BODY = 200000


def deteksi_teknologi(h, server, powered, body, cookies):
    """Himpunan nama teknologi yang terdeteksi."""
    sig = f"{server} {powered}".lower()
    isi = body[:BATAS_BODY].lower()
    ck = " ".join(cookies).lower()
    return {nama for nama, fn in TEKNOLOGI if fn(h, sig, isi, ck)}

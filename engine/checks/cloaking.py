"""Perbandingan respons Browser vs Googlebot untuk mendeteksi cloaking/SEO spam."""

import re
import time
from dataclasses import dataclass

from engine.config import M_CLOAKING
from engine.http_client import fetch_url, mk, result

UA_BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
UA_GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

# Status yang biasa dikirim WAF saat menolak "Googlebot" palsu (bukan dari IP Google asli).
STATUS_WAF = {401, 403, 406, 429, 503}

# Ambang "berbeda signifikan": rasio selisih dan selisih mutlak minimal (agar halaman kecil tidak memicu alarm).
RASIO_BEDA = 0.35
BYTE_BEDA_MIN = 1500
KATA_BEDA_MIN = 150


def _bersihkan(teks):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", teks)).strip()


def _statistik(html_str):
    """(jumlah kata, jumlah tautan, teks H1 pertama) dari HTML mentah."""
    html_str = html_str or ""
    tanpa_skrip = re.sub(r"<(script|style)\b.*?</\1>", " ", html_str, flags=re.I | re.S)
    teks = re.sub(r"<[^>]+>", " ", tanpa_skrip)
    kata = len(re.findall(r"\w+", teks))
    tautan = len(re.findall(r"<a\b[^>]*href=", tanpa_skrip, re.I))
    m = re.search(r"<h1[^>]*>(.*?)</h1>", tanpa_skrip, re.I | re.S)
    return kata, tautan, (_bersihkan(m.group(1)) if m else "")


def _selisih(a, b):
    return abs(a - b) / max(a, b, 1)


def _title(html_str):
    m = re.search(r"<title[^>]*>(.*?)</title>", html_str or "", re.I | re.S)
    return re.sub(r"\s+", " ", m.group(1)).strip() if m else "(tanpa title)"


def _meta(html_str):
    """(isi meta robots huruf kecil, URL canonical)."""
    rb = re.search(r"<meta[^>]+name=[\"']robots[\"'][^>]+content=[\"']([^\"']+)", html_str or "", re.I)
    cn = re.search(r"<link[^>]+rel=[\"']canonical[\"'][^>]+href=[\"']([^\"']+)", html_str or "", re.I)
    return (rb.group(1).strip().lower() if rb else ""), (cn.group(1).strip() if cn else "")


@dataclass
class Cuplikan:
    """Ringkasan satu respons: apa yang dilihat pengunjung dengan User-Agent tertentu."""
    status: int
    url: str
    panjang: int
    title: str
    kata: int
    tautan: int
    h1: str
    robots: str
    canonical: str

    @classmethod
    def dari(cls, resp):
        kata, tautan, h1 = _statistik(resp.body)
        robots, canonical = _meta(resp.body)
        return cls(resp.status, resp.url, len(resp.body or ""), _title(resp.body), kata, tautan, h1, robots, canonical)


def _temuan_utama(b, g, rasio_ukuran):
    """Satu temuan paling relevan dari perbandingan status/judul/ukuran, atau None bila tampak normal."""
    if b.status == 200 and g.status in STATUS_WAF:
        # Googlebot sungguhan diverifikasi lewat IP; penolakan terhadap User-Agent palsu itu wajar.
        return mk("INFO", M_CLOAKING,
                  f"Respons berbeda antara Browser (HTTP {b.status}) dan Googlebot (HTTP {g.status}): "
                  "kemungkinan WAF menolak Googlebot palsu",
                  "Biasanya wajar: WAF/CDN memverifikasi Googlebot lewat IP. Pastikan Googlebot asli tetap diizinkan "
                  "(cek di Google Search Console > Inspeksi URL).")
    if b.status != g.status:
        return mk("MEDIUM", M_CLOAKING, f"Respons berbeda antara Browser (HTTP {b.status}) dan Googlebot (HTTP {g.status})",
                  "Periksa konfigurasi WAF/server dan pastikan situs tidak disusupi skrip cloaking atau SEO spam.")
    if b.title.lower() != g.title.lower():
        return mk("MEDIUM", M_CLOAKING, f"Judul halaman berbeda antara Browser ('{b.title[:40]}') dan Googlebot ('{g.title[:40]}')",
                  "Periksa kemungkinan cloaking / injeksi konten khusus mesin pencari (mis. judi/spam SEO di file index.php atau .htaccess).")
    if rasio_ukuran > RASIO_BEDA and abs(b.panjang - g.panjang) > BYTE_BEDA_MIN:
        return mk("LOW", M_CLOAKING, f"Ukuran konten Browser vs Googlebot berbeda signifikan ({rasio_ukuran * 100:.0f}%)",
                  "Pastikan perbedaan ini memang bagian dari rendering normal (mis. SSR/bot prerender), bukan skrip cloaking.")
    return None


def _temuan_tambahan(b, g, sel_kata, sel_tautan):
    """Temuan yang bisa muncul bersamaan dengan temuan utama: redirect, meta robots/canonical, H1, jumlah kata."""
    temuan = []
    if b.url != g.url:
        temuan.append(mk("MEDIUM", M_CLOAKING, f"Tujuan redirect berbeda: Browser ke {b.url[:70]}, Googlebot ke {g.url[:70]}",
                         "Redirect yang bergantung pada User-Agent adalah ciri klasik situs diretas; periksa .htaccess, plugin, dan WAF."))
    if b.robots != g.robots or (b.canonical and g.canonical and b.canonical != g.canonical):
        temuan.append(mk("MEDIUM", M_CLOAKING,
                         f"meta robots/canonical berbeda untuk Googlebot (browser: '{b.robots or '-'}' | '{b.canonical[:40] or '-'}', "
                         f"Googlebot: '{g.robots or '-'}' | '{g.canonical[:40] or '-'}')",
                         "Sinyal indeks yang berbeda per User-Agent menandakan konten disisipkan khusus mesin pencari."))
    if b.status == g.status == 200:
        if b.h1.lower() != g.h1.lower() and (b.h1 or g.h1):
            temuan.append(mk("MEDIUM", M_CLOAKING,
                             f"H1 berbeda antara Browser ('{b.h1[:40] or '-'}') dan Googlebot ('{g.h1[:40] or '-'}')",
                             "Heading utama yang berbeda per User-Agent adalah tanda konten disisipkan khusus mesin pencari."))
        if sel_kata > RASIO_BEDA and abs(b.kata - g.kata) > KATA_BEDA_MIN:
            temuan.append(mk("LOW", M_CLOAKING,
                             f"Jumlah kata Browser vs Googlebot berbeda {sel_kata * 100:.0f}% ({b.kata} vs {g.kata}); "
                             f"tautan berbeda {sel_tautan * 100:.0f}%",
                             "Pastikan perbedaan berasal dari rendering normal, bukan konten tersembunyi di balik JavaScript."))
    return temuan


def check_cloaking_googlebot(base_url, timeout=10, custom_headers=None):
    """Membandingkan respons Browser biasa vs Googlebot untuk mendeteksi cloaking / SEO spam."""
    t0 = time.time()
    try:
        r_browser = fetch_url(base_url, timeout=timeout, headers={**(custom_headers or {}), "User-Agent": UA_BROWSER})
        r_bot = fetch_url(base_url, timeout=timeout, headers={**(custom_headers or {}), "User-Agent": UA_GOOGLEBOT})
    except Exception as exc:
        return result(M_CLOAKING, "ERROR", t0, f"Gagal membandingkan Browser vs Googlebot: {exc}", [])

    b, g = Cuplikan.dari(r_browser), Cuplikan.dari(r_bot)
    rasio_ukuran = abs(b.panjang - g.panjang) / max(b.panjang, g.panjang, 1)
    sel_kata, sel_tautan = _selisih(b.kata, g.kata), _selisih(b.tautan, g.tautan)

    baris = [
        f"Browser   : HTTP {b.status} | {b.panjang} byte | Title: {b.title[:80]}",
        f"Googlebot : HTTP {g.status} | {g.panjang} byte | Title: {g.title[:80]}",
        f"Selisih ukuran konten: {rasio_ukuran * 100:.1f}%",
        f"Selisih kata: {sel_kata * 100:.0f}% ({b.kata} vs {g.kata}) | tautan: {sel_tautan * 100:.0f}% ({b.tautan} vs {g.tautan})",
        f"URL akhir : Browser {b.url} | Googlebot {g.url}",
    ]
    utama = _temuan_utama(b, g, rasio_ukuran)
    tambahan = _temuan_tambahan(b, g, sel_kata, sel_tautan)
    temuan = ([utama] if utama else []) + tambahan
    if not utama and not tambahan:
        baris.append("  [OK]      Tidak terdeteksi indikasi cloaking antara Browser dan Googlebot.")
    return result(M_CLOAKING, "OK", t0, "\n".join(baris), temuan)

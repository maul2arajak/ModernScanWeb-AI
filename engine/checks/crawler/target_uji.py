"""Memilih target uji untuk tool aktif (sqlmap/wapiti/dalfox) dari halaman hasil crawl, tanpa duplikat."""

from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from .metode_form import metode_form


def tanda_tangan_form(html, url_halaman):
    """Daftar 'tanda tangan' tiap form di halaman: (method, path action, nama field terurut).

    Form yang sama di banyak halaman (mis. kotak pencarian di navbar) punya tanda tangan sama,
    sehingga cukup diuji satu kali.
    """
    hasil = []
    try:
        soup = BeautifulSoup(html or "", "html.parser")
    except Exception:
        return hasil
    for f in soup.find_all("form"):
        aksi = urljoin(url_halaman, f.get("action") or url_halaman)
        metode = metode_form(f)[0].lower()
        nama = tuple(sorted({i.get("name") for i in f.find_all(["input", "select", "textarea"]) if i.get("name")}))
        if any(i.get("type", "").lower() == "password" for i in f.find_all("input")):
            continue  # form login tidak di-fuzz (tanpa brute force / tebak password)
        hasil.append((metode, urlparse(aksi).path, nama))
    return hasil


def kumpulkan_target_uji(pages, batas=25):
    """Dari halaman hasil crawl: URL berparameter (GET) dan halaman berisi form non-login (untuk sqlmap/wapiti).

    Endpoint yang sama (path + nama parameter sama) hanya diambil sekali; halaman form hanya dipilih bila
    membawa form yang BELUM pernah terlihat di halaman lain (dedupe berdasarkan method+action+nama field).
    """
    url_param, halaman_form, kunci_terlihat, form_terlihat = [], [], set(), set()
    for pg in pages:
        pu = urlparse(pg["url"])
        if pu.query:
            kunci = (pu.path, tuple(sorted(k.split("=")[0] for k in pu.query.split("&"))))
            if kunci not in kunci_terlihat:
                kunci_terlihat.add(kunci)
                url_param.append(pg["url"])
        if pg["forms_count"] and not pg["is_login_or_auth"]:
            baru = [t for t in tanda_tangan_form(pg.get("html"), pg["url"]) if t not in form_terlihat]
            if baru:
                form_terlihat.update(baru)
                halaman_form.append(pg["url"])
    return {"url_berparameter": url_param[:batas], "halaman_form": list(dict.fromkeys(halaman_form))[:batas]}

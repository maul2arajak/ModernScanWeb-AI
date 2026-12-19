"""Form GET yang aman dikirim otomatis (pencarian/filter), supaya halaman berparameternya ikut diperiksa."""

from urllib.parse import urlencode, urljoin, urlparse

from .akses import host_situs
from .aturan_url import FORM_GET_SKIP_RE
from .metode_form import metode_form

_TIPE_DILEWATI = ("submit", "button", "image", "reset", "file", "password")


def _isian_contoh(form):
    """Pasangan (nama, nilai) isian contoh untuk semua field form."""
    data = []
    for el in form.find_all(["input", "select", "textarea"]):
        nama = el.get("name")
        if not nama or el.has_attr("disabled"):
            continue
        if el.name == "select":
            opsi = el.find("option", selected=True) or el.find("option")
            data.append((nama, (opsi.get("value", opsi.text.strip()) if opsi else "")))
            continue
        tipe = (el.get("type") or "text").lower()
        if tipe in _TIPE_DILEWATI:
            continue
        if tipe in ("checkbox", "radio"):
            if el.has_attr("checked"):
                data.append((nama, el.get("value", "on")))
            continue
        data.append((nama, el.get("value") or ("test" if tipe in ("text", "search") else "")))
    return data


def url_form_get(form, url_halaman, base_site):
    """URL hasil mengirim sebuah form GET dengan isian contoh, atau None bila form tidak aman/tidak relevan.

    Dilewati: form POST/JavaScript, form login (ada input password), form upload, action di luar situs, dan action
    yang namanya mengisyaratkan efek samping (logout, hapus, unduh).
    """
    metode, jelas, _ = metode_form(form)
    if metode != "GET" or not jelas or form.find("input", {"type": "password"}) or form.find("input", {"type": "file"}):
        return None
    aksi = urljoin(url_halaman, form.get("action") or url_halaman)
    pa = urlparse(aksi)
    if pa.scheme not in ("http", "https") or host_situs(aksi) != base_site or FORM_GET_SKIP_RE.search(pa.path):
        return None
    return pa._replace(query=urlencode(_isian_contoh(form)), fragment="").geturl()


def tanda_tangan_url(url):
    """(path, nama parameter terurut): dua URL form GET dengan tanda tangan sama cukup diikuti sekali."""
    p = urlparse(url)
    return p.path, tuple(sorted(k.split("=")[0] for k in p.query.split("&")))

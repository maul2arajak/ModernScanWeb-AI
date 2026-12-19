"""Pustaka JavaScript/CSS usang atau rentan, dibaca dari URL aset. Memakai OSV bila tersedia, tabel lokal sebagai cadangan."""

import re
import urllib.parse

from engine import osv
from engine.config import M_SOFTWARE, SEVERITY_RANK
from engine.http_client import mk

from .umum import HasilCek, ver


# Fungsi penilai: versi -> (teks masalah, saran) atau None bila aman.
def _jquery(v):
    if v < (3, 5, 0):
        return "rentan XSS (CVE-2020-11022, CVE-2020-11023) pada versi di bawah 3.5.0", "Perbarui ke jQuery 3.5.0 atau lebih baru."


def _bootstrap(v):
    if v < (3, 4, 1) or (4, 0, 0) <= v < (4, 3, 1):
        return "rentan XSS pada tooltip/popover (CVE-2019-8331 dan sebelumnya)", \
               "Perbarui ke Bootstrap 3.4.1+, 4.3.1+, atau 5.x."


def _angularjs(v):
    if v[0] == 1:
        return "AngularJS 1.x sudah tidak dirawat (dukungan resmi berakhir Desember 2021)", \
               "Migrasi ke Angular modern atau framework lain yang masih dirawat."


def _lodash(v):
    if v < (4, 17, 21):
        return "rentan prototype pollution dan command injection pada versi di bawah 4.17.21", "Perbarui ke lodash 4.17.21 atau lebih baru."


def _moment(v):
    if v < (2, 29, 4):
        return "rentan path traversal dan ReDoS pada versi di bawah 2.29.4", "Perbarui ke moment 2.29.4 atau lebih baru."


NAMA_NPM = {"jQuery": "jquery", "Bootstrap": "bootstrap", "AngularJS": "angular", "lodash": "lodash", "moment": "moment"}

# (nama, regex versi pada URL aset, fungsi penilai)
PUSTAKA = [
    ("jQuery", re.compile(r"jquery(?:[.-]|/)(\d+\.\d+(?:\.\d+)?)(?:\.min)?(?:\.js|/)", re.I), _jquery),
    ("Bootstrap", re.compile(r"bootstrap(?:[@/.-])v?(\d+\.\d+(?:\.\d+)?)", re.I), _bootstrap),
    ("AngularJS", re.compile(r"angular(?:js)?(?:\.js)?(?:[@/.-])(1\.\d+\.\d+)", re.I), _angularjs),
    ("lodash", re.compile(r"lodash(?:\.min)?(?:[@/.-])v?(\d+\.\d+\.\d+)", re.I), _lodash),
    ("moment", re.compile(r"moment(?:\.min)?(?:[@/.-])v?(\d+\.\d+\.\d+)", re.I), _moment),
]


def _url_aset(body, base_url):
    urls = re.findall(r"<(?:script|link)\b[^>]*?(?:src|href)=[\"']([^\"']+)[\"']", body, re.I)
    return [urllib.parse.urljoin(base_url, u) for u in urls]


def _temuan_osv(nama, versi, vulns, hasil: HasilCek):
    ids = ", ".join((v["alias"][0] if v["alias"] else v["id"]) for v in vulns[:4])
    sev = max((v["severity"] for v in vulns), key=lambda x: SEVERITY_RANK[x])
    cwe = sorted({c for v in vulns for c in v["cwe"]})
    hasil.baris.append(f"  [VULN]    {nama} {versi}: {len(vulns)} kerentanan (OSV): {ids}")
    f = mk(sev, M_SOFTWARE, f"Pustaka usang: {nama} {versi} memiliki {len(vulns)} kerentanan tercatat di OSV ({ids})",
           f"Perbarui {nama} ke versi terbaru. Rincian: https://osv.dev/list?q={NAMA_NPM[nama]}")
    if cwe:
        f["cwe"] = cwe[0]
    hasil.temuan.append(f)


def periksa_pustaka(body, url_halaman, hasil: HasilCek):
    terlihat = set()
    for url in _url_aset(body, url_halaman):
        for nama, rx, nilai in PUSTAKA:
            m = rx.search(url)
            if not m or (nama, m.group(1)) in terlihat:
                continue
            versi = m.group(1)
            terlihat.add((nama, versi))
            hasil.dikenal.append(f"{nama} {versi}")
            masalah = nilai(ver(versi))
            vulns = osv.cari_kerentanan(NAMA_NPM[nama], versi) if nama in NAMA_NPM else None
            if vulns:
                _temuan_osv(nama, versi, vulns, hasil)
            elif masalah:
                hasil.baris.append(f"  [VULN]    {nama} {versi}: {masalah[0]}")
                hasil.temuan.append(mk("MEDIUM", M_SOFTWARE, f"Pustaka usang: {nama} {versi} ({masalah[0]})", masalah[1]))
            else:
                hasil.baris.append(f"  [OK]      {nama} {versi}")

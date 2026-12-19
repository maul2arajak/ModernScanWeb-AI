"""Uji: scan situs bergaya Laravel game store (Blade POST + Livewire/Filament), dedup path slug,
form GET (pencarian) ikut dirayapi, kategori skor temuan crawler, dan retry flag tool yang ditolak."""
import stat
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest
from bs4 import BeautifulSoup

from engine.checks.crawler.analisis import analisis_form_login, analisis_seluruh_halaman
from engine.checks.crawler.login import login_session
from engine.checks.crawler.metode_form import butuh_csrf_field, method_spoof
from engine.checks.crawler.modul import check_crawler
from engine.checks.crawler.aturan_url import kunci_induk as _kunci_induk
from engine.checks.crawler.form_get import url_form_get
from engine.checks.crawler.perayap import crawl_site
from engine.checks.crawler.target_uji import kumpulkan_target_uji
from engine.alat.jalankan import run_external_tool
from engine.config import M_CRAWLER
from engine.katalog import anotasi_temuan, kategori_crawler

N_GAME = 60
SESI = "sesi-sah"
HEAD = ('<html><head><title>Toko</title></head><body>'
        '<form action="/search" method="GET"><input type="search" name="q"></form>'
        '<form action="/download/x" method="GET"><input type="hidden" name="a" value="1"></form>'
        '<a href="/login">Login</a><a href="/admin/login">Admin</a><a href="/profile">Profil</a>')
GAMES = "".join(f'<a href="/game/game-{i}">g{i}</a>' for i in range(N_GAME))


class _Toko(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _kirim(self, isi, status=200, extra=()):
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Frame-Options", "DENY")
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(isi.encode())

    def _login(self):
        return SESI in (self.headers.get("Cookie") or "")

    def do_GET(self):
        p = urlparse(self.path)
        if p.path == "/":
            # Laravel hanya menerbitkan sesi baru bila pengunjung belum punya sesi.
            baru = [] if self._login() else [("Set-Cookie", "XSRF-TOKEN=abc; path=/; samesite=lax"),
                                             ("Set-Cookie", "virrate-session=xyz; path=/; httponly; samesite=lax")]
            self._kirim(HEAD + GAMES + "</body></html>", extra=baru)
        elif p.path.startswith("/game/"):
            self._kirim(f'{HEAD}<h1>{p.path}</h1><form method="POST" action="/cart">'
                        '<input type="hidden" name="_token" value="t"></form></body></html>')
        elif p.path == "/search":
            q = parse_qs(p.query).get("q", [""])[0]
            self._kirim(f'{HEAD}<p>hasil {q}</p></body></html>')
        elif p.path == "/login":
            self._kirim('<form method="POST" action="/login"><input type="hidden" name="_token" value="tok123">'
                        '<input type="email" name="email"><input type="password" name="password"></form>')
        elif p.path == "/admin/login":
            self._kirim('<form id="form" wire:submit="authenticate" class="fi-sc-form">'
                        '<input type="email" name="email"><input type="password" name="password"></form>')
        elif p.path == "/profile":
            if self._login():
                self._kirim(f"{HEAD}<h1>Profil rahasia pengguna</h1></body></html>")
            else:
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
        else:
            self._kirim("tidak ada", 404)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        data = parse_qs(self.rfile.read(n).decode())
        if self.path == "/login" and data.get("_token") == ["tok123"] and data.get("password") == ["benar"]:
            self.send_response(302)
            self.send_header("Set-Cookie", f"virrate-session={SESI}; path=/; httponly")
            self.send_header("Location", "/profile")
            self.end_headers()
        else:
            self._kirim("gagal", 419)


@pytest.fixture(scope="module")
def toko():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Toko)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


# ---- dedup path slug (poin 3) -------------------------------------------------

def test_kunci_induk():
    assert _kunci_induk("https://x.test/game/hades-ii") == ("/game", True)
    assert _kunci_induk("https://x.test/admin/users") == ("/admin", False)
    assert _kunci_induk("https://x.test/about") is None
    assert _kunci_induk("https://x.test/") is None


def test_crawl_slug_dibatasi_tapi_halaman_penting_tetap_masuk(toko):
    data = crawl_site(toko, max_pages=300, max_depth=3, timeout=3)
    urls = [p["url"] for p in data["pages"]]
    game = [u for u in urls if "/game/" in u]
    assert 1 <= len(game) <= 4, game
    assert data["dilewati_varian"] >= N_GAME - 4
    assert any(u.endswith("/login") for u in urls) and any(u.endswith("/admin/login") for u in urls)


def test_form_get_pencarian_ikut_dirayapi_tapi_unduh_tidak(toko):
    data = crawl_site(toko, max_pages=50, max_depth=3, timeout=3)
    urls = [p["url"] for p in data["pages"]]
    assert any("/search?q=test" in u for u in urls), urls
    assert not any("/download" in u for u in urls)
    tgt = kumpulkan_target_uji(data["pages"])
    assert any("/search?q=" in u for u in tgt["url_berparameter"])


# ---- tidak ada false positive pada pola Laravel + Filament (poin 1) -----------

def test_crawler_toko_tanpa_false_positive(toko):
    res = check_crawler("127.0.0.1", toko, timeout=3, max_pages=60, max_depth=3)
    detail = [f["detail"] for f in res["findings"]]
    admin = [f for f in res["findings"] if "/admin/login" in f["detail"] and "JavaScript" in f["detail"]]
    assert admin and admin[0]["severity"] == "INFO"                       # Livewire: bukan HIGH GET
    assert not any("method GET" in d for d in detail)
    assert not any("tanpa HttpOnly" in d for d in detail)                 # httponly huruf kecil terbaca; XSRF-TOKEN dikecualikan
    assert not any("tanpa SameSite" in d for d in detail)
    assert not any("tanpa indikasi CSRF" in d and "/game/" in d for d in detail)  # form POST punya _token


def test_login_blade_post_dengan_csrf_berhasil(toko):
    _, info = login_session(toko + "/login", "a@b.c", "benar")
    assert info["ok"], info
    _, salah = login_session(toko + "/login", "a@b.c", "salah")
    assert not salah["ok"]


def test_crawl_setelah_login_menemukan_halaman_privat(toko):
    res = check_crawler("127.0.0.1", toko, timeout=3, max_pages=60, max_depth=3,
                        login={"url": "/login", "username": "a@b.c", "password": "benar"})
    assert any("Login terautentikasi berhasil" in f["detail"] for f in res["findings"])
    assert any(u.endswith("/profile") for u in res["crawled_urls"])


# ---- agregat CSRF: hanya POST HTML tertulis, bukan form JavaScript ------------

def _hal(html):
    return {"url": "https://toko.test/", "html": html, "headers": {"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
                                                                   "Content-Security-Policy": "default-src 'self'"}}


def _csrf(html):
    return [f for f in analisis_seluruh_halaman([_hal(html)]) if "CSRF" in f["detail"]]


def test_csrf_livewire_htmx_tidak_false_positive_post_biasa_tetap_terdeteksi():
    assert _csrf('<form wire:submit="simpan"><input name="x"></form>') == []
    assert _csrf('<form hx-post="/x"><input name="x"></form>') == []
    assert _csrf('<form method="POST" action="/x"><input type="hidden" name="_token"></form>') == []
    assert len(_csrf('<form method="POST" action="/x"><input name="x"></form>')) == 1


def test_method_spoof_dan_butuh_csrf():
    f = BeautifulSoup('<form method="POST"><input type="hidden" name="_method" value="delete"></form>', "html.parser").form
    assert method_spoof(f) == "DELETE" and butuh_csrf_field(f)
    g = BeautifulSoup('<form method="POST"></form>', "html.parser").form
    assert method_spoof(g) is None


def test_form_login_livewire_info_bukan_high():
    pg = {"url": "https://toko.test/admin/login", "headers": {"X-Frame-Options": "DENY"},
          "html": '<form id="form" wire:submit="authenticate" class="fi-sc-form"><input type="password" name="password"></form>'}
    sev = [f["severity"] for f in analisis_form_login(pg)]
    assert "HIGH" not in sev and "INFO" in sev


# ---- url_form_get ----------------------------------------------------------------

def _f(html):
    return BeautifulSoup(html, "html.parser").form


def test_url_form_get_aturan():
    base = "http://t.test"
    assert url_form_get(_f('<form action="/search"><input name="q"><select name="s"><option value="a"></select></form>'),
                        base + "/", "t.test") == "http://t.test/search?q=test&s=a"
    assert url_form_get(_f('<form method="POST" action="/s"><input name="q"></form>'), base, "t.test") is None
    assert url_form_get(_f('<form wire:submit="x"><input name="q"></form>'), base, "t.test") is None
    assert url_form_get(_f('<form><input type="password" name="p"></form>'), base, "t.test") is None
    assert url_form_get(_f('<form action="/download/x"><input name="q"></form>'), base, "t.test") is None
    assert url_form_get(_f('<form action="https://luar.test/s"><input name="q"></form>'), base, "t.test") is None


# ---- kategori skor (poin 2) --------------------------------------------------------

@pytest.mark.parametrize("detail,kategori", [
    ("Cookie sesi tanpa HttpOnly: virrate-session", "cookie"),
    ("Cookie sesi tanpa SameSite: XSRF-TOKEN", "cookie"),
    ("3 dari 5 halaman hasil crawl tanpa Content-Security-Policy: a, b", "header"),
    ("Halaman login https://x/login dapat di-iframe (tanpa X-Frame-Options/frame-ancestors): risiko clickjacking", "header"),
    ("Halaman login http://x/login dilayani lewat HTTP (tanpa enkripsi)", "enkripsi"),
    ("Form POST tanpa indikasi CSRF token di 2 halaman: a", "perangkat-lunak"),
    ("Form login di https://x/login memakai method GET", "perangkat-lunak"),
    ("Crawl belum mencakup semua halaman: batas 300 halaman tercapai", "perangkat-lunak"),
    ("Crawler menemukan 297 halaman internal (kedalaman maks 5)", "perangkat-lunak"),
])
def test_kategori_crawler(detail, kategori):
    assert kategori_crawler(detail) == kategori


def test_temuan_cookie_crawler_tidak_lagi_menjatuhkan_berkas_sensitif():
    temuan = [{"severity": "MEDIUM", "module": M_CRAWLER, "detail": "Cookie sesi tanpa HttpOnly: s", "fix": ""}]
    anotasi_temuan(temuan)
    assert temuan[0]["category"] == "cookie"


# ---- retry flag yang ditolak binary (poin 4) -----------------------------------------

def test_flag_disable_update_check_ditolak_dicoba_ulang(tmp_path):
    skrip = tmp_path / "alatpalsu"
    skrip.write_text('#!/bin/sh\nfor a in "$@"; do if [ "$a" = "-disable-update-check" ]; then '
                     'echo "flag provided but not defined: -disable-update-check" >&2; exit 2; fi; done\necho ok\n')
    skrip.chmod(skrip.stat().st_mode | stat.S_IEXEC)
    r = run_external_tool("palsu", [str(skrip), "-u", "x", "-disable-update-check"], raw=True, ok_codes=(0,))
    assert r["status"] == "OK" and "ok" in r["output"]

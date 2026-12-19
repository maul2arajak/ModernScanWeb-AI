"""Uji: form login JavaScript (Livewire/Alpine/Vue/htmx) tidak lagi dinilai GET, cookie huruf kecil terbaca benar,
dan login otomatis tidak pernah mengirim password lewat URL untuk form seperti itu."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import pytest
import requests
from bs4 import BeautifulSoup

from engine.checks.crawler.analisis import analisis_cookie_sesi, analisis_form_login
from engine.checks.crawler.atribut_cookie import cookie_csrf_sengaja_terbaca_js, ringkas_cookie
from engine.checks.crawler.login import login_session
from engine.checks.crawler.metode_form import metode_form

PW = '<input type="password" name="password">'


def _form(attrs):
    return BeautifulSoup(f"<form {attrs}>{PW}</form>", "html.parser").form


def _halaman(attrs, url="https://toko.test/login"):
    return {"url": url, "html": f"<form {attrs}>{PW}</form>",
            "headers": {"X-Frame-Options": "DENY"}}


def _sev(findings):
    return [(f["severity"], f["detail"]) for f in findings]


# ---- metode_form -----------------------------------------------------------

@pytest.mark.parametrize("attrs,metode,jelas", [
    ('method="post"', "POST", True),
    ('method="POST"', "POST", True),
    ('method="get"', "GET", True),
    ('method=" Post "', "POST", True),
    ('', "GET", True),                                # default HTML tanpa JavaScript
    ('wire:submit="authenticate"', "POST", False),    # Livewire
    ('wire:submit.prevent="login"', "POST", False),
    ('x-on:submit.prevent="kirim()"', "POST", False),  # Alpine
    ('@submit.prevent="login"', "POST", False),        # Vue
    ('v-on:submit="login"', "POST", False),
    ('hx-post="/login"', "POST", False),               # htmx
    ('(ngSubmit)="login()"', "POST", False),           # Angular
    ('onsubmit="return cek()"', "POST", False),
])
def test_metode_form(attrs, metode, jelas):
    m, j, _ = metode_form(_form(attrs))
    assert (m, j) == (metode, jelas)


def test_method_get_tertulis_tetap_dihormati_walau_ada_javascript():
    m, jelas, js = metode_form(_form('method="get" onsubmit="return cek()"'))
    assert (m, jelas, js) == ("GET", True, "onsubmit")


# ---- analisis_form_login ---------------------------------------------------

def test_livewire_bukan_high_get():
    f = analisis_form_login(_halaman('id="form" wire:submit="authenticate" class="fi-sc-form"'))
    assert not [x for x in f if x["severity"] == "HIGH"]
    info = [x for x in f if x["severity"] == "INFO"]
    assert info and "wire:submit" in info[0]["detail"] and "DevTools" in info[0]["fix"]


def test_form_tanpa_method_dan_tanpa_js_tetap_high_get():
    f = analisis_form_login(_halaman(""))
    assert any(x["severity"] == "HIGH" and "default HTML adalah GET" in x["detail"] for x in f)


def test_method_get_eksplisit_tetap_high():
    f = analisis_form_login(_halaman('method="get"'))
    assert any(x["severity"] == "HIGH" and 'method="get"' in x["detail"] for x in f)


def test_post_tanpa_csrf_tetap_medium():
    f = analisis_form_login(_halaman('method="post"'))
    assert any(x["severity"] == "MEDIUM" and "CSRF" in x["detail"] for x in f)
    assert not [x for x in f if x["severity"] == "HIGH"]


def test_post_dengan_csrf_bersih():
    html = f'<form method="post"><input type="hidden" name="_token" value="x">{PW}</form>'
    f = analisis_form_login({"url": "https://toko.test/login", "html": html, "headers": {"X-Frame-Options": "DENY"}})
    assert f == []


# ---- cookie ------------------------------------------------------------------

class _Server(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Set-Cookie", "virrate-session=abc; path=/; httponly; samesite=lax")
        self.send_header("Set-Cookie", "XSRF-TOKEN=zzz; path=/; samesite=lax")
        self.send_header("Set-Cookie", "auth_token=q; path=/; HttpOnly; SameSite=Strict")
        self.send_header("Set-Cookie", "sessionid=bocor; path=/")
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<html></html>")


@pytest.fixture
def lab_cookie():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Server)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/"
    srv.shutdown()


def test_cookie_huruf_kecil_terbaca(lab_cookie):
    s = requests.Session()
    s.get(lab_cookie)
    ringkas = {c["name"]: c for c in (ringkas_cookie(c) for c in s.cookies)}
    assert ringkas["virrate-session"]["httponly"] is True
    assert ringkas["virrate-session"]["samesite"] == "lax"
    assert ringkas["auth_token"]["httponly"] is True and ringkas["auth_token"]["samesite"] == "Strict"
    assert ringkas["sessionid"]["httponly"] is False and ringkas["sessionid"]["samesite"] is None


def test_kasus_laravel_tidak_lagi_salah_vonis(lab_cookie):
    """Replika layar laporan: virrate-session (httponly; samesite=lax) dan XSRF-TOKEN tidak boleh dilaporkan."""
    s = requests.Session()
    s.get(lab_cookie)
    f = analisis_cookie_sesi([ringkas_cookie(c) for c in s.cookies], https=False)
    teks = " ".join(x["detail"] for x in f)
    assert "virrate-session" not in teks and "XSRF-TOKEN" not in teks and "auth_token" not in teks
    assert "sessionid" in teks  # cookie yang memang tanpa flag tetap tertangkap (HttpOnly dan SameSite)


@pytest.mark.parametrize("nama,hasil", [
    ("XSRF-TOKEN", True), ("csrftoken", True), ("X-CSRF-TOKEN", True), ("XSRF-TOKEN-x", False),
    ("session", False), ("auth_token", False),
])
def test_cookie_token_csrf(nama, hasil):
    assert cookie_csrf_sengaja_terbaca_js(nama) is hasil


# ---- login otomatis: tidak pernah GET berisi password untuk form JavaScript -------

class _LoginLab(BaseHTTPRequestHandler):
    log = []

    def log_message(self, *a):
        pass

    def _kirim(self, body, cookie=None):
        data = f"<html><body>{body}</body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        _LoginLab.log.append(("GET", self.path))
        if self.path.startswith("/livewire"):
            return self._kirim(f'<form wire:submit="authenticate">{PW}<input name="email"></form>')
        if self.path.startswith("/ajax"):
            return self._kirim(f'<form action="/masuk" x-on:submit.prevent="x()">{PW}<input name="email"></form>')
        if self.path.startswith("/ok"):
            return self._kirim("selamat datang")
        return self._kirim("home")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode())
        _LoginLab.log.append(("POST", self.path, form.get("password", [""])[0]))
        self._kirim("selamat datang", cookie="sessionid=ok; path=/")


@pytest.fixture
def lab_login():
    _LoginLab.log = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _LoginLab)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_login_livewire_tidak_mengirim_password_lewat_url(lab_login):
    _, info = login_session(lab_login + "/livewire", "demo", "RAHASIA123")
    assert info["ok"] is False and "JavaScript" in info["reason"] and "--cookie" in info["reason"]
    assert not any("RAHASIA123" in " ".join(map(str, x)) for x in _LoginLab.log)
    assert [x for x in _LoginLab.log if x[0] != "GET"] == []  # tidak ada kiriman data sama sekali


def test_login_js_dengan_action_memakai_post(lab_login):
    _, info = login_session(lab_login + "/ajax", "demo", "RAHASIA123")
    assert info["ok"] is True
    assert ("POST", "/masuk", "RAHASIA123") in _LoginLab.log
    assert not any(x[0] == "GET" and "RAHASIA123" in x[1] for x in _LoginLab.log)

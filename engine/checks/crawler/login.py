"""Login terautentikasi lewat form dengan akun uji milik sendiri (mendukung hidden field/CSRF token). Tanpa brute force."""

import re
from urllib.parse import urlencode, urljoin

import requests
from bs4 import BeautifulSoup

from .akses import ambil_halaman, host_situs, sesi_baru
from .metode_form import cari_form_password, metode_form

_TIPE_BUKAN_ISIAN = ("submit", "button", "image", "reset", "file")
_NAMA_USER = re.compile(r"user|email|login|name|mail", re.I)


class LoginGagal(Exception):
    """Alasan login otomatis tidak bisa dilanjutkan; pesannya langsung ditampilkan ke pengguna."""


def _kenali_isian(form):
    """(data bawaan form termasuk hidden/CSRF, nama field user, nama field password)."""
    data, user_field, pass_field = {}, None, None
    for inp in form.find_all(["input", "textarea", "select"]):
        nama, tipe = inp.get("name"), (inp.get("type") or "text").lower()
        if not nama or tipe in _TIPE_BUKAN_ISIAN:
            continue
        if tipe == "password" and pass_field is None:
            pass_field = nama
        elif tipe in ("text", "email") and user_field is None and _NAMA_USER.search(nama):
            user_field = nama
        if tipe in ("checkbox", "radio") and not inp.has_attr("checked"):
            continue
        data[nama] = inp.get("value", "")
    if user_field is None:  # cadangan: input teks pertama
        pertama = form.find("input", {"type": lambda t: (t or "text").lower() in ("text", "email")})
        user_field = pertama.get("name") if pertama else None
    if not (user_field and pass_field):
        raise LoginGagal("kolom username/password tidak dapat dikenali")
    return data, user_field, pass_field


def _tentukan_pengiriman(form, page_url, base_site):
    """(method, url action). Menolak form yang akan membocorkan password ke URL atau ke situs lain."""
    action = urljoin(page_url, form.get("action") or "")
    if host_situs(action) != base_site:
        raise LoginGagal("action form login mengarah ke luar situs; tidak dikirim")
    method, jelas, atribut_js = metode_form(form)
    if not jelas and not form.get("action"):
        # Livewire/Vue/Alpine: data dikirim ke endpoint internal framework lewat AJAX, bukan ke action form.
        # Mengirim GET berisi password ke halaman ini salah dan membocorkan password ke URL/log.
        raise LoginGagal(f"form login dikirim lewat JavaScript ({atribut_js or 'method tidak standar'}) dan tidak punya action; "
                         "login otomatis lewat form tidak didukung. Login manual di browser, lalu pakai --cookie atau --header.")
    if not jelas:
        method = "POST"  # JavaScript dengan action eksplisit, atau method tidak standar: jangan kirim password lewat URL
    return method, action


def _kirim_login(session, method, action, data, base_site, timeout):
    if method == "POST":
        return ambil_halaman(session, action, base_site, timeout, method="POST", data=data)
    return ambil_halaman(session, action.split("?")[0] + "?" + urlencode(data), base_site, timeout)


def _login(session, login_url, username, password, base_site, timeout):
    """Alur login; setiap kegagalan dilaporkan lewat LoginGagal. Mengembalikan URL halaman setelah login."""
    got = ambil_halaman(session, login_url, base_site, timeout)
    if not got:
        raise LoginGagal("halaman login tidak dapat dibuka (bukan HTML / error / di luar situs)")
    page_url, _, _, teks = got
    form = cari_form_password(BeautifulSoup(teks, "html.parser"))
    if not form:
        raise LoginGagal("tidak ada form dengan input password di URL login")
    data, user_field, pass_field = _kenali_isian(form)
    data[user_field], data[pass_field] = username, password
    method, action = _tentukan_pengiriman(form, page_url, base_site)
    got = _kirim_login(session, method, action, data, base_site, timeout)
    if not got:
        raise LoginGagal("respons login bukan HTML atau ditolak")
    final_url, status, _, body = got
    masih_form = cari_form_password(BeautifulSoup(body, "html.parser")) is not None
    if status >= 400 or masih_form or not session.cookies:
        raise LoginGagal(f"login gagal (HTTP {status}, form login masih tampil: {masih_form}); periksa kredensial")
    return final_url


def login_session(login_url, username, password, timeout=8, headers=None):
    """Login lewat form (mendukung hidden field/CSRF token). Mengembalikan (session, info dict)."""
    session = sesi_baru(headers)
    info = {"ok": False, "reason": "", "url": login_url}
    try:
        landing = _login(session, login_url, username, password, host_situs(login_url), timeout)
        info.update(ok=True, reason="login berhasil", landing=landing)
    except LoginGagal as alasan:
        info["reason"] = str(alasan)
    except (requests.RequestException, OSError) as exc:
        info["reason"] = f"{type(exc).__name__}: {exc}"
    return session, info

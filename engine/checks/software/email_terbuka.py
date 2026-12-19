"""Alamat email yang terlihat di halaman (bahan panen spam/phishing)."""

import re

from engine.config import M_SOFTWARE
from engine.http_client import mk

from .umum import HasilCek

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
_ABAIKAN_EMAIL = re.compile(r"(\.(png|jpe?g|gif|webp|svg|css|js)$|@(example|domain|email|yourdomain|sentry|wixpress)\b|^(you|your|name)@)", re.I)


def cari_email(body):
    return {e.lower() for e in _EMAIL.findall(body or "") if not _ABAIKAN_EMAIL.search(e)}


def periksa_email(body, hasil: HasilCek):
    email = cari_email(body)
    if not email:
        return
    contoh = ", ".join(sorted(email)[:3])
    hasil.baris.append(f"  [INFO]    {len(email)} alamat email terlihat: {contoh}")
    hasil.temuan.append(mk("INFO", M_SOFTWARE, f"Alamat email terbuka di halaman ({len(email)}): {contoh}",
                           "Samarkan alamat email (form kontak atau obfuscation) agar tidak mudah dipanen bot spam."))

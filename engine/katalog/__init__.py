"""Katalog kategori dan tes: mengelompokkan temuan per kategori, menilai tiap tes, dan menghitung skor per kategori.

Satu tes = satu pertanyaan yang bisa dijawab "lulus" atau "gagal" (mis. "HSTS aktif?"). Tes tidak menjalankan
pemeriksaan sendiri; ia mengenali hasil modul yang sudah ada:

- temuan modul yang cocok dengan `pola`  -> status mengikuti severity temuan terparah
- tidak ada temuan, modul berhasil jalan -> "lulus"
- modul gagal/dilewati/tidak berlaku      -> "dilewati" (tidak pernah dianggap lulus)

    status.py     status tampilan (kritis/peringatan/informasi/lulus/dilewati)
    kategori.py   11 kategori dan penjelasannya
    tes.py        daftar tes (di sinilah menambah tes baru)
    anotasi.py    memberi tiap temuan kategori, id tes, dan status
    evaluasi.py   menilai tes dan merangkum skor per kategori
"""

from engine.config import M_SEO  # noqa: F401  (dipakai test lama lewat engine.katalog)

from .anotasi import anotasi_temuan, kategori_crawler, status_dari_severity
from .evaluasi import evaluasi_tes, rangkum_kategori
from .kategori import DESKRIPSI_LAINNYA, KATEGORI, KATEGORI_LAINNYA, NAMA_LAINNYA
from .status import DILEWATI, INFORMASI, KRITIS, LULUS, PERINGATAN, SEVERITY_KE_STATUS, STATUS_LIST
from .tes import TES, Tes

__all__ = [
    "DESKRIPSI_LAINNYA", "DILEWATI", "INFORMASI", "KATEGORI", "KATEGORI_LAINNYA", "KRITIS", "LULUS", "NAMA_LAINNYA",
    "PERINGATAN", "SEVERITY_KE_STATUS", "STATUS_LIST", "TES", "Tes", "anotasi_temuan", "evaluasi_tes",
    "kategori_crawler", "rangkum_kategori", "status_dari_severity",
]

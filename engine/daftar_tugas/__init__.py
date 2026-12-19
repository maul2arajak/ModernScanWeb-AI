"""Daftar tugas scan. Pintu publik: `from engine.daftar_tugas import build_builtin_tasks, ...`.

    umum.py       TugasKonteks (data bersama), pesan --authorized, mode "luas"
    bawaan.py     fase 1: modul pemeriksaan bawaan
    penemuan.py   fase 2a: httpx, naabu, katana, arjun
    eksternal.py  fase 2b: tool pengujian (urutannya disusun di sini)
    offline.py    audit kode, image, dan impor laporan Burp
"""

from .bawaan import build_builtin_tasks
from .eksternal import build_external_tasks
from .offline import build_offline_tasks
from .penemuan import build_discovery_tasks
from .umum import INTRUSIVE_MSG, LUAS

__all__ = ["INTRUSIVE_MSG", "LUAS", "build_builtin_tasks", "build_discovery_tasks", "build_external_tasks", "build_offline_tasks"]

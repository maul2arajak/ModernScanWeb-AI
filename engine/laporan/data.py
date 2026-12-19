"""Satu objek berisi semua yang dibutuhkan pembuat laporan, supaya tiap format (JSON/MD/HTML) cukup menerima satu argumen.

Perhitungan ringkasan (jumlah modul, skor, kategori) dilakukan SEKALI di sini, bukan diulang di setiap format.
"""

from dataclasses import dataclass, field

from engine.config import M_HTTP
from engine.katalog import INFORMASI, KRITIS, LULUS, PERINGATAN, DILEWATI, rangkum_kategori
from engine.skor import grade_from_score, score_from_findings

STATUS_LABEL = {KRITIS: "Kritis", PERINGATAN: "Peringatan", INFORMASI: "Informasi", LULUS: "Lulus", DILEWATI: "Dilewati"}
URUTAN_STATUS = (KRITIS, PERINGATAN, INFORMASI, LULUS, DILEWATI)

_LABEL_YAKIN = {"terverifikasi": "terverifikasi", "dari-tool": "dari tool", "perlu-verifikasi": "perlu verifikasi manual"}


def skor_total(findings):
    """(skor 0-100, nilai huruf) dari seluruh temuan."""
    skor = score_from_findings(findings)
    return skor, grade_from_score(skor)


def label_yakin(temuan):
    """Teks tingkat keyakinan temuan, atau None bila modul tidak memberinya."""
    return _LABEL_YAKIN.get(temuan.get("confidence", ""))


def urut_durasi(modules):
    """Modul yang benar-benar berjalan, dari yang terlama."""
    return sorted((m for m in modules if m.get("status") != "SKIPPED"), key=lambda m: -m.get("duration", 0))


@dataclass
class DataLaporan:
    host: str
    base_url: str
    mode: str
    duration: float
    modules: list
    findings: list
    kategori: list = field(init=False)
    skor: int = field(init=False)
    nilai: str = field(init=False)
    jumlah_ok: int = field(init=False)
    jumlah_dilewati: int = field(init=False)
    jumlah_error: int = field(init=False)
    target_label: str = field(init=False)
    catatan_kosong: str = field(init=False)

    def __post_init__(self):
        self.kategori = rangkum_kategori(self.modules, self.findings)
        self.skor, self.nilai = skor_total(self.findings)
        self.jumlah_ok = sum(1 for m in self.modules if m["status"] == "OK")
        self.jumlah_dilewati = sum(1 for m in self.modules if m["status"] == "SKIPPED")
        self.jumlah_error = sum(1 for m in self.modules if m["status"] == "ERROR")
        self.target_label = f"{self.host} ({self.base_url})" if self.host else "(audit kode / impor laporan Burp)"
        tidak_terjangkau = any(m["name"] == M_HTTP and m["status"] == "ERROR" for m in self.modules)
        self.catatan_kosong = ("Target tidak terjangkau: pemeriksaan tidak berjalan, hasil ini BUKAN tanda aman."
                               if tidak_terjangkau else "Tidak ada temuan.")

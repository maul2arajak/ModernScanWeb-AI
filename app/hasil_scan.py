"""Membaca laporan JSON engine: daftar temuan (tanpa duplikat), celah cakupan, dan hitungan per severity.

Semua fungsi di sini murni (tidak menyentuh database/proses), jadi mudah diuji sendiri.
"""

import json
from pathlib import Path

URUTAN_SEVERITY = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def _baca_json(json_path: Path):
    try:
        return json.loads(json_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None


def _item_dari_target(target_entry: dict) -> list:
    """Temuan satu target: dari kunci `findings`, atau dikumpulkan dari tiap modul bila kosong."""
    item = target_entry.get("findings")
    if isinstance(item, list) and item:
        return item
    item = []
    for kunci_modul in ("modules", "results"):
        for modul in target_entry.get(kunci_modul, []):
            if isinstance(modul, dict):
                item.extend(modul.get("findings", []))
    return item


def ambil_temuan(json_path: Path) -> list[dict]:
    """Daftar temuan dari laporan JSON engine tanpa duplikasi (kunci: severity + modul + detail)."""
    if not json_path.exists():
        return []
    data = _baca_json(json_path)
    if not isinstance(data, dict):
        return []
    hasil, terlihat = [], set()
    for target in data.get("targets", [data]):
        if not isinstance(target, dict):
            continue
        for item in _item_dari_target(target):
            if not isinstance(item, dict):
                continue
            kunci = (str(item.get("severity", "INFO")).upper(), str(item.get("module", "")), str(item.get("detail", "")))
            if kunci not in terlihat:
                terlihat.add(kunci)
                hasil.append(item)
    return hasil


def celah_cakupan(json_path: Path) -> list[str]:
    """Daftar pemeriksaan yang gagal/dilewati, agar hasil tidak dianggap lengkap."""
    data = _baca_json(json_path)
    try:
        modules = data.get("modules", [])
    except AttributeError:
        return []
    celah = []
    for modul in modules:
        if not isinstance(modul, dict):
            continue
        status = modul.get("status")
        if status in ("ERROR", "SKIPPED"):
            celah.append(f"{modul.get('name', '?')} ({'gagal' if status == 'ERROR' else 'dilewati'})")
        kode = modul.get("http_status")
        if isinstance(kode, int) and kode >= 400:
            celah.append(f"Halaman utama membalas HTTP {kode} (mungkin diblokir atau salah alamat)")
    return celah


def severity_baku(item: dict) -> str:
    """Severity huruf besar; nilai tak dikenal dianggap INFO."""
    sev = str(item.get("severity", "INFO")).upper()
    return sev if sev in URUTAN_SEVERITY else "INFO"


def hitung_severity(daftar: list[dict]) -> dict[str, int]:
    jumlah = dict.fromkeys(URUTAN_SEVERITY, 0)
    for item in daftar:
        jumlah[severity_baku(item)] += 1
    return jumlah

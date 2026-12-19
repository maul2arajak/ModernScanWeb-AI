"""Menilai tiap tes (lulus/peringatan/kritis/dilewati) dan merangkum skor per kategori."""

import re

from engine.config import SEVERITY_RANK
from engine.skor import grade_from_score, score_from_findings

from .anotasi import POLA_TES, anotasi_temuan, status_dari_severity
from .kategori import DESKRIPSI_LAINNYA, KATEGORI, KATEGORI_LAINNYA, NAMA_LAINNYA
from .status import DILEWATI, LULUS, STATUS_LIST
from .tes import TES

MAKS_BUKTI = 200


def _temuan_cocok(tes, findings):
    if tes.id not in POLA_TES:
        return []
    return [f for f in findings if f.get("module") == tes.modul and POLA_TES[tes.id].search(f.get("detail", ""))]


def _hasil_dari_temuan(base, cocok):
    parah = max(cocok, key=lambda f: SEVERITY_RANK.get(f["severity"], 0))
    return {**base, "status": status_dari_severity(parah["severity"]), "bukti": parah["detail"],
            "saran": parah.get("fix", ""),
            "temuan": [{"severity": f["severity"], "detail": f["detail"], "fix": f.get("fix", "")} for f in cocok]}


def _dilewati(base, alasan):
    return {**base, "status": DILEWATI, "bukti": alasan, "saran": ""}


def _alasan_modul_gagal(modul):
    baris = (modul.get("output") or "").strip().splitlines()
    return baris[0][:MAKS_BUKTI] if baris else f"Modul {modul['status'].lower()}."


def _bukti_lulus(tes, output):
    bukti = tes.lulus_teks or "Tidak ada masalah ditemukan."
    if tes.bukti:
        m = re.search(tes.bukti, output)
        if m:
            bukti = re.sub(r"\s+", " ", m.group(0)).strip()[:MAKS_BUKTI]
    return bukti


def _evaluasi(tes, modul, findings):
    """Hasil satu tes sebagai dict. Urutan keputusan: ada temuan -> modul tak jalan -> tak berlaku -> lulus."""
    base = {"id": tes.id, "judul": tes.judul, "modul": tes.modul, "temuan": []}
    cocok = _temuan_cocok(tes, findings)
    if cocok:
        return _hasil_dari_temuan(base, cocok)
    if modul is None:
        return _dilewati(base, "Modul tidak dijalankan pada scan ini.")
    if modul["status"] != "OK":
        return _dilewati(base, _alasan_modul_gagal(modul))
    output = modul.get("output") or ""
    if tes.syarat_output and not re.search(tes.syarat_output, output):
        return _dilewati(base, "Tidak berlaku untuk halaman ini.")
    if tes.gugur_jika and any(f.get("module") == tes.modul and re.search(tes.gugur_jika, f.get("detail", ""), re.I)
                              for f in findings):
        return _dilewati(base, "Tidak berlaku karena pemeriksaan sebelumnya gagal.")
    return {**base, "status": LULUS, "bukti": _bukti_lulus(tes, output), "saran": ""}


def evaluasi_tes(modules, findings):
    by_name = {m["name"]: m for m in modules}
    return [(t, _evaluasi(t, by_name.get(t.modul), findings)) for t in TES]


def _hitung_status(daftar):
    return {s: sum(1 for h in daftar if h["status"] == s) for s in STATUS_LIST}


def _ringkas_kategori(kid, nama, deskripsi, hasil_tes, findings):
    tes_kat = [h for t, h in hasil_tes if t.kategori == kid]
    temuan_kat = [f for f in findings if f["category"] == kid]
    hitung = _hitung_status(tes_kat)
    jalan = len(tes_kat) - hitung[DILEWATI]
    skor = score_from_findings(temuan_kat) if jalan else None
    return {"id": kid, "nama": nama, "deskripsi": deskripsi, "skor": skor,
            "nilai": grade_from_score(skor) if skor is not None else None,
            "jumlah": hitung, "tes": tes_kat,
            "temuan_lain": [f for f in temuan_kat if not f.get("test_id")]}


def _ringkas_lainnya(findings):
    lain = [f for f in findings if f["category"] == KATEGORI_LAINNYA]
    if not lain:
        return None
    skor = score_from_findings(lain)
    return {"id": KATEGORI_LAINNYA, "nama": NAMA_LAINNYA, "deskripsi": DESKRIPSI_LAINNYA, "skor": skor,
            "nilai": grade_from_score(skor), "jumlah": _hitung_status(lain), "tes": [], "temuan_lain": lain}


def rangkum_kategori(modules, findings):
    """Daftar kategori lengkap: skor, nilai, hitungan status, tes, dan temuan lain.

    Kategori yang seluruh tesnya dilewati tidak diberi skor (None), supaya tidak tampak aman.
    """
    anotasi_temuan(findings)
    hasil_tes = evaluasi_tes(modules, findings)
    ringkasan = [_ringkas_kategori(kid, nama, desk, hasil_tes, findings) for kid, nama, desk in KATEGORI]
    lainnya = _ringkas_lainnya(findings)
    return ringkasan + [lainnya] if lainnya else ringkasan

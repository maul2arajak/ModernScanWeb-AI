"""Bagian bersama modul versi perangkat lunak: pembanding versi dan wadah hasil."""

import re
from dataclasses import dataclass, field


def ver(teks):
    """'3.4.1' -> (3, 4, 1); kurang dari 3 bagian diisi 0."""
    bagian = [int(p) for p in re.findall(r"\d+", teks)[:3]]
    return tuple(bagian + [0] * (3 - len(bagian)))


@dataclass
class HasilCek:
    """Wadah yang diisi tiap langkah pemeriksaan: baris laporan, temuan, dan daftar teknologi yang dikenali."""
    baris: list = field(default_factory=list)
    temuan: list = field(default_factory=list)
    dikenal: list = field(default_factory=list)

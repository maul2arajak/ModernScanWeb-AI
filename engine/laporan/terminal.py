"""Ringkasan hasil scan yang dicetak ke terminal (temuan, papan skor kategori, rekap durasi)."""

from engine.katalog import INFORMASI, KRITIS, LULUS, PERINGATAN, DILEWATI, rangkum_kategori

from .data import label_yakin, skor_total, urut_durasi
from .warna import Color

MAKS_TEMUAN_TAMPIL = 40


def _warna_severity(severity):
    if severity in ("CRITICAL", "HIGH"):
        return Color.RED
    return Color.YELLOW if severity == "MEDIUM" else Color.CYAN


def print_summary(findings):
    """Temuan LOW ke atas (INFO hanya di laporan), maksimal 40 baris."""
    shown = [f for f in findings if f["severity"] != "INFO"]
    if not shown:
        print(f"{Color.GREEN}[+] Tidak ada temuan LOW ke atas.{Color.RESET}")
        return
    print(f"\n{Color.YELLOW}{Color.BOLD}=== Ringkasan Temuan ({len(shown)} dari {len(findings)}; INFO ada di laporan) ==={Color.RESET}")
    for f in shown[:MAKS_TEMUAN_TAMPIL]:
        label = label_yakin(f)
        print(f"  {_warna_severity(f['severity'])}[{f['severity']:<8}]{Color.RESET} {f['detail']}{f' [{label}]' if label else ''}")
    if len(shown) > MAKS_TEMUAN_TAMPIL:
        print(f"  ... dan {len(shown) - MAKS_TEMUAN_TAMPIL} lainnya (lihat laporan)")


def _warna_skor(skor):
    if skor is None:
        return Color.DIM
    return Color.GREEN if skor >= 90 else Color.YELLOW if skor >= 65 else Color.RED


def print_kategori(modules, findings):
    """Papan skor per kategori. Kategori yang seluruh tesnya dilewati tampil '-'."""
    kategori = rangkum_kategori(modules, findings)
    skor, nilai = skor_total(findings)
    print(f"\n{Color.BOLD}=== Skor per Kategori (total {skor}/100, nilai {nilai}) ==={Color.RESET}")
    for c in kategori:
        j = c["jumlah"]
        print(f"  {_warna_skor(c['skor'])}{(c['nilai'] or '-'):<2}{Color.RESET} {c['nama']:<36} "
              f"kritis {j[KRITIS]} | peringatan {j[PERINGATAN]} | info {j[INFORMASI]} | lulus {j[LULUS]} | dilewati {j[DILEWATI]}")


def print_durations(modules, total):
    """Rekap durasi tiap modul/tool (waktu nyata; modul berjalan paralel sehingga jumlahnya bisa > total)."""
    rows = urut_durasi(modules)
    if not rows:
        return
    print(f"\n{Color.BOLD}=== Rekap durasi per tool/modul ==={Color.RESET}")
    for m in rows:
        col = Color.GREEN if m["status"] == "OK" else Color.RED
        print(f"  {m.get('duration', 0):>8.2f}s  {col}{m['status']:<7}{Color.RESET} {m['name']}")
    dilewati = sum(1 for m in modules if m.get("status") == "SKIPPED")
    jumlah = sum(m.get("duration", 0) for m in rows)
    print(f"  {Color.DIM}Total waktu nyata: {total:.2f}s | jumlah durasi modul: {jumlah:.2f}s (paralel) | dilewati: {dilewati}{Color.RESET}")

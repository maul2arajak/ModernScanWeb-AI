"""Laporan Markdown: ringkasan, hasil per kategori, daftar temuan, panduan perbaikan, durasi, dan detail modul."""

from engine.config import VERSION
from engine.panduan_solusi import render_guide_md

from .data import STATUS_LABEL, label_yakin, urut_durasi
from engine.katalog import INFORMASI, KRITIS, LULUS, PERINGATAN, DILEWATI


def _yakin(temuan):
    label = label_yakin(temuan)
    return f" _[{label}]_" if label else ""


def _saran(teks):
    return f"\n  - Saran: {teks}" if teks else ""


def _bagian_kategori(kategori):
    baris = ["", "## Hasil per Kategori", "",
             "| Kategori | Nilai | Skor | Kritis | Peringatan | Info | Lulus | Dilewati |",
             "|---|---|---|---|---|---|---|---|"]
    for c in kategori:
        j = c["jumlah"]
        baris.append(f"| {c['nama']} | {c['nilai'] or '-'} | {'-' if c['skor'] is None else c['skor']} | {j[KRITIS]} | "
                     f"{j[PERINGATAN]} | {j[INFORMASI]} | {j[LULUS]} | {j[DILEWATI]} |")
    for c in kategori:
        baris += ["", f"### {c['nama']}", f"_{c['deskripsi']}_", ""]
        for t in c["tes"]:
            baris.append(f"- **[{STATUS_LABEL[t['status']]}]** {t['judul']}: {t['bukti']}{_saran(t['saran'])}")
        for f in c["temuan_lain"]:
            baris.append(f"- **[{f['severity']}]** {f['detail']}{_yakin(f)}{_saran(f.get('fix'))}")
    return baris


def _bagian_temuan(d):
    baris = ["", "## Temuan"]
    if not d.findings:
        return baris + [f"- {d.catatan_kosong}"]
    for it in d.findings:
        baris.append(f"- **[{it['severity']}]** `{it['module']}`: {it['detail']}{_yakin(it)}{_saran(it.get('fix'))}")
    return baris


def _bagian_modul(modules):
    baris = ["", "## Durasi per Modul", "", "| Modul | Status | Durasi (detik) |", "|---|---|---|"]
    baris += [f"| {m['name']} | {m['status']} | {m.get('duration', 0)} |" for m in urut_durasi(modules)]
    baris += ["", "## Detail Modul"]
    for mod in modules:
        baris += [f"### {mod['name']} (`{mod['status']}`, `{mod['duration']}s`)", "```text", mod["output"], "```", ""]
    return baris


def tulis_markdown(path, d):
    """`d` adalah DataLaporan."""
    baris = [
        "# ModernScanWeb Security Report",
        f"- **Target:** {d.target_label}",
        f"- **Mode:** `{d.mode}` | **Durasi:** `{d.duration:.2f}s`",
        f"- **Ringkasan Modul:** Total `{len(d.modules)}` | OK `{d.jumlah_ok}` | Skipped `{d.jumlah_dilewati}` | Error `{d.jumlah_error}`",
        f"- **Total Temuan:** `{len(d.findings)}`",
        f"- **Skor:** `{d.skor}/100` (nilai `{d.nilai}`)",
    ]
    baris += _bagian_kategori(d.kategori)
    baris += _bagian_temuan(d)
    baris += render_guide_md(d.findings)
    baris += _bagian_modul(d.modules)
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(baris))

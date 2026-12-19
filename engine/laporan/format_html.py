"""Laporan HTML mandiri (satu file, tanpa dependensi luar). Semua teks dari hasil scan di-escape agar aman dibuka di browser."""

import datetime
import html

from engine.config import VERSION
from engine.katalog import KRITIS, PERINGATAN
from engine.panduan_solusi import render_guide_html

from .data import STATUS_LABEL, URUTAN_STATUS, label_yakin
from .tema_html import CSS


def _e(teks):
    return html.escape(str(teks))


def _yakin(temuan):
    label = label_yakin(temuan)
    return f" <span class='muted'>[{_e(label)}]</span>" if label else ""


def _saran(teks):
    return f"<div class='saran'>Saran: {_e(teks)}</div>" if teks else ""


def _baris_tes(t):
    return (f"<li class='tes'><span class='chip {t['status']}'>{STATUS_LABEL[t['status']]}</span>"
            f"<div><b>{_e(t['judul'])}</b><div class='muted'>{_e(t['bukti'])}</div>{_saran(t['saran'])}</div></li>")


def _baris_temuan_lain(f):
    return (f"<li class='tes'><span class='chip {f['status']}'>{_e(f['severity'])}</span>"
            f"<div><b>{_e(f['detail'])}</b>{_yakin(f)}{_saran(f.get('fix'))}</div></li>")


def _kartu_kategori(c):
    j = c["jumlah"]
    buka = " open" if j[KRITIS] or j[PERINGATAN] else ""
    chips = "".join(f"<span class='chip {s}'>{j[s]} {STATUS_LABEL[s].lower()}</span>" for s in URUTAN_STATUS if j[s])
    nilai = c["nilai"] or "-"
    baris = "".join(_baris_tes(t) for t in c["tes"]) + "".join(_baris_temuan_lain(f) for f in c["temuan_lain"])
    return (f"<details class='kat'{buka}><summary><span class='kat-nama'>{_e(c['nama'])}</span>"
            f"<span class='kat-chips'>{chips}</span><span class='kat-nilai g-{_e(nilai[0].lower())}'>{_e(nilai)}</span></summary>"
            f"<div class='muted pad'>{_e(c['deskripsi'])}</div><ul class='tes-list'>{baris}</ul></details>")


def _bagian_kategori(d):
    ringkas = (f"<section class='ringkas'><div class='grade g-{_e(d.nilai[0].lower())}'>{_e(d.nilai)}</div>"
               f"<div><div class='skor'>{d.skor}<small>/100</small></div><div class='muted'>Skor keamanan keseluruhan</div></div></section>")
    return "\n".join([ringkas, "<h2>Hasil per Kategori</h2>"] + [_kartu_kategori(c) for c in d.kategori])


def _tabel_temuan(d):
    baris = ""
    for it in d.findings:
        sev = _e(it["severity"])
        baris += (f"<tr><td><span class='badge {sev.lower()}'>{sev}</span></td><td>{_e(it['module'])}</td>"
                  f"<td>{_e(it['detail'])}{_yakin(it)}</td><td>{_e(it.get('fix', ''))}</td></tr>")
    return baris or f"<tr><td colspan='4'>{d.catatan_kosong}</td></tr>"


def _kartu_modul(modules):
    kartu = ""
    for mod in modules:
        st = mod["status"]
        kelas = "ok" if st == "OK" else ("skip" if st == "SKIPPED" else "err")
        kartu += (f"\n<div class=\"card\"><div class=\"card-head\"><span>{_e(mod['name'])}</span>"
                  f"<span>{mod['duration']}s <span class=\"pill {kelas}\">{_e(st)}</span></span></div>"
                  f"<pre>{_e(mod['output'])}</pre></div>")
    return kartu


def _kotak_statistik(d):
    angka = [(len(d.modules), "Total Modul"), (d.jumlah_ok, "Berhasil (OK)"), (d.jumlah_dilewati, "Dilewati"),
             (len(d.findings), "Total Temuan"), (f"{d.duration:.1f}s", "Total Durasi")]
    return "\n".join(f'<div class="stat-box"><div class="stat-num">{n}</div><div>{label}</div></div>' for n, label in angka)


def tulis_html(path, d):
    """`d` adalah DataLaporan."""
    waktu = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    dokumen = f"""<!DOCTYPE html>
<html lang="id"><head><meta charset="UTF-8">
<title>ModernScanWeb - {_e(d.host or 'code')}</title>
<style>{CSS}</style></head>
<body>
  <h1>ModernScanWeb Security Dashboard</h1>
  <div class="meta">Target: {_e(d.target_label)} | Mode: {_e(d.mode)} | Waktu: {waktu}</div>
  <div class="stats">{_kotak_statistik(d)}</div>
  {_bagian_kategori(d)}
  <h2>Semua Temuan</h2>
  <table><thead><tr><th>Severity</th><th>Modul</th><th>Detail</th><th>Saran Perbaikan</th></tr></thead>
  <tbody>{_tabel_temuan(d)}</tbody></table>
  {render_guide_html(d.findings)}
  <h2>Hasil Modul</h2>
  {_kartu_modul(d.modules)}
</body></html>
"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(dokumen)

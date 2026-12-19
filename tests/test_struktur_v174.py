"""Test unit untuk modul-modul kecil hasil pemecahan struktur (v1.7.4).

Tiap bagian menguji satu file baru secara terpisah, tanpa jaringan dan tanpa database."""
import asyncio
import json
import re
import sys
from pathlib import Path

import pytest
from bs4 import BeautifulSoup

from app.hasil_scan import ambil_temuan, celah_cakupan, hitung_severity, severity_baku
from app.proses_scan import batas_waktu, jalankan_engine, susun_perintah
from engine.checks.cloaking import Cuplikan
from engine.checks.crawler.aturan_url import MAKS_SLUG_PER_INDUK, PembatasHalaman, boleh_diikuti, kunci_varian
from engine.checks.crawler.login import LoginGagal, _kenali_isian, _tentukan_pengiriman
from engine.checks.software.email_terbuka import cari_email
from engine.checks.software.umum import HasilCek, ver
from engine.daftar_tugas.umum import INTRUSIVE_MSG, TugasKonteks
from engine.laporan import DataLaporan, check_ci_threshold, generate_reports
from engine.laporan.webhook import hitung_severity as hitung_sev_webhook
from engine.laporan.webhook import susun_pesan

STATIC = Path(__file__).resolve().parent.parent / "static"


def _form(html):
    return BeautifulSoup(html, "html.parser").form


# ---- app/hasil_scan.py -----------------------------------------------------------

def test_ambil_temuan_membuang_duplikat_dan_item_rusak(tmp_path):
    p = tmp_path / "r.json"
    item = {"severity": "high", "module": "A", "detail": "x"}
    p.write_text(json.dumps({"findings": [item, dict(item), "bukan-dict", {"severity": "LOW", "module": "A", "detail": "y"}]}))
    assert len(ambil_temuan(p)) == 2


def test_ambil_temuan_dari_modul_bila_findings_kosong_dan_file_rusak(tmp_path):
    p = tmp_path / "r.json"
    p.write_text(json.dumps({"findings": [], "modules": [{"findings": [{"severity": "INFO", "module": "M", "detail": "d"}]}]}))
    assert len(ambil_temuan(p)) == 1
    p.write_text("{rusak")
    assert ambil_temuan(p) == [] and ambil_temuan(tmp_path / "tidak-ada.json") == []


def test_celah_cakupan(tmp_path):
    p = tmp_path / "r.json"
    p.write_text(json.dumps({"modules": [{"name": "nmap", "status": "ERROR"}, {"name": "zap", "status": "SKIPPED"},
                                         {"name": "http", "status": "OK", "http_status": 403}, "x"]}))
    celah = celah_cakupan(p)
    assert "nmap (gagal)" in celah and "zap (dilewati)" in celah and any("HTTP 403" in c for c in celah)
    assert celah_cakupan(tmp_path / "tidak-ada.json") == []


def test_hitung_severity_dan_nilai_tak_dikenal_jadi_info():
    assert severity_baku({"severity": "aneh"}) == "INFO" and severity_baku({"severity": "high"}) == "HIGH"
    jumlah = hitung_severity([{"severity": "HIGH"}, {"severity": "high"}, {"severity": "?"}, {}])
    assert jumlah["HIGH"] == 2 and jumlah["INFO"] == 2 and sum(jumlah.values()) == 4


# ---- app/proses_scan.py ----------------------------------------------------------

def test_batas_waktu_teliti_lebih_longgar():
    biasa, tool_biasa = batas_waktu("fast")
    teliti, tool_teliti = batas_waktu("teliti")
    assert teliti >= 7200 and teliti > biasa and tool_teliti == "1200" and 45 <= int(tool_biasa) <= 120


def test_susun_perintah_hanya_menambah_bendera_yang_aktif(tmp_path):
    cmd = susun_perintah("https://t.test", "web", True, False, True, "60", tmp_path)
    assert cmd[0] == sys.executable and "--builtin-only" in cmd and "--no-dns" in cmd and "--authorized" not in cmd
    assert cmd[cmd.index("-m") + 1] == "web" and cmd[cmd.index("-o") + 1] == str(tmp_path)
    assert isinstance(cmd, list)  # daftar argumen, bukan string shell


def test_jalankan_engine_selesai_gagal_dan_timeout():
    ok = asyncio.run(jalankan_engine([sys.executable, "-c", "print('halo')"], 20))
    assert ok.status == "completed" and ok.return_code == 0 and "halo" in ok.stdout
    gagal = asyncio.run(jalankan_engine([sys.executable, "-c", "import sys; sys.exit(2)"], 20))
    assert gagal.status == "failed" and "tidak terjangkau" in gagal.stderr
    lambat = asyncio.run(jalankan_engine([sys.executable, "-c", "import time; time.sleep(30)"], 1))
    assert lambat.status == "timeout" and "1 detik" in lambat.stderr
    tak_ada = asyncio.run(jalankan_engine(["/tidak/ada/programnya"], 5))
    assert tak_ada.status == "failed" and tak_ada.stderr


# ---- crawler/aturan_url.py --------------------------------------------------------

def test_pembatas_halaman_slug_dan_query():
    p = PembatasHalaman()
    game = [p.izinkan(f"https://t.test/game/game-{i}") for i in range(10)]
    assert game.count(True) == MAKS_SLUG_PER_INDUK and p.dilewati == 10 - MAKS_SLUG_PER_INDUK
    q = PembatasHalaman()
    assert [q.izinkan(f"https://t.test/p?id={i}") for i in range(6)].count(True) == 3
    assert PembatasHalaman().izinkan("https://t.test/game/a-1", tebakan=True)


def test_boleh_diikuti_dan_kunci_varian():
    assert boleh_diikuti("https://t.test/produk") and not boleh_diikuti("https://t.test/logout")
    assert not boleh_diikuti("https://t.test/a.png") and not boleh_diikuti("https://t.test/user/delete/3")
    assert kunci_varian("https://t.test/p?b=1&a=2") == ("/p", ("a", "b")) and kunci_varian("https://t.test/p") is None


# ---- crawler/login.py -------------------------------------------------------------

def test_kenali_isian_membawa_token_csrf():
    f = _form('<form method="post"><input type="hidden" name="_token" value="abc"><input type="email" name="email">'
              '<input type="password" name="password"><input type="checkbox" name="remember"><button>Masuk</button></form>')
    data, user, sandi = _kenali_isian(f)
    assert (user, sandi, data["_token"]) == ("email", "password", "abc") and "remember" not in data


def test_kenali_isian_gagal_tanpa_kolom_user():
    with pytest.raises(LoginGagal, match="tidak dapat dikenali"):
        _kenali_isian(_form('<form><input type="password" name="p"></form>'))


def test_pengiriman_login_menolak_livewire_dan_situs_lain():
    with pytest.raises(LoginGagal, match="JavaScript"):
        _tentukan_pengiriman(_form('<form wire:submit="authenticate"><input type="password" name="p"></form>'), "https://t.test/admin/login", "t.test")
    with pytest.raises(LoginGagal, match="luar situs"):
        _tentukan_pengiriman(_form('<form method="post" action="https://jahat.test/x"></form>'), "https://t.test/login", "t.test")
    assert _tentukan_pengiriman(_form('<form method="post" action="/login"></form>'), "https://t.test/login", "t.test") == ("POST", "https://t.test/login")


# ---- software/ dan cloaking -------------------------------------------------------

def test_ver_dan_hasilcek():
    assert ver("3.4.1") == (3, 4, 1) and ver("2.4") == (2, 4, 0) and ver("1") == (1, 0, 0)
    h = HasilCek()
    h.baris.append("x")
    assert HasilCek().baris == [] and h.baris == ["x"]  # tiap objek punya daftar sendiri


def test_cari_email_membuang_placeholder():
    assert cari_email("a@toko.id you@example.com logo@2x.png B@Toko.ID") == {"a@toko.id", "b@toko.id"}


def test_cuplikan_cloaking_meringkas_respons():
    class R:
        status, url = 200, "https://t.test/"
        body = ("<title> Toko  Game </title><meta name='robots' content='INDEX'><h1>Halo <b>dunia</b></h1>"
                "<a href='/a'>a</a><script>var x = 'kata kata';</script>")
    c = Cuplikan.dari(R)
    assert (c.title, c.h1, c.robots, c.tautan) == ("Toko Game", "Halo dunia", "index", 1) and c.kata >= 3


# ---- daftar_tugas/umum.py ---------------------------------------------------------

def test_gerbang_authorized_dan_domain():
    class A:
        authorized, tool_timeout, proxy, mode = False, 90, None, "teliti"

    k = TugasKonteks(A(), "127.0.0.1", "http://127.0.0.1")
    assert k.tt == 90 and k.teliti and k.px is None
    hasil = k.gate("Tool X", lambda: "jalan")()
    assert hasil["status"] == "SKIPPED" and INTRUSIVE_MSG in hasil["output"]
    A.authorized = True
    assert k.gate("Tool X", lambda: "jalan")() == "jalan"
    assert k.butuh_domain("DNS", lambda: "jalan")()["status"] == "SKIPPED"  # IP lokal tidak punya domain


# ---- laporan/ ------------------------------------------------------------------

MODUL = [{"name": "HTTP", "status": "OK", "duration": 1.0, "output": "ok <b>", "findings": []},
         {"name": "nmap", "status": "SKIPPED", "duration": 0, "output": "skip", "findings": []}]
TEMUAN = [{"severity": "HIGH", "module": "HTTP", "detail": "Cookie <x> lemah", "fix": "Perbaiki"}]


def test_dataLaporan_menghitung_sekali():
    d = DataLaporan("t.test", "https://t.test", "fast", 1.5, MODUL, TEMUAN)
    assert (d.jumlah_ok, d.jumlah_dilewati, d.jumlah_error) == (1, 1, 0)
    assert d.target_label == "t.test (https://t.test)" and d.catatan_kosong == "Tidak ada temuan."
    assert DataLaporan("", "", "fast", 0, MODUL, []).target_label.startswith("(audit kode")


def test_catatan_kosong_menandai_target_tak_terjangkau():
    from engine.config import M_HTTP
    gagal = [{"name": M_HTTP, "status": "ERROR", "duration": 0, "output": "x", "findings": []}]
    assert "BUKAN tanda aman" in DataLaporan("t", "u", "fast", 0, gagal, []).catatan_kosong


@pytest.mark.parametrize("fmt,ekstensi", [("json", {".json"}), ("md", {".md"}), ("html", {".html"}), ("sarif", {".sarif"}),
                                          ("all", {".json", ".sarif", ".md", ".html"})])
def test_generate_reports_sesuai_format(tmp_path, fmt, ekstensi):
    dibuat = generate_reports(str(tmp_path), "t.test", "https://t.test", "fast", 1.0, MODUL, [dict(f) for f in TEMUAN], fmt)
    assert {Path(p).suffix for p in dibuat} == ekstensi and all(Path(p).stat().st_size > 0 for p in dibuat)


def test_nama_laporan_tidak_menimpa_file_lama(tmp_path):
    a = generate_reports(str(tmp_path), "t.test", "u", "fast", 1.0, MODUL, [], "json")
    b = generate_reports(str(tmp_path), "t.test", "u", "fast", 1.0, MODUL, [], "json")
    assert a != b and Path(a[0]).exists() and Path(b[0]).exists()


def test_html_laporan_meng_escape_isi_scan(tmp_path):
    (path,) = generate_reports(str(tmp_path), "t.test", "u", "fast", 1.0, MODUL, [dict(f) for f in TEMUAN], "html")
    isi = Path(path).read_text(encoding="utf-8")
    assert "Cookie &lt;x&gt; lemah" in isi and "Cookie <x> lemah" not in isi and "<style>" in isi


def test_webhook_pesan_dan_gerbang_ci(capsys):
    assert hitung_sev_webhook(TEMUAN)["HIGH"] == 1
    assert "HIGH: 1" in susun_pesan("t.test", TEMUAN, 2.0) and "Total Temuan:** 1" in susun_pesan("t.test", TEMUAN, 2.0)
    check_ci_threshold(TEMUAN, None)  # tanpa ambang: tidak berbuat apa-apa
    with pytest.raises(SystemExit) as e:
        check_ci_threshold(TEMUAN, "MEDIUM")
    assert e.value.code == 1 and "CI/CD Gate Failed" in capsys.readouterr().out
    check_ci_threshold(TEMUAN, "CRITICAL")  # di bawah ambang: lolos


# ---- front-end: urutan skrip --------------------------------------------------------

def test_semua_skrip_index_html_ada_dan_app_js_terakhir():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    skrip = re.findall(r'<script src="/static/js/([\w.-]+)"', html)
    assert skrip and skrip[-1] == "app.js" and skrip.index("keadaan.js") < skrip.index("scan.js")
    assert len(skrip) == len(set(skrip)), "skrip dimuat dua kali"
    for nama in skrip:
        assert (STATIC / "js" / nama).stat().st_size > 0, nama
    # tidak ada file JS yatim yang lupa dimuat
    assert {p.name for p in (STATIC / "js").glob("*.js")} == set(skrip)

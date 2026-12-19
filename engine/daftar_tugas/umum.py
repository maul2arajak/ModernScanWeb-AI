"""Bagian bersama pembuat daftar tugas: pesan gerbang `--authorized` dan konteks scan."""

from dataclasses import dataclass, field

from engine.checks import registrable_domain
from engine.http_client import skipped

INTRUSIVE_MSG = "Modul intrusif dilewati: tambahkan --authorized untuk mengonfirmasi Anda berwenang memindai target ini."

# Mode yang memakai tool penemuan dan pengujian lanjutan.
LUAS = ("web", "full", "teliti")


@dataclass
class TugasKonteks:
    """Semua yang dibutuhkan pembuat tugas fase 2, dihitung sekali (menggantikan banyak variabel lepas)."""
    args: object
    host: str
    base_url: str
    scheme: str = "https"
    port: int = 443
    custom_headers: dict | None = None
    techs: tuple = ()
    crawled: list = field(default_factory=list)
    target_uji: dict = field(default_factory=dict)
    ports: tuple = ()

    @property
    def tt(self):
        """Batas waktu per tool (detik)."""
        return self.args.tool_timeout

    @property
    def px(self):
        return self.args.proxy

    @property
    def teliti(self):
        return self.args.mode == "teliti"

    @property
    def domain(self):
        return registrable_domain(self.host)

    def gate(self, nama, runner):
        """Tool intrusif hanya jalan bila pengguna memberi --authorized; selain itu dilewati dengan penjelasan."""
        return runner if self.args.authorized else (lambda: skipped(nama, INTRUSIVE_MSG))

    def butuh_domain(self, nama, runner):
        """Tool berbasis domain dilewati untuk target IP/hostname lokal."""
        return runner if self.domain else (lambda: skipped(nama, "Target berupa IP/hostname lokal; modul domain dilewati."))

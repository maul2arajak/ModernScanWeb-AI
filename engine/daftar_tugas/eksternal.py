"""Fase 2b: tool eksternal pengujian. File ini hanya menyusun urutan; isi tiap kelompok ada di file masing-masing.

    jaringan.py    WAF, whatweb, nmap, TLS, nmap-vuln, dnsrecon
    web.py         subfinder, nikto, ffuf/feroxbuster, wpscan
    pengujian.py   dalfox, schemathesis, wapiti, nuclei, sqlmap, ZAP, Burp
"""

from .jaringan import tugas_jaringan_full, tugas_server_dan_tls
from .pengujian import tugas_pengujian, tugas_zap_dan_burp
from .umum import TugasKonteks
from .web import tugas_feroxbuster, tugas_recon_web


def build_external_tasks(args, host, base_url, scheme, port, custom_headers, techs, crawled=None, target_uji=None, ports=()):
    k = TugasKonteks(args, host, base_url, scheme, port, custom_headers, techs, crawled or [], target_uji or {}, ports)
    return [
        *tugas_server_dan_tls(k),
        *tugas_recon_web(k),
        *tugas_feroxbuster(k),
        *tugas_pengujian(k),
        *tugas_jaringan_full(k),
        *tugas_zap_dan_burp(k),
    ]

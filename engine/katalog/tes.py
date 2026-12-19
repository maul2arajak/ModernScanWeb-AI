"""Daftar tes. Satu tes = satu pertanyaan lulus/gagal (mis. "HSTS aktif?") yang mengenali hasil modul yang sudah ada.

Menambah tes baru cukup menambah satu baris `Tes(...)` di `TES`; tidak ada logika lain yang perlu diubah.
"""

from dataclasses import dataclass
from typing import Optional

from engine.config import (
    M_CLOAKING,
    M_COMPLIANCE,
    M_CORS,
    M_DNS,
    M_DNSSEC,
    M_DORK,
    M_ERRORS,
    M_EXTERNAL,
    M_FORMS,
    M_HTTP,
    M_PATHS,
    M_SEO,
    M_SOFTWARE,
    M_TLS,
)


@dataclass(frozen=True)
class Tes:
    id: str
    kategori: str
    judul: str
    modul: str
    pola: Optional[str] = None          # regex pada teks temuan yang menandakan tes ini bermasalah
    syarat_output: Optional[str] = None  # regex pada output modul; bila tidak cocok, tes "tidak berlaku"
    gugur_jika: Optional[str] = None     # regex pada temuan modul yang sama; bila ada, tes "tidak berlaku"
    bukti: Optional[str] = None          # regex pada output modul untuk bukti saat lulus
    lulus_teks: str = ""                 # keterangan saat lulus bila tidak ada baris bukti


TES = [
    # --- Enkripsi (SSL/TLS)
    Tes("tls-https", "enkripsi", "Situs memakai HTTPS", M_TLS, r"diakses lewat HTTP",
        lulus_teks="Situs dilayani lewat HTTPS."),
    Tes("tls-sertifikat", "enkripsi", "Sertifikat valid dan tepercaya", M_TLS, r"Sertifikat TLS tidak valid",
        bukti=r"Issuer\s*:.*", lulus_teks="Rantai sertifikat valid dan cocok dengan domain."),
    Tes("tls-masa-berlaku", "enkripsi", "Sertifikat belum mendekati kedaluwarsa", M_TLS, r"kedaluwarsa",
        bukti=r"Sisa masa\s*:.*", lulus_teks="Masa berlaku sertifikat masih cukup."),
    Tes("tls-protokol", "enkripsi", "Hanya protokol TLS modern (1.2 / 1.3)", M_TLS, r"protokol usang",
        bukti=r"\[OK\]\s+TLS 1\.0.*", lulus_teks="TLS 1.0 dan 1.1 tidak diterima."),
    Tes("tls-cipher", "enkripsi", "Cipher kuat dengan forward secrecy", M_TLS, r"Cipher (lemah|tanpa forward secrecy)",
        bukti=r"Forward secrecy:.*", lulus_teks="Cipher yang dinegosiasikan kuat dan forward secret."),
    Tes("tls-redirect", "enkripsi", "HTTP dialihkan ke HTTPS", M_TLS, r"HTTP tidak diarahkan",
        syarat_output=r"\[Redirect HTTP", bukti=r"\[OK\]\s+(?:30\d|Port 80).*",
        lulus_teks="Akses lewat HTTP dialihkan ke HTTPS."),
    Tes("tls-form", "enkripsi", "Form tidak mengirim data lewat HTTP polos", M_FORMS,
        r"form yang mengirim data/password lewat HTTP", lulus_teks="Tidak ada form yang mengirim data tanpa enkripsi."),

    # --- Header HTTP
    Tes("hdr-usang", "header", "Tidak memakai header keamanan usang", M_HTTP, r"Header keamanan usang",
        lulus_teks="Tidak ada X-XSS-Protection, Expect-CT, Public-Key-Pins, atau Feature-Policy."),
    Tes("hdr-hsts", "header", "Strict-Transport-Security (HSTS)", M_HTTP, r"Strict-Transport-Security|HSTS",
        syarat_output=r"Final URL\s*:\s*https://", bukti=r"\[OK\]\s+Strict-Transport-Security.*"),
    Tes("hdr-csp", "header", "Content-Security-Policy ada", M_HTTP, r"hilang: Content-Security-Policy",
        bukti=r"\[OK\]\s+Content-Security-Policy.*"),
    Tes("hdr-csp-kuat", "header", "Content-Security-Policy tidak longgar", M_HTTP, r"CSP (mengizinkan|terlalu longgar)",
        gugur_jika=r"hilang: Content-Security-Policy", lulus_teks="Tidak ada wildcard atau unsafe-inline pada script."),
    Tes("hdr-clickjacking", "header", "Perlindungan clickjacking", M_HTTP, r"clickjacking",
        bukti=r"\[OK\]\s+X-Frame-Options.*", lulus_teks="X-Frame-Options atau frame-ancestors terpasang."),
    Tes("hdr-nosniff", "header", "X-Content-Type-Options: nosniff", M_HTTP, r"X-Content-Type-Options",
        bukti=r"\[OK\]\s+X-Content-Type-Options.*"),
    Tes("hdr-referrer", "header", "Referrer-Policy", M_HTTP, r"Referrer-Policy", bukti=r"\[OK\]\s+Referrer-Policy.*"),
    Tes("hdr-permissions", "header", "Permissions-Policy", M_HTTP, r"Permissions-Policy",
        bukti=r"\[OK\]\s+Permissions-Policy.*"),
    Tes("hdr-cors", "header", "CORS tidak terlalu terbuka", M_CORS, r"^CORS", lulus_teks="Tidak ada konfigurasi CORS berbahaya."),
    Tes("hdr-metode", "header", "Metode HTTP berisiko dinonaktifkan", M_CORS, r"Metode HTTP berisiko",
        lulus_teks="TRACE, PUT, dan DELETE tidak diizinkan di root."),
    Tes("hdr-ratelimit", "header", "Header pembatasan laju (rate limit)", M_FORMS, r"Rate Limiting",
        lulus_teks="Header rate limit terdeteksi."),

    Tes("err-bocor", "error", "Pesan error tidak membocorkan detail internal", M_ERRORS, r"membocorkan detail",
        lulus_teks="Tidak ada stack trace atau error database pada permintaan uji."),

    # --- Cookie
    Tes("ck-httponly", "cookie", "Cookie memakai HttpOnly", M_HTTP, r"Cookie '.*' lemah:.*No HttpOnly",
        syarat_output=r"\[Cookies\]", lulus_teks="Semua cookie memakai HttpOnly."),
    Tes("ck-secure", "cookie", "Cookie memakai Secure", M_HTTP, r"Cookie '.*' lemah:.*No Secure",
        syarat_output=r"(?s)Final URL\s*:\s*https://.*\[Cookies\]", lulus_teks="Semua cookie memakai Secure."),
    Tes("ck-samesite", "cookie", "Cookie memakai SameSite", M_HTTP, r"Cookie '.*' lemah:.*No SameSite",
        syarat_output=r"\[Cookies\]", lulus_teks="Semua cookie memakai SameSite."),
    Tes("ck-samesite-none", "cookie", "SameSite=None disertai Secure", M_HTTP, r"SameSite=None tanpa Secure",
        syarat_output=r"\[Cookies\]", lulus_teks="Tidak ada cookie SameSite=None tanpa Secure."),

    # --- Konten eksternal
    Tes("ext-sri-script", "konten-eksternal", "Script pihak ketiga memakai SRI", M_HTTP,
        r"Script eksternal tanpa Subresource Integrity", lulus_teks="Tidak ada script pihak ketiga tanpa atribut integrity."),
    Tes("ext-sri-css", "konten-eksternal", "Stylesheet pihak ketiga memakai SRI", M_EXTERNAL,
        r"Stylesheet eksternal tanpa Subresource Integrity", lulus_teks="Tidak ada stylesheet pihak ketiga tanpa atribut integrity."),
    Tes("ext-mixed-aktif", "konten-eksternal", "Tidak ada mixed content aktif", M_FORMS, r"Mixed Content aktif",
        syarat_output=r"URL diperiksa: https://", lulus_teks="Tidak ada script/CSS/iframe HTTP pada halaman HTTPS."),
    Tes("ext-mixed-pasif", "konten-eksternal", "Tidak ada mixed content pasif (gambar)", M_FORMS, r"Mixed Content gambar",
        syarat_output=r"URL diperiksa: https://", lulus_teks="Tidak ada gambar HTTP pada halaman HTTPS."),
    Tes("ext-iframe", "konten-eksternal", "iframe pihak ketiga dibatasi (sandbox)", M_EXTERNAL, r"iframe",
        lulus_teks="Tidak ada iframe pihak ketiga tanpa sandbox."),
    Tes("ext-noopener", "konten-eksternal", "Tautan target=_blank memakai rel=noopener", M_EXTERNAL, r"target=\"_blank\"",
        lulus_teks="Semua tautan keluar yang membuka tab baru memakai noopener."),
    Tes("ext-hosts", "konten-eksternal", "Daftar host pihak ketiga", M_EXTERNAL, r"host pihak ketiga",
        lulus_teks="Halaman tidak memuat sumber dari host pihak ketiga."),
    Tes("ext-waf", "konten-eksternal", "Perlindungan scraping dan bot (WAF/CDN)", M_HTTP, r"Tidak terdeteksi WAF/CDN",
        bukti=r"\[WAF/CDN\].*"),

    # --- Perangkat lunak web
    Tes("sw-versi-server", "perangkat-lunak", "Versi server tidak terungkap", M_HTTP, r"Versi server terungkap",
        lulus_teks="Header Server tidak membocorkan nomor versi."),
    Tes("sw-powered", "perangkat-lunak", "Header X-Powered-By tidak ada", M_HTTP, r"X-Powered-By terungkap",
        lulus_teks="Header X-Powered-By tidak dikirim."),
    Tes("sw-generator", "perangkat-lunak", "Versi CMS tidak terungkap", M_SOFTWARE, r"terungkap lewat",
        lulus_teks="Tidak ada versi CMS di meta generator atau nama file aset."),
    Tes("sw-pustaka", "perangkat-lunak", "Pustaka JavaScript tidak usang", M_SOFTWARE, r"Pustaka usang",
        lulus_teks="Tidak ada pustaka dengan kerentanan yang diketahui pada versi yang terdeteksi."),
    Tes("sw-eol", "perangkat-lunak", "Server dan runtime masih didukung", M_SOFTWARE, r"tidak lagi didukung",
        lulus_teks="Versi yang terdeteksi masih dalam masa dukungan, atau versinya tidak diketahui."),
    Tes("sw-teknologi", "perangkat-lunak", "Teknologi yang terdeteksi", M_SOFTWARE, r"Teknologi terdeteksi",
        lulus_teks="Tidak ada teknologi yang dapat dikenali dari luar."),
    Tes("sw-csrf", "perangkat-lunak", "Form POST memakai token CSRF", M_FORMS, r"CSRF",
        lulus_teks="Form POST memiliki indikasi token CSRF."),
    Tes("sw-email", "perangkat-lunak", "Alamat email tidak terpampang di halaman", M_SOFTWARE, r"Alamat email terbuka",
        lulus_teks="Tidak ada alamat email yang terlihat di halaman."),
    Tes("sw-enum-user", "perangkat-lunak", "Daftar pengguna CMS tidak terbuka", M_SOFTWARE,
        r"Username WordPress dapat dienumerasi", syarat_output=r"WordPress terdeteksi",
        lulus_teks="Endpoint daftar pengguna WordPress tertutup untuk pengunjung anonim."),

    # --- File & direktori
    Tes("fd-sensitif", "file-direktori", "Tidak ada file sensitif terbuka", M_PATHS, r"File/endpoint sensitif terbuka",
        lulus_teks="Path sensitif umum (.env, .git, backup, phpinfo) tidak dapat diakses."),
    Tes("fd-securitytxt", "file-direktori", "security.txt tersedia", M_PATHS, r"security\.txt",
        lulus_teks="/.well-known/security.txt ditemukan."),
    Tes("fd-listing", "file-direktori", "Directory listing dimatikan", M_DORK, r"Directory Listing",
        lulus_teks="Direktori umum tidak menampilkan daftar isi."),

    # --- Otentikasi email
    Tes("em-spf", "email", "Record SPF", M_DNS, r"SPF", bukti=r"\[OK\]\s+SPF.*"),
    Tes("em-dmarc", "email", "Record DMARC", M_DNS, r"DMARC", bukti=r"\[OK\]\s+DMARC.*"),
    Tes("em-dkim", "email", "Kunci DKIM", M_DNS, r"DKIM", bukti=r"\[OK\]\s+DKIM.*"),
    Tes("em-mtasts", "email", "MTA-STS", M_DNS, r"MTA-STS", bukti=r"\[OK\]\s+MTA-STS.*"),

    # --- DNS
    Tes("dns-dnssec", "dns", "DNSSEC aktif", M_DNSSEC, r"DNSSEC", lulus_teks="DNSSEC aktif pada domain."),
    Tes("dns-caa", "dns", "Record CAA", M_DNSSEC, r"CAA", lulus_teks="Record CAA membatasi penerbit sertifikat."),
    Tes("dns-ns", "dns", "Name server cukup (minimal 2)", M_DNSSEC, r"Name Server", lulus_teks="Jumlah name server memadai."),

    # --- Kepatuhan
    Tes("gp-pci", "kepatuhan", "Data kartu pembayaran tidak lewat HTTP", M_COMPLIANCE, r"PCI DSS",
        lulus_teks="Tidak ada indikasi input kartu pada halaman tanpa enkripsi."),
    Tes("gp-privasi", "kepatuhan", "Kebijakan Privasi tersedia", M_COMPLIANCE, r"Kebijakan Privasi",
        lulus_teks="Tautan Kebijakan Privasi ditemukan."),
    Tes("gp-cookie", "kepatuhan", "Pemberitahuan persetujuan cookie", M_COMPLIANCE, r"Cookie dikirim",
        lulus_teks="Pemberitahuan cookie terdeteksi atau tidak ada cookie yang dikirim."),
    Tes("gp-tracker", "kepatuhan", "Pelacak pihak ketiga disertai persetujuan", M_COMPLIANCE, r"pelacak pihak ketiga",
        lulus_teks="Tidak ada pelacak pihak ketiga tanpa indikasi persetujuan."),

    # --- Cloaking
    Tes("cl-status", "cloaking", "Status HTTP sama untuk Browser dan Googlebot", M_CLOAKING, r"Respons berbeda antara Browser",
        lulus_teks="Status respons sama."),
    Tes("cl-judul", "cloaking", "Judul halaman sama", M_CLOAKING, r"Judul halaman berbeda", lulus_teks="Judul halaman sama."),
    Tes("cl-ukuran", "cloaking", "Ukuran konten sebanding", M_CLOAKING, r"Ukuran konten Browser",
        lulus_teks="Ukuran konten sebanding."),
    Tes("cl-redirect", "cloaking", "Tujuan redirect sama", M_CLOAKING, r"Tujuan redirect",
        lulus_teks="URL akhir sama untuk Browser dan Googlebot."),
    Tes("cl-meta", "cloaking", "Meta robots dan canonical sama", M_CLOAKING, r"meta robots|canonical",
        lulus_teks="Sinyal indeks (meta robots, canonical) sama."),
    Tes("cl-h1", "cloaking", "Heading H1 sama", M_CLOAKING, r"H1 berbeda", lulus_teks="Heading H1 sama."),
    Tes("cl-kata", "cloaking", "Jumlah kata dan tautan sebanding", M_CLOAKING, r"Jumlah kata Browser",
        lulus_teks="Jumlah kata dan tautan sebanding."),

    # --- Mesin pencari
    Tes("se-noindex", "mesin-pencari", "Situs tidak terblokir dari indeks tanpa sengaja", M_SEO,
        r"diblokir dari mesin pencari", lulus_teks="Halaman utama boleh diindeks."),
    Tes("se-robots", "mesin-pencari", "robots.txt tidak membocorkan path sensitif", M_SEO,
        r"^(?!.*diblokir dari mesin pencari).*robots\.txt", lulus_teks="robots.txt tidak mencantumkan path sensitif."),
    Tes("se-sitemap", "mesin-pencari", "sitemap.xml tidak memuat URL sensitif", M_SEO, r"sitemap\.xml",
        lulus_teks="sitemap.xml tidak memuat URL sensitif."),
    Tes("se-dork", "mesin-pencari", "Indeks Google (verifikasi manual)", M_DORK, r"Google Dork",
        lulus_teks="Tidak ada query yang perlu diverifikasi."),
]

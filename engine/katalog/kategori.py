"""11 kategori hasil scan beserta penjelasannya untuk pengguna awam."""

KATEGORI_LAINNYA = "lainnya"

# (id, nama, penjelasan singkat untuk pengguna awam)
KATEGORI = [
    ("enkripsi", "Koneksi Aman & Sertifikat (TLS)",
     "Apakah jalur antara pengunjung dan server terlindungi: HTTPS, sertifikat, versi protokol, dan cipher."),
    ("header", "Header Perlindungan Browser",
     "Instruksi dari server yang membuat browser menolak serangan umum seperti XSS, clickjacking, dan pembajakan MIME."),
    ("cookie", "Keamanan Cookie & Sesi",
     "Atribut cookie yang menjaga sesi login tidak dicuri atau dibawa lintas situs."),
    ("konten-eksternal", "Sumber Pihak Ketiga & Proteksi Bot",
     "Skrip, stylesheet, dan iframe dari luar yang dimuat halaman, serta lapisan WAF/CDN di depan situs."),
    ("perangkat-lunak", "Jejak Perangkat Lunak & Pustaka Rentan",
     "Versi server, CMS, dan pustaka yang terlihat dari luar, termasuk yang sudah usang atau tercatat rentan."),
    ("file-direktori", "Berkas Sensitif & Folder Terbuka",
     "File yang seharusnya privat (.env, .git, backup) dan folder yang menampilkan isinya ke publik."),
    ("email", "Anti-Pemalsuan Email (SPF/DKIM/DMARC)",
     "Apakah orang lain bisa mengirim email seolah-olah berasal dari domain Anda."),
    ("dns", "Integritas DNS (DNSSEC & CAA)",
     "Keaslian jawaban DNS, pembatasan penerbit sertifikat, dan jumlah name server."),
    ("kepatuhan", "Indikasi Privasi & Pembayaran (GDPR/PCI DSS)",
     "Pemeriksaan permukaan untuk kebijakan privasi, persetujuan cookie, pelacak, dan data kartu (bukan audit resmi)."),
    ("cloaking", "Konsistensi bagi Mesin Pencari (Cloaking)",
     "Apakah Googlebot dan pengunjung biasa melihat halaman yang sama; selisih besar bisa menandakan situs diretas."),
    ("mesin-pencari", "Paparan di Mesin Pencari",
     "Halaman atau file yang tidak semestinya terindeks, bocor lewat robots.txt, atau tercantum di sitemap."),
    ("error", "Penanganan Error",
     "Apakah permintaan tak wajar membuat server membocorkan stack trace atau pesan database."),
]
NAMA_LAINNYA = "Pemindaian Lanjutan (Tool Eksternal)"
DESKRIPSI_LAINNYA = "Temuan dari tool eksternal seperti nmap, nuclei, wpscan, ZAP, dan sqlmap."

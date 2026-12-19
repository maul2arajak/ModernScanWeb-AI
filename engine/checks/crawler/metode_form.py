"""Menentukan method pengiriman sebuah <form>: GET, POST, atau dikirim lewat JavaScript.

Masalah yang diselesaikan: HTML tanpa atribut method memang berarti GET bagi browser, tetapi framework modern
(Livewire, Alpine, Vue, htmx, Angular) menahan submit bawaan dan mengirim data lewat AJAX POST. Form seperti
<form wire:submit="authenticate"> bukan "login lewat GET".
"""

# Awalan nama atribut yang menandakan form dikirim oleh JavaScript. Pencocokan memakai awalan karena
# modifier sering menempel: wire:submit.prevent, @submit.prevent, x-on:submit.prevent.
ATRIBUT_SUBMIT_JS = (
    "wire:submit",     # Laravel Livewire
    "x-on:submit",     # Alpine.js
    "@submit",         # Alpine.js / Vue
    "v-on:submit",     # Vue
    "onsubmit",        # JavaScript bawaan
    "hx-post", "hx-put", "hx-patch",  # htmx (selalu bukan GET)
    "(ngsubmit)", "ng-submit",        # Angular
)

METODE_HTML = ("get", "post")


def atribut_submit_js(form):
    """Nama atribut submit-JavaScript pada form (huruf kecil), atau None bila tidak ada."""
    for nama in form.attrs:
        if nama.lower().startswith(ATRIBUT_SUBMIT_JS):
            return nama.lower()
    return None


def metode_form(form):
    """Kembalikan (metode, jelas, atribut_js).

    metode     "GET" atau "POST".
    jelas      True bila metode datang dari atribut method yang tertulis atau dari default HTML (tanpa JavaScript).
               False bila form tanpa atribut method tetapi dikirim JavaScript: metode hanyalah dugaan (POST).
    atribut_js nama atribut submit-JavaScript bila ada (untuk pesan temuan), selain itu None.

    Atribut method yang tertulis selalu dihormati, termasuk method="get": itu pilihan eksplisit developer.
    """
    tertulis = (form.get("method") or "").strip().lower()
    atribut_js = atribut_submit_js(form)
    if tertulis in METODE_HTML:
        return tertulis.upper(), True, atribut_js
    if tertulis:  # nilai tak dikenal (mis. dialog): browser memperlakukannya sebagai GET, kita anggap tidak jelas
        return "GET", False, atribut_js
    if atribut_js:
        return "POST", False, atribut_js
    return "GET", True, None  # default HTML


def method_spoof(form):
    """Method sebenarnya bila form memakai method spoofing (Laravel `@method('DELETE')`, Rails/Symfony `_method`).

    Browser hanya bisa GET/POST, jadi framework mengirim POST dengan input tersembunyi `_method`. Mengembalikan
    "PUT"/"PATCH"/"DELETE" (huruf besar) atau None. Dipakai agar form hapus/ubah tidak dibaca sebagai POST biasa.
    """
    inp = form.find("input", attrs={"name": "_method"})
    nilai = ((inp.get("value") if inp else "") or "").strip().upper()
    return nilai if nilai in ("PUT", "PATCH", "DELETE") else None


def butuh_csrf_field(form):
    """True bila form adalah POST HTML biasa yang seharusnya membawa field token CSRF tersembunyi.

    Form yang dikirim JavaScript (Livewire/Alpine/Vue/htmx) tidak dihitung: token CSRF-nya dikirim lewat header
    (X-CSRF-TOKEN / X-XSRF-TOKEN), bukan field form, sehingga memeriksa field akan menghasilkan false positive.
    """
    metode, jelas, _ = metode_form(form)
    return metode == "POST" and jelas and bool((form.get("method") or "").strip())


def cari_form_password(soup):
    """Form pertama yang berisi input password (form login/registrasi), atau None."""
    for form in soup.find_all("form"):
        if form.find("input", {"type": "password"}):
            return form
    return None

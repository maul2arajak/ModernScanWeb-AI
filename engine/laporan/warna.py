"""Kode warna ANSI untuk output terminal. Panggil `Color.disable()` agar output polos (mis. saat dialihkan ke file)."""


class Color:
    CYAN = "\033[96m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    MAGENTA = "\033[95m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"

    @classmethod
    def disable(cls):
        for attr in ("CYAN", "GREEN", "YELLOW", "RED", "MAGENTA", "BOLD", "DIM", "RESET"):
            setattr(cls, attr, "")

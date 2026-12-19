"""Menjalankan engine (`modernscan.py`) sebagai proses anak tanpa shell, dengan batas waktu dan pembersihan proses."""

import asyncio
import os
import signal
import subprocess
import sys
from dataclasses import dataclass

from app.config import BASE_DIR, SCAN_TIMEOUT_SECONDS

BATAS_MODE_TELITI = 7200  # mode teliti memang lama
TOOL_TIMEOUT_TELITI = "1200"


@dataclass
class HasilProses:
    status: str            # completed | failed | timeout
    return_code: int | None
    stdout: str
    stderr: str


def batas_waktu(mode: str) -> tuple[int, str]:
    """(batas detik seluruh scan, --tool-timeout per tool). Mode teliti jauh lebih longgar daripada mode lain."""
    if mode == "teliti":
        return max(SCAN_TIMEOUT_SECONDS, BATAS_MODE_TELITI), TOOL_TIMEOUT_TELITI
    return SCAN_TIMEOUT_SECONDS, str(max(45, min(120, SCAN_TIMEOUT_SECONDS // 3)))


def susun_perintah(
    target,
    mode,
    builtin_only,
    authorized,
    no_dns,
    tool_timeout,
    folder_laporan,
    cookie=None,
    custom_headers=None,
) -> list[str]:
    """Daftar argumen untuk subprocess (bukan string shell, sehingga tidak ada celah command injection)."""
    cmd = [sys.executable, str(BASE_DIR / "modernscan.py"), target, "-m", mode, "-f", "all",
           "--tool-timeout", tool_timeout, "-o", str(folder_laporan)]
    for aktif, bendera in ((builtin_only, "--builtin-only"), (authorized, "--authorized"), (no_dns, "--no-dns")):
        if aktif:
            cmd.append(bendera)
    if cookie:
        cmd.extend(["--cookie", cookie])
    for hdr in (custom_headers or []):
        cmd.extend(["--header", hdr])
    return cmd


async def matikan_pohon_proses(process) -> None:
    """Matikan engine beserta tool anaknya (nmap, sqlmap, dll)."""
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)], capture_output=True, check=False)
        else:
            os.killpg(process.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        pass
    try:
        await process.wait()
    except Exception:
        pass


async def jalankan_engine(cmd: list[str], batas_scan: int) -> HasilProses:
    """Jalankan engine sampai selesai atau habis waktu. Pembatalan (CancelledError) mematikan proses lalu diteruskan."""
    process = None
    try:
        process = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            cwd=str(BASE_DIR), start_new_session=os.name != "nt")
        stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=batas_scan)
        teks_err = stderr.decode("utf-8", errors="replace")
        if process.returncode == 2:
            teks_err = ("Target tidak terjangkau, jadi tidak diberi skor. "
                        "Periksa alamat, koneksi, atau firewall.\n" + teks_err).strip()
        return HasilProses("completed" if process.returncode == 0 else "failed", process.returncode,
                           stdout.decode("utf-8", errors="replace"), teks_err)
    except asyncio.TimeoutError:
        await matikan_pohon_proses(process)
        return HasilProses("timeout", None, "", f"Pemindaian melebihi batas waktu {batas_scan} detik.")
    except asyncio.CancelledError:
        if process is not None:
            await matikan_pohon_proses(process)
        raise
    except Exception as exc:
        return HasilProses("failed", None, "", str(exc))

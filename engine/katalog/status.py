"""Status tampilan tiap tes dan pemetaannya dari severity engine."""

# Status tampilan. Pemetaan dari severity engine:
KRITIS, PERINGATAN, INFORMASI, LULUS, DILEWATI = "kritis", "peringatan", "informasi", "lulus", "dilewati"
SEVERITY_KE_STATUS = {
    "CRITICAL": KRITIS, "HIGH": KRITIS, "MEDIUM": PERINGATAN, "LOW": PERINGATAN, "INFO": INFORMASI,
}
STATUS_LIST = (KRITIS, PERINGATAN, INFORMASI, LULUS, DILEWATI)

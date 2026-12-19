"""Koneksi database. Default SQLite, file ada di folder database/."""

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import declarative_base, sessionmaker

from app.config import DATABASE_URL

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(DATABASE_URL, connect_args=connect_args, future=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)
Base = declarative_base()


def init_db() -> None:
    """Buat tabel kalau belum ada."""
    from app import models  # noqa: F401
    Base.metadata.create_all(bind=engine)
    _migrate()


def _migrate() -> None:
    """Tambah kolom baru pada database versi lama tanpa menghapus riwayat."""
    insp = inspect(engine)
    job_cols = {c["name"] for c in insp.get_columns("scan_jobs")}
    if "incomplete_modules" not in job_cols:
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE scan_jobs ADD COLUMN incomplete_modules TEXT DEFAULT ''"))

    finding_cols = {c["name"] for c in insp.get_columns("scan_findings")}
    with engine.begin() as conn:
        if "triage_status" not in finding_cols:
            conn.execute(text("ALTER TABLE scan_findings ADD COLUMN triage_status VARCHAR(24) NOT NULL DEFAULT 'open'"))
        if "triage_note" not in finding_cols:
            conn.execute(text("ALTER TABLE scan_findings ADD COLUMN triage_note TEXT"))


def get_db():
    """Satu sesi database per request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

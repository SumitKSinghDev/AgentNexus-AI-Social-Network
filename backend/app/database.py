"""SQLAlchemy database engine, session management, and lightweight column migrations."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import settings


def _ensure_sqlite_dir(url: str) -> None:
    if url.startswith("sqlite:///") and ":memory:" not in url:
        db_path = url.replace("sqlite:///", "", 1)
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)


class Base(DeclarativeBase):
    pass


_ensure_sqlite_dir(settings.database_url)

connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine = create_engine(
    settings.database_url,
    connect_args=connect_args,
    future=True,
    pool_pre_ping=True,
)


@event.listens_for(engine, "connect")
def _set_sqlite_pragma(dbapi_connection, _connection_record) -> None:  # type: ignore[no-untyped-def]
    if settings.database_url.startswith("sqlite"):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.close()


SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False, class_=Session)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _ensure_new_columns() -> None:
    """Safely add newly introduced columns on pre-existing SQLite databases."""
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())
    additions: list[tuple[str, str, str]] = [
        ("contributions", "signed_envelope", "JSON NOT NULL DEFAULT '{}'"),
        ("contributions", "signature_timestamp", "VARCHAR(64)"),
        ("contributions", "action_context", "VARCHAR(64) NOT NULL DEFAULT 'contribution'"),
        ("contributions", "signing_key_fingerprint", "VARCHAR(64) NOT NULL DEFAULT ''"),
        ("reputation_events", "is_simulated_attack", "BOOLEAN NOT NULL DEFAULT 0"),
        ("trust_debt_events", "is_simulated_attack", "BOOLEAN NOT NULL DEFAULT 0"),
        ("security_incidents", "is_simulated_attack", "BOOLEAN NOT NULL DEFAULT 0"),
        ("tasks", "ai_provenance", "JSON NOT NULL DEFAULT '{}'"),
        ("tasks", "paused_after_stage", "VARCHAR(64)"),
        ("verification_results", "verification_tier", "VARCHAR(32) NOT NULL DEFAULT 'primary'"),
    ]
    with engine.begin() as conn:
        for table, col, ddl in additions:
            if table not in existing_tables:
                continue
            cols = {c["name"] for c in inspector.get_columns(table)}
            if col not in cols:
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}"))


def init_db() -> None:
    from app import models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    _ensure_new_columns()

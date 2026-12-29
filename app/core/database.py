"""SQLModel database engine, session helpers, and SQLite WAL tuning."""

from __future__ import annotations

from collections.abc import Generator
from typing import Any

from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlmodel import Session, SQLModel, create_engine

from app.core.config import settings

_engine: Engine | None = None


def _build_engine(url: str | None = None) -> Engine:
    db_url = url or settings.database_url
    connect_args: dict[str, Any] = {}
    if db_url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
        connect_args["timeout"] = 30

    engine = create_engine(
        db_url,
        echo=False,
        pool_pre_ping=not db_url.startswith("sqlite"),
        connect_args=connect_args,
    )

    if db_url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=30000")
            cursor.close()

    return engine


def get_engine() -> Engine:
    global _engine
    if _engine is None:
        _engine = _build_engine()
    return _engine


def reset_engine(url: str | None = None) -> Engine:
    """Replace the global engine (primarily for isolated tests)."""
    global _engine
    if _engine is not None:
        _engine.dispose()
    _engine = _build_engine(url)
    return _engine


def create_db_and_tables() -> None:
    # Ensure all models are imported before metadata creation
    import app.db.models  # noqa: F401
    SQLModel.metadata.create_all(get_engine())


def get_session() -> Generator[Session, None, None]:
    with Session(get_engine()) as session:
        yield session

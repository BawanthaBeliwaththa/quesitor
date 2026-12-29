"""Lightweight SQLite persistence for osint-workbench sessions (stdlib sqlite3)."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.config import get_data_dir


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_db_path(data_dir: Path | None = None) -> Path:
    base = data_dir or get_data_dir()
    base.mkdir(parents=True, exist_ok=True)
    return base / "osint_workbench.db"


def _connect(data_dir: Path | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(str(get_db_path(data_dir)), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db(data_dir: Path | None = None) -> None:
    with _connect(data_dir) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                kind TEXT NOT NULL,
                media_path TEXT NOT NULL,
                source_type TEXT NOT NULL DEFAULT 'upload',
                source_url TEXT,
                frames_json TEXT NOT NULL DEFAULT '[]',
                audio_path TEXT,
                spectrogram_b64 TEXT,
                extractors_json TEXT NOT NULL DEFAULT '{}',
                candidates_json TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'pending',
                error TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


def create_session_record(
    session_id: str,
    filename: str,
    kind: str,
    media_path: str,
    source_type: str = "upload",
    source_url: str | None = None,
    data_dir: Path | None = None,
) -> dict[str, Any]:
    now = _utcnow()
    with _connect(data_dir) as conn:
        conn.execute(
            """
            INSERT INTO sessions (id, filename, kind, media_path, source_type, source_url, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, 'ingested', ?, ?)
            """,
            (session_id, filename, kind, media_path, source_type, source_url, now, now),
        )
        conn.commit()
    return get_session_record(session_id, data_dir) or {}


def update_session_analysis(
    session_id: str,
    *,
    frames: list[str] | None = None,
    audio_path: str | None = None,
    spectrogram_b64: str | None = None,
    extractors: dict[str, Any] | None = None,
    candidates: list[dict[str, Any]] | None = None,
    status: str = "completed",
    error: str | None = None,
    data_dir: Path | None = None,
) -> dict[str, Any] | None:
    now = _utcnow()
    with _connect(data_dir) as conn:
        conn.execute(
            """
            UPDATE sessions
            SET frames_json = ?,
                audio_path = ?,
                spectrogram_b64 = ?,
                extractors_json = ?,
                candidates_json = ?,
                status = ?,
                error = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                json.dumps(frames or []),
                audio_path,
                spectrogram_b64,
                json.dumps(extractors or {}),
                json.dumps(candidates or []),
                status,
                error,
                now,
                session_id,
            ),
        )
        conn.commit()
    return get_session_record(session_id, data_dir)


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "session_id": row["id"],
        "id": row["id"],
        "filename": row["filename"],
        "kind": row["kind"],
        "media_path": row["media_path"],
        "source_type": row["source_type"],
        "source_url": row["source_url"],
        "frames": json.loads(row["frames_json"] or "[]"),
        "audio_path": row["audio_path"],
        "spectrogram_b64": row["spectrogram_b64"],
        "extractors": json.loads(row["extractors_json"] or "{}"),
        "candidates": json.loads(row["candidates_json"] or "[]"),
        "status": row["status"],
        "error": row["error"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def get_session_record(session_id: str, data_dir: Path | None = None) -> dict[str, Any] | None:
    with _connect(data_dir) as conn:
        row = conn.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()
        return _row_to_dict(row) if row else None


def list_session_records(limit: int = 100, data_dir: Path | None = None) -> list[dict[str, Any]]:
    with _connect(data_dir) as conn:
        rows = conn.execute(
            "SELECT * FROM sessions ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [_row_to_dict(r) for r in rows]


def delete_session_record(session_id: str, data_dir: Path | None = None) -> bool:
    with _connect(data_dir) as conn:
        cur = conn.execute("DELETE FROM sessions WHERE id = ?", (session_id,))
        conn.commit()
        return cur.rowcount > 0

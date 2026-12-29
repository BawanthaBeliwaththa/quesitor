"""SQLite persistence for multi-source OSINT research runs."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.config import get_data_dir
from app.database import get_db_path


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _connect(data_dir: Path | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(str(get_db_path(data_dir)), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_research_db(data_dir: Path | None = None) -> None:
    with _connect(data_dir or get_data_dir()) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS research_runs (
                id TEXT PRIMARY KEY,
                query TEXT NOT NULL,
                kind TEXT NOT NULL,
                network_used INTEGER NOT NULL DEFAULT 0,
                sources_json TEXT NOT NULL DEFAULT '[]',
                results_json TEXT NOT NULL DEFAULT '{}',
                summary_json TEXT NOT NULL DEFAULT '{}',
                notes TEXT NOT NULL DEFAULT '',
                tags_json TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL
            )
            """
        )
        # Lightweight forward migration for existing DBs
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(research_runs)").fetchall()}
        if "notes" not in cols:
            conn.execute("ALTER TABLE research_runs ADD COLUMN notes TEXT NOT NULL DEFAULT ''")
        if "tags_json" not in cols:
            conn.execute("ALTER TABLE research_runs ADD COLUMN tags_json TEXT NOT NULL DEFAULT '[]'")
        conn.commit()


def save_research_run(
    run_id: str,
    query: str,
    kind: str,
    network_used: bool,
    sources: list[str],
    results: dict[str, Any],
    summary: dict[str, Any],
    data_dir: Path | None = None,
) -> dict[str, Any]:
    now = _utcnow()
    init_research_db(data_dir)
    with _connect(data_dir or get_data_dir()) as conn:
        conn.execute(
            """
            INSERT INTO research_runs (id, query, kind, network_used, sources_json, results_json, summary_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                query,
                kind,
                1 if network_used else 0,
                json.dumps(sources),
                json.dumps(results),
                json.dumps(summary),
                now,
            ),
        )
        conn.commit()
    return get_research_run(run_id, data_dir) or {}


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    keys = row.keys()
    return {
        "run_id": row["id"],
        "query": row["query"],
        "kind": row["kind"],
        "network_used": bool(row["network_used"]),
        "sources": json.loads(row["sources_json"] or "[]"),
        "results": json.loads(row["results_json"] or "{}"),
        "summary": json.loads(row["summary_json"] or "{}"),
        "notes": row["notes"] if "notes" in keys else "",
        "tags": json.loads(row["tags_json"] or "[]") if "tags_json" in keys else [],
        "created_at": row["created_at"],
    }


def update_research_run_meta(
    run_id: str,
    notes: str | None = None,
    tags: list[str] | None = None,
    data_dir: Path | None = None,
) -> dict[str, Any] | None:
    existing = get_research_run(run_id, data_dir)
    if not existing:
        return None
    new_notes = existing["notes"] if notes is None else notes
    new_tags = existing["tags"] if tags is None else [t.strip() for t in tags if t.strip()]
    with _connect(data_dir or get_data_dir()) as conn:
        conn.execute(
            "UPDATE research_runs SET notes = ?, tags_json = ? WHERE id = ?",
            (new_notes, json.dumps(new_tags), run_id),
        )
        conn.commit()
    return get_research_run(run_id, data_dir)


def get_research_run(run_id: str, data_dir: Path | None = None) -> dict[str, Any] | None:
    init_research_db(data_dir)
    with _connect(data_dir or get_data_dir()) as conn:
        row = conn.execute("SELECT * FROM research_runs WHERE id = ?", (run_id,)).fetchone()
        return _row_to_dict(row) if row else None


def list_research_runs(limit: int = 50, data_dir: Path | None = None) -> list[dict[str, Any]]:
    init_research_db(data_dir)
    with _connect(data_dir or get_data_dir()) as conn:
        rows = conn.execute(
            "SELECT * FROM research_runs ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [
            {
                "run_id": r["id"],
                "query": r["query"],
                "kind": r["kind"],
                "network_used": bool(r["network_used"]),
                "sources": json.loads(r["sources_json"] or "[]"),
                "summary": json.loads(r["summary_json"] or "{}"),
                "tags": json.loads(r["tags_json"] or "[]") if "tags_json" in r.keys() else [],
                "created_at": r["created_at"],
            }
            for r in rows
        ]


def delete_research_run(run_id: str, data_dir: Path | None = None) -> bool:
    init_research_db(data_dir)
    with _connect(data_dir or get_data_dir()) as conn:
        cur = conn.execute("DELETE FROM research_runs WHERE id = ?", (run_id,))
        conn.commit()
        return cur.rowcount > 0

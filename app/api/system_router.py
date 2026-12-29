"""System health, readiness, live SSE events, and configuration status endpoints."""

from __future__ import annotations

import asyncio
import os
import queue
from pathlib import Path
from typing import Any

import requests
from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from app.core.config import BASE_DIR, settings
from app.services import events
from app.services.intelligence_service import get_overview
from app.services.linkedin_worker import worker_state
from app.shared.schemas import HealthResponse

router = APIRouter(tags=["System"])

_ALLOWED_ENV_KEYS = {
    "FB_PAGE_ID",
    "FB_PAGE_ACCESS_TOKEN",
    "FB_GRAPH_API_VERSION",
    "FB_VERIFY_TOKEN",
    "FB_APP_SECRET",
    "LINKEDIN_LI_AT",
    "LINKEDIN_HEADLESS",
    "SCRAPER_REST_SECONDS",
    "ANALYZER_BACKEND",
    "ANALYZER_DEFAULT_PRESET",
    "COMMENT_ANALYZER_MODEL",
    "COMMENT_ANALYZER_BASE_URL",
    "OPENAI_API_KEY",
    "OPENAI_MODEL",
    "GEMINI_API_KEY",
    "GEMINI_MODEL",
    "SEARXNG_URL",
    "BRAVE_SEARCH_API_KEY",
    "GOOGLE_CSE_API_KEY",
    "GOOGLE_CSE_CX",
    "GITHUB_TOKEN",
    "GITLAB_TOKEN",
    "SEMANTIC_SCHOLAR_API_KEY",
    "THESPORTSDB_API_KEY",
}


class EnvConfigUpdateReq(BaseModel):
    updates: dict[str, str]


def _write_env_updates(env_path: Path, updates: dict[str, str]) -> list[str]:
    existing_lines = env_path.read_text(encoding="utf-8").splitlines() if env_path.exists() else []
    applied: dict[str, str] = {}
    for k, v in updates.items():
        key = k.strip().upper()
        if key not in _ALLOWED_ENV_KEYS:
            raise HTTPException(status_code=400, detail=f"Key '{key}' is not configurable via UI.")
        clean_v = str(v).replace("\r", "").replace("\n", "").strip()
        applied[key] = clean_v

    written_keys: set[str] = set()
    new_lines: list[str] = []
    for line in existing_lines:
        if "=" in line and not line.lstrip().startswith("#"):
            k = line.split("=", 1)[0].strip().upper()
            if k in applied:
                new_lines.append(f"{k}={applied[k]}")
                written_keys.add(k)
                continue
        new_lines.append(line)
    for k, v in applied.items():
        if k not in written_keys:
            new_lines.append(f"{k}={v}")

    env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")

    # Apply immediately to runtime settings & os.environ
    for k, v in applied.items():
        os.environ[k] = v
        if k == "LINKEDIN_HEADLESS":
            settings.LINKEDIN_HEADLESS = v.lower() in ("1", "true", "yes", "on")
        elif k == "SCRAPER_REST_SECONDS":
            try:
                settings.SCRAPER_REST_SECONDS = int(v)
            except ValueError:
                pass
        elif hasattr(settings, k):
            setattr(settings, k, v)
    return sorted(applied.keys())


@router.post("/api/v1/config/env", summary="Save allow-listed connector credentials to .env and apply live")
def update_env_config(body: EnvConfigUpdateReq) -> dict[str, Any]:
    if not body.updates:
        raise HTTPException(status_code=400, detail="No updates provided.")
    keys = _write_env_updates(BASE_DIR / ".env", body.updates)
    return {"success": True, "updated_keys": keys, "fb_configured": settings.fb_configured}


@router.get("/api/v1/analyzer/health", summary="Check local Ollama / TypeSafe / OpenAI analyzer readiness")
def analyzer_health() -> dict[str, Any]:
    def _has_mod(m: str) -> bool:
        try:
            __import__(m)
            return True
        except Exception:
            return False

    ollama_ok = False
    ollama_models: list[str] = []
    try:
        resp = requests.get(f"{settings.COMMENT_ANALYZER_BASE_URL.rstrip('/')}/api/tags", timeout=3)
        if resp.ok:
            ollama_ok = True
            ollama_models = [m.get("name", "") for m in resp.json().get("models", []) if m.get("name")]
    except Exception:
        ollama_ok = False

    return {
        "configured_backend": settings.ANALYZER_BACKEND,
        "heuristic_ready": True,
        "local_ai_synthesizer_ready": True,
        "typesafe_sdk_installed": _has_mod("typesafe_sdk"),
        "ollama_reachable": ollama_ok,
        "ollama_base_url": settings.COMMENT_ANALYZER_BASE_URL,
        "ollama_models": ollama_models,
        "gemini_configured": bool(settings.GEMINI_API_KEY),
        "searxng_configured": bool(settings.SEARXNG_URL),
        "brave_configured": bool(settings.BRAVE_SEARCH_API_KEY),
        "openai_configured": bool(settings.OPENAI_API_KEY),
    }


@router.get("/health", response_model=HealthResponse, summary="Service health check")
def health() -> HealthResponse:
    ws = worker_state()
    return HealthResponse(
        status="ok",
        app=settings.APP_NAME,
        version=settings.APP_VERSION,
        database="sqlite" if settings.database_url.startswith("sqlite") else "postgresql",
        fb_configured=settings.fb_configured,
        scraper_initialized=ws["scraper_initialized"],
        scraper_authenticated=ws["scraper_authenticated"],
        analyzer_backend=settings.ANALYZER_BACKEND,
    )


@router.get("/ready", summary="Readiness probe")
def ready() -> dict[str, Any]:
    return {
        "ready": True,
        "fb_configured": settings.fb_configured,
        "openai_configured": bool(settings.OPENAI_API_KEY),
        "analyzer_backend": settings.ANALYZER_BACKEND,
        "default_preset": settings.ANALYZER_DEFAULT_PRESET,
    }


@router.get("/api/v1/overview", summary="Unified cross-platform dashboard overview")
def overview() -> dict[str, Any]:
    return get_overview()


@router.get("/api/v1/config/status", summary="Non-secret runtime integration status")
def config_status() -> dict[str, Any]:
    ws = worker_state()
    return {
        "app_name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "database_type": "SQLite" if settings.database_url.startswith("sqlite") else "PostgreSQL",
        "linkedin": {
            "credentials_env_set": bool(settings.LINKEDIN_EMAIL and settings.LINKEDIN_PASSWORD),
            "cookie_env_set": bool(settings.LINKEDIN_LI_AT),
            "headless": settings.LINKEDIN_HEADLESS,
            "extended_sections": settings.SCRAPER_EXTENDED_SECTIONS,
            "rest_seconds": settings.SCRAPER_REST_SECONDS,
            **ws,
        },
        "facebook": {
            "configured": settings.fb_configured,
            "graph_version": settings.FB_GRAPH_API_VERSION,
            "webhook_verify_configured": bool(settings.FB_VERIFY_TOKEN),
            "webhook_secret_configured": bool(settings.FB_APP_SECRET),
            "hash_author_ids": settings.FB_HASH_AUTHOR_IDS,
        },
        "analyzer": {
            "backend": settings.ANALYZER_BACKEND,
            "default_preset": settings.ANALYZER_DEFAULT_PRESET,
            "ollama_model": settings.COMMENT_ANALYZER_MODEL,
            "ollama_base_url": settings.COMMENT_ANALYZER_BASE_URL,
            "openai_configured": bool(settings.OPENAI_API_KEY),
        },
    }


@router.get("/api/v1/events", summary="Server-Sent Events live stream")
async def sse_events() -> StreamingResponse:
    q = events.subscribe()

    async def gen():
        try:
            yield "event: connected\ndata: {\"status\":\"connected\"}\n\n"
            while True:
                try:
                    msg = q.get_nowait()
                    yield f"data: {msg}\n\n"
                except queue.Empty:
                    yield ": heartbeat\n\n"
                    await asyncio.sleep(2.0)
        finally:
            events.unsubscribe(q)

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )

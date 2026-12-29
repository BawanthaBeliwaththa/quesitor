"""Single serialized background Task Bucket worker for LinkedIn scraping."""

from __future__ import annotations

import asyncio
import random
from datetime import datetime, timezone
from typing import Any

from sqlmodel import Session, select

from app.core.async_bridge import run_scraper_coro
from app.core.database import get_engine
from app.db.models import ScrapeTask
from app.libs.linkedin.core import LinkedInScraper
from app.services import events
from app.services.linkedin_service import (
    get_bucket_config,
    save_profile_to_db,
    task_to_dict,
    update_job,
)

_scraper_instance: LinkedInScraper | None = None
_worker_running = False
_worker_paused = False
_worker_task: asyncio.Task[None] | None = None


def get_scraper() -> LinkedInScraper | None:
    return _scraper_instance


def set_scraper(scraper: LinkedInScraper | None) -> None:
    global _scraper_instance
    _scraper_instance = scraper


def worker_state() -> dict[str, Any]:
    return {
        "worker_running": _worker_running,
        "worker_paused": _worker_paused,
        "scraper_initialized": _scraper_instance is not None,
        "scraper_authenticated": bool(_scraper_instance and _scraper_instance.is_authenticated),
    }


def pause_worker() -> None:
    global _worker_paused
    _worker_paused = True
    events.broadcast("bucket_paused", {})


def resume_worker() -> None:
    global _worker_paused
    _worker_paused = False
    events.broadcast("bucket_resumed", {})
    ensure_worker_running()


def _pop_next_pending() -> ScrapeTask | None:
    with Session(get_engine()) as session:
        task = session.exec(
            select(ScrapeTask)
            .where(ScrapeTask.status == "pending")
            .order_by(ScrapeTask.added_at.asc())
        ).first()
        if not task:
            return None
        task.status = "in_progress"
        task.started_at = datetime.now(timezone.utc)
        session.commit()
        session.refresh(task)
        return task


def _finalize_task(
    task_id: str,
    status: str,
    profiles_found: int = 0,
    result_name: str = "",
    result_url: str = "",
    error: str | None = None,
) -> None:
    bulk_code: str | None = None
    with Session(get_engine()) as session:
        task = session.get(ScrapeTask, task_id)
        if not task:
            return
        task.status = status
        task.profiles_found = profiles_found
        task.result_name = result_name
        task.result_url = result_url
        task.error = error
        task.completed_at = datetime.now(timezone.utc)
        bulk_code = task.bulk_return_code
        payload = task_to_dict(task)
        session.commit()
    events.broadcast("bucket_task_updated", {"task": payload})
    if bulk_code:
        _check_bulk_job(bulk_code)


def _check_bulk_job(bulk_return_code: str) -> None:
    with Session(get_engine()) as session:
        related = session.exec(select(ScrapeTask).where(ScrapeTask.bulk_return_code == bulk_return_code)).all()
        if not related or any(t.status in ("pending", "in_progress") for t in related):
            return
        any_ok = any(t.status == "completed" for t in related)
        failed_msgs = [t.error for t in related if t.error]
    update_job(
        bulk_return_code,
        status="completed" if any_ok else "failed",
        error="; ".join(failed_msgs) if (not any_ok and failed_msgs) else None,
    )


async def _process_one(task: ScrapeTask) -> None:
    scraper = _scraper_instance
    if not scraper or not scraper.is_authenticated:
        _finalize_task(task.id, "failed", error="LinkedIn scraper is not initialized or authenticated.")
        return

    try:
        scraped_profiles: list[dict[str, Any]] = []
        if task.task_type == "url" or task.query.startswith("http"):
            prof = await run_scraper_coro(scraper.extract_profile(task.query), locked=True)
            if prof and "error" not in prof:
                save_profile_to_db(prof, source_name_query=task.lookup_name)
                scraped_profiles.append(prof)
            else:
                raise RuntimeError((prof or {}).get("error", "Profile extraction failed"))
        else:
            params = task.search_params_json or {}
            first = params.get("first_name") or task.query
            last = params.get("last_name") or ""
            company = params.get("company") or ""
            max_results = int(params.get("max_results") or 5)
            matches = await run_scraper_coro(
                scraper.search_people(first, last, company, max_results), locked=True
            )
            for m in matches or []:
                purl = m.get("profile_url")
                if not purl:
                    continue
                prof = await run_scraper_coro(scraper.extract_profile(purl), locked=True)
                if prof and "error" not in prof:
                    save_profile_to_db(prof, source_name_query=task.lookup_name)
                    scraped_profiles.append(prof)

        first_p = scraped_profiles[0] if scraped_profiles else {}
        _finalize_task(
            task.id,
            "completed",
            profiles_found=len(scraped_profiles),
            result_name=first_p.get("name", ""),
            result_url=first_p.get("profile_url", ""),
        )
        if not task.bulk_return_code:
            update_job(task.id, "completed", results=scraped_profiles)
    except Exception as exc:
        _finalize_task(task.id, "failed", error=str(exc))
        if not task.bulk_return_code:
            update_job(task.id, "failed", error=str(exc))


async def _worker_loop() -> None:
    global _worker_running
    _worker_running = True
    try:
        while True:
            if _worker_paused or not _scraper_instance or not _scraper_instance.is_authenticated:
                await asyncio.sleep(2.0)
                continue
            task = _pop_next_pending()
            if not task:
                await asyncio.sleep(2.0)
                continue
            events.broadcast("bucket_task_started", {"task": task_to_dict(task)})
            await _process_one(task)
            cfg = get_bucket_config()
            base_rest = float(cfg.get("rest_seconds", 30))
            if base_rest > 0:
                await asyncio.sleep(base_rest + random.uniform(0, min(5.0, base_rest * 0.2)))
    except asyncio.CancelledError:
        pass
    finally:
        _worker_running = False


def ensure_worker_running() -> None:
    global _worker_task
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    if _worker_task is None or _worker_task.done():
        _worker_task = loop.create_task(_worker_loop())


async def shutdown_worker() -> None:
    global _worker_task, _scraper_instance
    if _worker_task and not _worker_task.done():
        _worker_task.cancel()
        try:
            await _worker_task
        except asyncio.CancelledError:
            pass
    _worker_task = None
    if _scraper_instance:
        try:
            await run_scraper_coro(_scraper_instance.close())
        except Exception:
            pass
        _scraper_instance = None

"""LinkedIn / LinkedIn Intelligence routes: Profiles, Ranking, Scraper Control, Task Bucket & Exports."""

from __future__ import annotations

import csv
import io
import uuid
from typing import Any

from fastapi import APIRouter, File, Query, UploadFile
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

from app.core.async_bridge import run_scraper_coro
from app.core.config import settings
from app.core.exceptions import BadRequestException, NotFoundException
from app.libs.linkedin.core import LinkedInScraper
from app.libs.linkedin.ranker import rank_profiles, score_profile
from app.services import events
from app.services.linkedin_service import (
    add_bucket_tasks,
    clear_all_profiles,
    clear_finished_tasks,
    create_job,
    delete_profile_by_id,
    get_bucket_config,
    get_job,
    get_profile_by_id,
    list_bucket_tasks,
    list_profiles,
    profiles_to_csv,
    rank_db_profiles,
    remove_bucket_task,
    save_profile_to_db,
    update_bucket_config,
)
from app.services.linkedin_worker import (
    ensure_worker_running,
    get_scraper,
    pause_worker,
    resume_worker,
    set_scraper,
    worker_state,
)
from app.services.pdf_generator import generate_bulk_linkedin_pdf, generate_linkedin_pdf

router = APIRouter(prefix="/api/v1/linkedin", tags=["LinkedIn / Persona"])
compat_router = APIRouter(tags=["LinkedIn Intelligence Compatibility"])


# ── Request Models ──────────────────────────────────────────────────────────


class InitScraperReq(BaseModel):
    headless: bool | None = None
    session_name: str | None = None


class LoginReq(BaseModel):
    email: str = ""
    password: str = ""
    li_at: str | None = None


class LoginCookieReq(BaseModel):
    li_at: str = Field(min_length=1)


class PinReq(BaseModel):
    pin_code: str = Field(min_length=1)


class SearchReq(BaseModel):
    first_name: str = ""
    last_name: str = ""
    company: str = ""
    max_results: int = Field(default=5, ge=1, le=50)


class BucketAddReq(BaseModel):
    queries: list[str] = Field(min_length=1)
    type: str = "search"


class BucketConfigReq(BaseModel):
    rest_seconds: int = Field(ge=0, le=600)


class RankReq(BaseModel):
    profiles: list[dict[str, Any]] | None = None
    sri_lanka_only: bool = False


class ImportProfilesReq(BaseModel):
    profiles: list[dict[str, Any]] = Field(min_length=1)


# ── Profiles & Analytics ────────────────────────────────────────────────────


@router.get("/profiles", summary="List stored LinkedIn profiles")
def get_profiles(
    q: str = Query("", description="Search by name, headline, location, about, or skill."),
    field_category: str = Query("", description="Filter by detected field category."),
    sri_lanka_only: bool = Query(False),
    limit: int = Query(200, ge=1, le=1000),
) -> dict[str, Any]:
    rows = list_profiles(query=q, field_category=field_category, sri_lanka_only=sri_lanka_only, limit=limit)
    return {"count": len(rows), "items": rows}


@router.get("/profiles/{profile_id}", summary="Get one LinkedIn profile with full analytics")
def get_profile(profile_id: int) -> dict[str, Any]:
    item = get_profile_by_id(profile_id)
    if not item:
        raise NotFoundException(f"Profile {profile_id} not found.")
    return item


@router.post("/profiles/import", summary="Import LinkedIn profile JSON objects directly into DB")
def import_profiles(body: ImportProfilesReq) -> dict[str, Any]:
    saved = 0
    ids: list[int] = []
    for p in body.profiles:
        row = save_profile_to_db(p)
        if row and row.id is not None:
            saved += 1
            ids.append(row.id)
    events.broadcast("linkedin_imported", {"count": saved})
    return {"success": True, "imported": saved, "ids": ids}


@router.post("/profiles/upload-csv", summary="Import real exported LinkedIn profiles from CSV")
async def upload_profiles_csv(file: UploadFile = File(...)) -> dict[str, Any]:
    raw = await file.read()
    if not raw:
        raise BadRequestException("CSV file is empty.")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("latin-1", errors="replace")

    reader = csv.DictReader(io.StringIO(text))
    saved = 0
    for idx, row in enumerate(reader):
        name = (row.get("name") or f"{row.get('first_name', '')} {row.get('last_name', '')}").strip()
        url = (row.get("profile_url") or row.get("url") or f"https://www.linkedin.com/in/imported-{idx}-{uuid.uuid4().hex[:6]}").strip()
        if not name:
            continue
        skills_raw = (row.get("skills") or "").strip()
        skills = [{"skill": s.strip()} for s in skills_raw.split(",") if s.strip()] if skills_raw else []
        prof = {
            "name": name,
            "headline": (row.get("headline") or row.get("position") or "").strip(),
            "location": (row.get("location") or "").strip(),
            "connections": (row.get("connections") or "").strip(),
            "followers": (row.get("followers") or "").strip(),
            "about": (row.get("about") or row.get("summary") or "").strip(),
            "profile_url": url,
            "skills": skills,
        }
        if save_profile_to_db(prof, source_name_query="csv_upload"):
            saved += 1
    events.broadcast("linkedin_imported", {"count": saved})
    return {"success": True, "imported": saved, "filename": file.filename}


@router.delete("/profiles/{profile_id}", summary="Delete one LinkedIn profile")
def delete_profile(profile_id: int) -> dict[str, Any]:
    if not delete_profile_by_id(profile_id):
        raise NotFoundException(f"Profile {profile_id} not found.")
    return {"success": True, "deleted_id": profile_id}


@router.delete("/profiles", summary="Delete all stored LinkedIn profiles")
def wipe_profiles() -> dict[str, Any]:
    removed = clear_all_profiles()
    return {"success": True, "deleted_count": removed}


@router.post("/rank", summary="Score and rank LinkedIn profiles (Global or Sri Lanka only)")
def rank_endpoint(body: RankReq) -> dict[str, Any]:
    if body.profiles is not None:
        ranked = rank_profiles(body.profiles, sri_lanka_only=body.sri_lanka_only)
        total_in = len(body.profiles)
    else:
        ranked = rank_db_profiles(sri_lanka_only=body.sri_lanka_only)
        total_in = len(list_profiles(limit=1000))
    return {
        "success": True,
        "sri_lanka_only": body.sri_lanka_only,
        "total_input": total_in,
        "ranked_count": len(ranked),
        "ranked": ranked,
    }


@router.post("/score", summary="Score a single LinkedIn profile JSON")
def score_one(profile: dict[str, Any]) -> dict[str, Any]:
    return {"success": True, "scoring": score_profile(profile)}


# ── Exports ─────────────────────────────────────────────────────────────────


@router.get("/export/json", summary="Export all LinkedIn profiles as JSON")
def export_json() -> JSONResponse:
    rows = list_profiles(limit=1000)
    return JSONResponse(
        content={"count": len(rows), "profiles": rows},
        headers={"Content-Disposition": "attachment; filename=linkedin_profiles.json"},
    )


@router.get("/export/csv", summary="Export all LinkedIn profiles as CSV")
def export_csv() -> Response:
    csv_text = profiles_to_csv(list_profiles(limit=1000))
    return Response(
        content=csv_text,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=linkedin_profiles.csv"},
    )


@router.get("/profiles/{profile_id}/export/pdf", summary="Download single LinkedIn profile PDF dossier")
def export_profile_pdf(profile_id: int) -> Response:
    item = get_profile_by_id(profile_id)
    if not item:
        raise NotFoundException(f"Profile {profile_id} not found.")
    pdf_bytes = generate_linkedin_pdf(item["profile"], item["analytics"])
    safe_name = (item["name"] or "profile").replace(" ", "_")[:40]
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={safe_name}_linkedin.pdf"},
    )


@router.get("/export/pdf", summary="Download bulk LinkedIn PDF dossier")
def export_bulk_pdf() -> Response:
    rows = list_profiles(limit=50)
    if not rows:
        raise BadRequestException("No LinkedIn profiles available to export.")
    pdf_bytes = generate_bulk_linkedin_pdf([r["profile"] for r in rows])
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=linkedin_bulk_report.pdf"},
    )


# ── Scraper Session Control ─────────────────────────────────────────────────


@router.post("/scraper/init", summary="Initialize Playwright Chromium browser session")
async def init_scraper(body: InitScraperReq | None = None) -> dict[str, Any]:
    existing = get_scraper()
    if existing:
        try:
            await run_scraper_coro(existing.close())
        except Exception:
            pass
        set_scraper(None)

    headless = body.headless if body and body.headless is not None else settings.LINKEDIN_HEADLESS
    session_name = (body.session_name if body and body.session_name else settings.LINKEDIN_SESSION_NAME)
    scraper = LinkedInScraper(headless=headless, session_name=session_name)
    await run_scraper_coro(scraper.initialize(), locked=True)
    set_scraper(scraper)
    ensure_worker_running()
    events.broadcast("scraper_initialized", {"headless": headless, "authenticated": scraper.is_authenticated})
    return {"success": True, "headless": headless, "authenticated": scraper.is_authenticated}


@router.post("/scraper/login", summary="Authenticate LinkedIn session (credentials or env li_at)")
async def login_scraper(body: LoginReq) -> dict[str, Any]:
    scraper = get_scraper()
    if not scraper:
        raise BadRequestException("Scraper not initialized. Call /scraper/init first.")
    ok = await run_scraper_coro(scraper.login(body.email, body.password, body.li_at), locked=True)
    ensure_worker_running()
    return {
        "success": ok,
        "verification_required": scraper.verification_required,
        "message": "Authenticated" if ok else "Login failed or verification required",
    }


@router.post("/scraper/login-cookie", summary="Authenticate LinkedIn using li_at cookie")
async def login_cookie(body: LoginCookieReq) -> dict[str, Any]:
    scraper = get_scraper()
    if not scraper:
        raise BadRequestException("Scraper not initialized. Call /scraper/init first.")
    ok = await run_scraper_coro(scraper.login_with_cookie(body.li_at), locked=True)
    ensure_worker_running()
    return {"success": ok, "authenticated": scraper.is_authenticated}


@router.post("/scraper/submit-pin", summary="Submit LinkedIn 2FA email verification PIN")
async def submit_pin(body: PinReq) -> dict[str, Any]:
    scraper = get_scraper()
    if not scraper:
        raise BadRequestException("Scraper not initialized.")
    ok = await run_scraper_coro(scraper.submit_verification_pin(body.pin_code), locked=True)
    return {"success": ok, "authenticated": scraper.is_authenticated}


@router.post("/scraper/search", summary="Search LinkedIn people live")
async def live_search(body: SearchReq) -> dict[str, Any]:
    scraper = get_scraper()
    if not scraper or not scraper.is_authenticated:
        raise BadRequestException("Scraper not authenticated.")
    if not body.first_name and not body.last_name:
        raise BadRequestException("Provide first_name or last_name.")
    results = await run_scraper_coro(
        scraper.search_people(body.first_name, body.last_name, body.company, body.max_results), locked=True
    )
    return {"success": True, "results": results, "total": len(results)}


@router.get("/scraper/stats", summary="Get scraper status and runtime metrics")
async def scraper_stats() -> dict[str, Any]:
    ws = worker_state()
    scraper = get_scraper()
    stats = await run_scraper_coro(scraper.get_stats()) if scraper else {}
    return {"success": True, **ws, "stats": stats}


@router.post("/scraper/close", summary="Gracefully close browser session")
async def close_scraper() -> dict[str, Any]:
    scraper = get_scraper()
    if scraper:
        await run_scraper_coro(scraper.close(), locked=True)
        set_scraper(None)
    return {"success": True, "message": "Browser closed."}


# ── Task Bucket Queue ───────────────────────────────────────────────────────


@router.get("/bucket/status", summary="Get Task Bucket queue status and tasks")
def bucket_status() -> dict[str, Any]:
    tasks = list_bucket_tasks()
    cfg = get_bucket_config()
    ws = worker_state()
    return {
        "success": True,
        **ws,
        "rest_seconds": cfg.get("rest_seconds", settings.SCRAPER_REST_SECONDS),
        "summary": {
            "pending": sum(1 for t in tasks if t["status"] == "pending"),
            "in_progress": sum(1 for t in tasks if t["status"] == "in_progress"),
            "completed": sum(1 for t in tasks if t["status"] == "completed"),
            "failed": sum(1 for t in tasks if t["status"] == "failed"),
            "total": len(tasks),
        },
        "tasks": tasks,
    }


@router.post("/bucket/add", status_code=201, summary="Enqueue LinkedIn names or profile URLs")
def bucket_add(body: BucketAddReq) -> dict[str, Any]:
    created = add_bucket_tasks(body.queries, task_type=body.type)
    for t in created:
        create_job(t["id"], query=t["query"])
    ensure_worker_running()
    events.broadcast("bucket_added", {"count": len(created)})
    return {"success": True, "added": len(created), "tasks": created}


@router.post("/bucket/add-search", status_code=201, summary="Enqueue structured LinkedIn search")
def bucket_add_search(body: SearchReq) -> dict[str, Any]:
    query = f"{body.first_name} {body.last_name}".strip()
    if not query:
        raise BadRequestException("Provide first_name or last_name.")
    created = add_bucket_tasks(
        [query],
        task_type="search",
        extra_params=body.model_dump(),
    )
    for t in created:
        create_job(t["id"], query=query)
    ensure_worker_running()
    return {"success": True, "task": created[0] if created else None}


@router.post("/bucket/pause", summary="Pause background Task Bucket worker")
def bucket_pause() -> dict[str, Any]:
    pause_worker()
    return {"success": True, "worker_paused": True}


@router.post("/bucket/resume", summary="Resume background Task Bucket worker")
def bucket_resume() -> dict[str, Any]:
    resume_worker()
    return {"success": True, "worker_paused": False}


@router.post("/bucket/config", summary="Update Task Bucket rest interval")
def bucket_cfg(body: BucketConfigReq) -> dict[str, Any]:
    cfg = update_bucket_config(body.rest_seconds)
    return {"success": True, **cfg}


@router.delete("/bucket/{task_id}", summary="Remove a non-running task from queue")
def bucket_remove(task_id: str) -> dict[str, Any]:
    if not remove_bucket_task(task_id):
        raise BadRequestException("Task not found or currently running.")
    return {"success": True, "removed_id": task_id}


@router.post("/bucket/clear", summary="Clear completed and failed tasks")
def bucket_clear() -> dict[str, Any]:
    cleared = clear_finished_tasks()
    return {"success": True, "cleared": cleared}


@router.get("/jobs/{return_code}", summary="Retrieve scrape job status and results")
def get_scrape_job(return_code: str) -> dict[str, Any]:
    job = get_job(return_code)
    if not job:
        raise NotFoundException(f"Job {return_code} not found.")
    return {"success": True, **job}


# ── LinkedIn Intelligence Legacy Compatibility Aliases ─────────────────────────────────


@compat_router.post("/api/rank", summary="[Compat] Rank LinkedIn profiles")
def compat_rank(body: RankReq) -> dict[str, Any]:
    return rank_endpoint(body)


@compat_router.get("/api/bucket/status", summary="[Compat] Task Bucket status")
def compat_bucket_status() -> dict[str, Any]:
    return bucket_status()


@compat_router.post("/api/bucket/add", status_code=201, summary="[Compat] Add Task Bucket items")
def compat_bucket_add(body: BucketAddReq) -> dict[str, Any]:
    return bucket_add(body)


@compat_router.get("/api/client/scrape-status", summary="[Compat] Poll task status")
def compat_scrape_status(task_id: str = Query("")) -> dict[str, Any]:
    if not task_id:
        raise BadRequestException("task_id is required.")
    job = get_job(task_id)
    if job:
        return {"success": True, **job}
    for t in list_bucket_tasks():
        if t["id"] == task_id:
            return {"success": True, **t}
    raise NotFoundException("Task not found.")


@compat_router.post("/api/client/scrape", status_code=202, summary="[Compat] Submit client scrape")
def compat_client_scrape(payload: dict[str, Any]) -> dict[str, Any]:
    name = str(payload.get("name") or payload.get("query") or payload.get("url") or "").strip()
    if not name:
        raise BadRequestException("'name', 'query', or 'url' is required.")
    cached = list_profiles(query=name, limit=20)
    if cached:
        return {"success": True, "cached": True, "profiles": cached, "total": len(cached), "reference_number": f"cached_{name}"}
    created = add_bucket_tasks([name], task_type="url" if name.startswith("http") else "search")
    ref = created[0]["id"] if created else str(uuid.uuid4())
    create_job(ref, query=name)
    ensure_worker_running()
    return {"success": True, "status": "queued", "reference_number": ref}


@compat_router.get("/api/admin/db-profiles", summary="[Compat] List all DB profiles")
def compat_db_profiles() -> dict[str, Any]:
    return get_profiles(q="", field_category="", sri_lanka_only=False, limit=500)

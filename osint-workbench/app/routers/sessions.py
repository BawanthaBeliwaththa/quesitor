"""Session ingest, retrieval, thumbnail serving, and deletion endpoints."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

import requests
from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse

from app.config import get_data_dir, load_config
from app.database import (
    create_session_record,
    delete_session_record,
    get_session_record,
    list_session_records,
    update_session_analysis,
)
from app.guardrails import (
    GuardrailViolation,
    enforce_no_individual_targeting,
    ensure_within_data_dir,
    validate_remote_url,
    validate_safe_filename,
)
from app.media import detect_media_kind
from app.pipeline import run_pipeline

router = APIRouter(prefix="/api", tags=["sessions"])


def _safe_session_dir(session_id: str, data_dir: Path) -> Path:
    safe_id = "".join(ch for ch in session_id if ch.isalnum() or ch in "-_")
    if not safe_id:
        raise HTTPException(status_code=400, detail="Invalid session_id.")
    return ensure_within_data_dir(data_dir / "sessions" / safe_id, data_dir)


@router.post("/session", status_code=201, summary="Ingest media (multipart upload or opt-in URL) and run pipeline")
async def create_session(
    request: Request,
    file: UploadFile | None = File(default=None),
    target_individual: str | None = Form(default=None),
) -> dict[str, Any]:
    cfg = load_config()
    data_dir = get_data_dir(cfg)
    max_bytes = int(cfg.get("max_upload_mb", 200)) * 1024 * 1024
    content_type = (request.headers.get("content-type") or "").lower()

    session_id = uuid.uuid4().hex[:12]
    session_dir = _safe_session_dir(session_id, data_dir)

    try:
        # Branch 1: JSON body {"url": "...", "target_individual": ...}
        if "application/json" in content_type:
            body = await request.json()
            enforce_no_individual_targeting(body.get("target_individual"))
            url = validate_remote_url(str(body.get("url") or ""), cfg)
            filename = validate_safe_filename(url.split("?")[0].rsplit("/", 1)[-1] or "remote_media.bin")
            session_dir.mkdir(parents=True, exist_ok=True)
            media_path = ensure_within_data_dir(session_dir / filename, data_dir)
            with requests.get(url, stream=True, timeout=30) as resp:
                resp.raise_for_status()
                total = 0
                with open(media_path, "wb") as out:
                    for chunk in resp.iter_content(chunk_size=65536):
                        total += len(chunk)
                        if total > max_bytes:
                            raise HTTPException(status_code=413, detail="Remote file exceeds max_upload_mb limit.")
                        out.write(chunk)
            source_type, source_url = "url", url

        # Branch 2: Multipart file upload
        else:
            if not cfg.get("uploads_allowed", True):
                raise HTTPException(status_code=403, detail="File uploads are disabled by config.")
            enforce_no_individual_targeting(target_individual)
            if file is None:
                raise HTTPException(status_code=400, detail="Provide multipart 'file' upload or JSON {'url': '...'}.")
            filename = validate_safe_filename(file.filename or "upload.bin")
            session_dir.mkdir(parents=True, exist_ok=True)
            media_path = ensure_within_data_dir(session_dir / filename, data_dir)
            raw = await file.read()
            if len(raw) > max_bytes:
                raise HTTPException(status_code=413, detail="Upload exceeds max_upload_mb limit.")
            media_path.write_bytes(raw)
            source_type, source_url = "upload", None

    except GuardrailViolation as exc:
        if session_dir.exists() and not any(session_dir.iterdir()):
            session_dir.rmdir()
        raise HTTPException(status_code=400 if "individual" in str(exc).lower() else 403, detail=str(exc)) from exc
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Ingest failed: {exc}") from exc

    kind = detect_media_kind(media_path)
    create_session_record(
        session_id=session_id,
        filename=filename,
        kind=kind,
        media_path=str(media_path),
        source_type=source_type,
        source_url=source_url,
        data_dir=data_dir,
    )

    try:
        analysis = run_pipeline(media_path, session_dir, cfg)
        record = update_session_analysis(
            session_id,
            frames=analysis["frames"],
            audio_path=analysis["audio_path"],
            spectrogram_b64=analysis["spectrogram_b64"],
            extractors=analysis["extractors"],
            candidates=analysis["candidates"],
            status="completed",
            data_dir=data_dir,
        )
    except Exception as exc:
        record = update_session_analysis(
            session_id,
            status="failed",
            error=str(exc),
            data_dir=data_dir,
        )

    return {
        "session_id": session_id,
        "kind": kind,
        "media_path": str(media_path),
        "status": (record or {}).get("status", "completed"),
        "candidates_count": len((record or {}).get("candidates", [])),
    }


@router.get("/sessions", summary="List all analyzed local sessions")
def list_sessions() -> dict[str, Any]:
    data_dir = get_data_dir()
    items = list_session_records(data_dir=data_dir)
    # Strip heavy base64 spectrogram from list response
    slim = [{k: v for k, v in it.items() if k != "spectrogram_b64"} for it in items]
    return {"count": len(slim), "items": slim}


@router.get("/session/{session_id}", summary="Get complete analysis results for one session")
def get_session(session_id: str) -> dict[str, Any]:
    rec = get_session_record(session_id, data_dir=get_data_dir())
    if not rec:
        raise HTTPException(status_code=404, detail="Session not found.")
    return rec


@router.get("/session/{session_id}/media", summary="Serve original ingested media file")
def get_session_media(session_id: str):
    data_dir = get_data_dir()
    rec = get_session_record(session_id, data_dir=data_dir)
    if not rec:
        raise HTTPException(status_code=404, detail="Session not found.")
    path = ensure_within_data_dir(Path(rec["media_path"]), data_dir)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Media file missing.")
    return FileResponse(path)


@router.delete("/session/{session_id}", summary="Delete a session and its local artifacts")
def delete_session(session_id: str) -> dict[str, Any]:
    import shutil
    data_dir = get_data_dir()
    rec = get_session_record(session_id, data_dir=data_dir)
    if not rec:
        raise HTTPException(status_code=404, detail="Session not found.")
    s_dir = _safe_session_dir(session_id, data_dir)
    if s_dir.exists():
        shutil.rmtree(s_dir, ignore_errors=True)
    delete_session_record(session_id, data_dir=data_dir)
    return {"deleted": True, "session_id": session_id}

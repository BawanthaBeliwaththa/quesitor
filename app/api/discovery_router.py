"""Authorized Public Discovery, Records Management & Audit Log API."""

from __future__ import annotations

import csv
import io
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlmodel import Session, delete, select

from app.core.auth import require_role
from app.core.database import get_engine
from app.db.models import AuthorizedRecord, SearchAuditLog
from app.services.discovery_service import (
    add_authorized_record,
    clear_discovery_cache,
    get_discovery_providers_status,
    run_discovery_search,
    synthesize_discovery_results,
)

router = APIRouter(prefix="/api/v1/discovery", tags=["Authorized Discovery"])


class DiscoverySearchReq(BaseModel):
    full_name: str = ""
    phone: str | None = None
    username: str = ""
    profile_url: str = ""
    organization: str = ""
    location: str = ""
    profile: str = "all"
    consent_confirmed: bool = False
    allow_public_apis: bool = False


class AuthorizedRecordReq(BaseModel):
    full_name: str = Field(..., min_length=1, max_length=256)
    phone: str | None = None
    organization: str = ""
    title: str = ""
    location: str = ""
    source_name: str = "authorized_import"
    source_url: str = ""
    consent_basis: str = "explicit_consent"
    verified: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


@router.get("/providers", summary="Live Auto-API provider registry, readiness, cache hits & latency")
def discovery_providers() -> dict[str, Any]:
    return get_discovery_providers_status()


class AiSynthesizeReq(BaseModel):
    query: str
    results: list[dict[str, Any]] = Field(default_factory=list)
    allow_network: bool = False


@router.post("/ai-synthesize", summary="AI synthesis across authorized discovery findings (Gemini/Ollama/OpenAI/local)")
def discovery_ai_synthesize(body: AiSynthesizeReq) -> dict[str, Any]:
    return synthesize_discovery_results(body.query, body.results, allow_network=body.allow_network)


@router.post("/cache/clear", summary="Clear in-memory Auto-API discovery cache")
def discovery_cache_clear() -> dict[str, Any]:
    return {"cleared": clear_discovery_cache()}


@router.post("/search", summary="Search authorized internal records & permitted public APIs")
def discovery_search(
    body: DiscoverySearchReq,
    principal: dict[str, str] = Depends(require_role("viewer")),
) -> dict[str, Any]:
    try:
        return run_discovery_search(
            full_name=body.full_name,
            phone=body.phone,
            username=body.username,
            profile_url=body.profile_url,
            organization=body.organization,
            location=body.location,
            profile=body.profile,
            consent_confirmed=body.consent_confirmed,
            allow_public_apis=body.allow_public_apis,
            actor=principal["actor"],
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/records/export/csv", summary="Export authorized internal records as CSV")
def export_records_csv(_principal: dict[str, str] = Depends(require_role("analyst"))) -> Response:
    with Session(get_engine()) as session:
        rows = list(session.exec(select(AuthorizedRecord)).all())
    buf = io.StringIO()
    cols = ["id", "full_name", "organization", "title", "location", "source_name", "source_url", "consent_basis", "verified", "retrieved_at"]
    w = csv.DictWriter(buf, fieldnames=cols)
    w.writeheader()
    for r in rows:
        w.writerow({c: getattr(r, c, "") for c in cols})
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=authorized_records.csv"},
    )


@router.get("/records", summary="List authorized internal records")
def list_records(limit: int = Query(100, ge=1, le=500)) -> dict[str, Any]:
    with Session(get_engine()) as session:
        rows = list(session.exec(select(AuthorizedRecord).order_by(AuthorizedRecord.retrieved_at.desc()).limit(limit)).all())
    return {
        "count": len(rows),
        "items": [
            {
                "id": r.id,
                "full_name": r.full_name,
                "phone_e164": r.phone_e164,
                "organization": r.organization,
                "title": r.title,
                "location": r.location,
                "source_name": r.source_name,
                "source_url": r.source_url,
                "consent_basis": r.consent_basis,
                "verified": r.verified,
                "retrieved_at": r.retrieved_at.isoformat() if r.retrieved_at else None,
            }
            for r in rows
        ],
    }


@router.post("/records", status_code=201, summary="Add an authorized/consented record for internal full-text search")
def create_record(
    body: AuthorizedRecordReq,
    _principal: dict[str, str] = Depends(require_role("analyst")),
) -> dict[str, Any]:
    try:
        rec = add_authorized_record(body.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"success": True, "id": rec.id, "full_name": rec.full_name, "phone_e164": rec.phone_e164}


@router.delete("/records/{record_id}", summary="Delete an authorized record (right to erasure)")
def delete_record(
    record_id: int,
    _principal: dict[str, str] = Depends(require_role("admin")),
) -> dict[str, Any]:
    with Session(get_engine()) as session:
        row = session.get(AuthorizedRecord, record_id)
        if not row:
            raise HTTPException(status_code=404, detail="Record not found.")
        session.delete(row)
        session.commit()
    return {"deleted": True, "id": record_id}


@router.get("/audit", summary="View privacy-safe search audit logs (phone numbers hashed)")
def list_audit_logs(limit: int = Query(100, ge=1, le=500)) -> dict[str, Any]:
    with Session(get_engine()) as session:
        rows = list(session.exec(select(SearchAuditLog).order_by(SearchAuditLog.created_at.desc()).limit(limit)).all())
    return {
        "count": len(rows),
        "items": [
            {
                "id": r.id,
                "actor": r.actor,
                "query_name": r.query_name,
                "phone_hash": r.phone_hash,
                "has_phone": r.has_phone,
                "consent_confirmed": r.consent_confirmed,
                "sources_queried": r.sources_queried_json,
                "results_count": r.results_count,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ],
    }


@router.delete("/audit", summary="Clear search audit logs")
def clear_audit_logs() -> dict[str, Any]:
    with Session(get_engine()) as session:
        session.exec(delete(SearchAuditLog))
        session.commit()
    return {"cleared": True}

"""Multi-source public OSINT research, batch scanning, cases & report export endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from app.config import get_data_dir
from app.guardrails import GuardrailViolation
from app.research.ai_synth import synthesize_research
from app.research.classifier import build_search_links, classify_query
from app.research.db import (
    delete_research_run,
    get_research_run,
    list_research_runs,
    update_research_run_meta,
)
from app.research.engine import (
    clear_research_cache,
    get_providers_status,
    render_research_html,
    render_research_markdown,
    run_research,
)
from app.research.sources import SOURCES_REGISTRY

router = APIRouter(prefix="/api/research", tags=["research"])


class ResearchReq(BaseModel):
    query: str = Field(..., min_length=1, max_length=500)
    sources: list[str] | None = Field(default=None)
    allow_network: bool = Field(default=False)
    target_individual: str | None = Field(default=None)


class BatchResearchReq(BaseModel):
    queries: list[str] = Field(..., min_length=1, max_length=25)
    sources: list[str] | None = Field(default=None)
    allow_network: bool = Field(default=False)
    target_individual: str | None = Field(default=None)


class UpdateRunMetaReq(BaseModel):
    notes: str | None = None
    tags: list[str] | None = None


class DorksReq(BaseModel):
    query: str = Field(..., min_length=1, max_length=500)


@router.get("/sources", summary="List all public OSINT research sources with Auto-API status")
def get_sources() -> dict[str, Any]:
    st = get_providers_status()
    return {"count": st["total"], "items": st["items"]}


@router.get("/providers", summary="Live Auto-API provider registry, readiness, latency & cache stats")
def get_providers() -> dict[str, Any]:
    return get_providers_status()


@router.post("/cache/clear", summary="Clear in-memory Auto-API response cache")
def clear_cache() -> dict[str, Any]:
    return {"cleared": clear_research_cache()}


@router.post("/classify", summary="Classify query type and suggest relevant public sources")
def classify(body: DorksReq) -> dict[str, Any]:
    return classify_query(body.query)


@router.post("/dorks", summary="Generate copyable open-source search/dork links (zero network)")
def generate_dorks(body: DorksReq) -> dict[str, Any]:
    info = classify_query(body.query)
    links = build_search_links(body.query)
    return {"query": body.query, "kind": info["kind"], "count": len(links), "links": links}


@router.post("/ai-search", status_code=201, summary="Run Auto-API research + source-grounded AI synthesis (Gemini/Ollama/OpenAI/local)")
def execute_ai_search(body: ResearchReq) -> dict[str, Any]:
    try:
        run = run_research(
            query=body.query,
            requested_sources=body.sources,
            allow_network=body.allow_network,
            target_individual=body.target_individual,
        )
        run["ai_synthesis"] = synthesize_research(body.query, run.get("results") or {}, allow_network=body.allow_network)
        return run
    except (GuardrailViolation, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/run", status_code=201, summary="Run multi-source public OSINT research and persist locally")
def execute_research(body: ResearchReq) -> dict[str, Any]:
    try:
        return run_research(
            query=body.query,
            requested_sources=body.sources,
            allow_network=body.allow_network,
            target_individual=body.target_individual,
        )
    except (GuardrailViolation, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/batch", status_code=201, summary="Run multi-source OSINT research on a batch of queries")
def execute_batch(body: BatchResearchReq) -> dict[str, Any]:
    runs = []
    errors = []
    for raw in body.queries:
        q = raw.strip()
        if not q:
            continue
        try:
            runs.append(
                run_research(
                    query=q,
                    requested_sources=body.sources,
                    allow_network=body.allow_network,
                    target_individual=body.target_individual,
                )
            )
        except GuardrailViolation as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            errors.append({"query": q, "error": str(exc)})
    return {"count": len(runs), "runs": runs, "errors": errors}


@router.get("/runs", summary="List saved local research runs")
def get_runs(tag: str | None = None) -> dict[str, Any]:
    items = list_research_runs(data_dir=get_data_dir())
    if tag:
        tl = tag.strip().lower()
        items = [r for r in items if tl in [t.lower() for t in (r.get("tags") or [])]]
    return {"count": len(items), "items": items}


@router.get("/runs/{run_id}", summary="Get one saved research run with full source results")
def get_run(run_id: str) -> dict[str, Any]:
    rec = get_research_run(run_id, data_dir=get_data_dir())
    if not rec:
        raise HTTPException(status_code=404, detail="Research run not found.")
    return rec


@router.patch("/runs/{run_id}", summary="Update analyst notes and tags on a saved research run")
def patch_run(run_id: str, body: UpdateRunMetaReq) -> dict[str, Any]:
    rec = update_research_run_meta(run_id, notes=body.notes, tags=body.tags, data_dir=get_data_dir())
    if not rec:
        raise HTTPException(status_code=404, detail="Research run not found.")
    return rec


@router.get("/runs/{run_id}/report", response_class=PlainTextResponse, summary="Download research brief as Markdown")
def get_run_report(run_id: str) -> PlainTextResponse:
    rec = get_research_run(run_id, data_dir=get_data_dir())
    if not rec:
        raise HTTPException(status_code=404, detail="Research run not found.")
    return PlainTextResponse(
        content=render_research_markdown(rec),
        headers={"Content-Disposition": f'attachment; filename="osint_research_{run_id}.md"'},
    )


@router.get("/runs/{run_id}/report.html", response_class=HTMLResponse, summary="Download self-contained HTML research brief")
def get_run_report_html(run_id: str) -> HTMLResponse:
    rec = get_research_run(run_id, data_dir=get_data_dir())
    if not rec:
        raise HTTPException(status_code=404, detail="Research run not found.")
    return HTMLResponse(
        content=render_research_html(rec),
        headers={"Content-Disposition": f'inline; filename="osint_research_{run_id}.html"'},
    )


@router.get("/runs/{run_id}/report.json", summary="Export research run as JSON")
def get_run_report_json(run_id: str) -> JSONResponse:
    rec = get_research_run(run_id, data_dir=get_data_dir())
    if not rec:
        raise HTTPException(status_code=404, detail="Research run not found.")
    return JSONResponse(
        content=rec,
        headers={"Content-Disposition": f'attachment; filename="osint_research_{run_id}.json"'},
    )


@router.delete("/runs/{run_id}", summary="Delete a saved research run")
def remove_run(run_id: str) -> dict[str, Any]:
    if not delete_research_run(run_id, data_dir=get_data_dir()):
        raise HTTPException(status_code=404, detail="Research run not found.")
    return {"deleted": True, "run_id": run_id}

"""Facebook Graph Intelligence, Moderation, Reports, SLA, Repeat Commenters & Webhooks."""

from __future__ import annotations

import csv
import io
from datetime import date, datetime, timezone
from typing import Any

from fastapi import APIRouter, File, Path, Query, Request, UploadFile, status
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel

from app.core.exceptions import BadRequestException
from app.libs.facebook.models import FBComment, FBPost
from app.services.facebook_service import (
    analyze_and_store_comment,
    get_cached_page,
    get_graph_client,
    get_repeat_commenters,
    get_report,
    list_comments,
    list_posts,
    list_webhook_events,
    record_webhook_event,
    reanalyze_comments,
    sync_page_and_posts,
    sync_post_comments_and_analyze,
    upsert_comment_model,
    upsert_post_model,
    verify_webhook_handshake,
)
from app.services.pdf_generator import generate_comment_report_pdf
from app.shared.schemas import MutationResponse, ReplyRequest

router = APIRouter(prefix="/api/v1/facebook", tags=["Facebook Intelligence"])


class SyncPostsReq(BaseModel):
    since: date | None = None
    until: date | None = None
    max_posts: int = 50
    fetch_insights: bool = True


class SyncCommentsReq(BaseModel):
    preset_key: str | None = None
    backend: str | None = None
    auto_analyze: bool = True


@router.post("/test-connection", summary="Verify live Meta Graph API token & Page access")
def test_fb_connection() -> dict[str, Any]:
    with get_graph_client() as client:
        page = client.get_page()
    return {
        "success": True,
        "page_id": page.id,
        "name": page.name,
        "category": page.category,
        "followers_count": page.followers_count,
        "fan_count": page.fan_count,
    }


@router.post("/comments/upload-csv", summary="Import real exported Facebook comments CSV and analyze immediately")
async def upload_comments_csv(
    file: UploadFile = File(...),
    preset_key: str | None = Query(None),
    backend: str | None = Query(None),
) -> dict[str, Any]:
    raw = await file.read()
    if not raw:
        raise BadRequestException("CSV file is empty.")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("latin-1", errors="replace")

    reader = csv.DictReader(io.StringIO(text))
    imported = 0
    for idx, row in enumerate(reader):
        msg = (row.get("message") or row.get("comment") or row.get("text") or "").strip()
        pid = (row.get("post_id") or "csv_import_post").strip()
        cid = (row.get("comment_id") or row.get("id") or f"csv_{pid}_{idx}").strip()
        author = (row.get("author_name") or row.get("author") or row.get("name") or "CSV User").strip()
        ts_raw = (row.get("created_time") or row.get("date") or "").strip()
        try:
            dt = datetime.fromisoformat(ts_raw.replace("Z", "+00:00")) if ts_raw else datetime.now(timezone.utc)
        except Exception:
            dt = datetime.now(timezone.utc)

        upsert_post_model(FBPost(id=pid, created_time=dt, message=f"Imported dataset post ({pid})"), page_id="csv_import")
        comm = FBComment(
            id=cid,
            created_time=dt,
            message=msg,
            **{"from": {"id": f"csv_{author.lower().replace(' ', '_')[:32]}", "name": author}},
        )
        c_row = upsert_comment_model(comm, post_id=pid, page_id="csv_import")
        analyze_and_store_comment(c_row, preset_key=preset_key, backend=backend)
        imported += 1

    return {"success": True, "imported": imported, "filename": file.filename}


@router.get("/page", summary="Get cached Facebook Page profile, ratings & insights")
def get_page(live: bool = Query(False, description="Fetch fresh data from Meta Graph API.")) -> dict[str, Any]:
    if live:
        sync_page_and_posts(max_posts=0, fetch_insights=True)
    page = get_cached_page()
    return {"configured": page is not None, "page": page}


@router.post("/sync", summary="Sync Facebook Page, Ratings, Insights & Posts from Meta Graph API")
def sync_facebook(body: SyncPostsReq) -> dict[str, Any]:
    result = sync_page_and_posts(
        since=body.since,
        until=body.until,
        max_posts=body.max_posts,
        fetch_insights=body.fetch_insights,
    )
    return {"success": True, **result}


@router.get("/posts", summary="List synced Facebook posts with reactions & engagement rate")
def get_posts(
    q: str = Query("", description="Filter posts by text or ID."),
    limit: int = Query(100, ge=1, le=500),
) -> dict[str, Any]:
    items = list_posts(query=q, limit=limit)
    return {"count": len(items), "items": items}


@router.post("/posts/{post_id}/sync-comments", summary="Fetch & analyze all comments/replies for a post")
def sync_post_comments(
    post_id: str = Path(min_length=1),
    body: SyncCommentsReq | None = None,
) -> dict[str, Any]:
    b = body or SyncCommentsReq()
    res = sync_post_comments_and_analyze(
        post_id=post_id,
        preset_key=b.preset_key,
        backend=b.backend,
        auto_analyze=b.auto_analyze,
    )
    return {"success": True, **res}


@router.get("/posts/{post_id}/comments", summary="List analyzed comments for a post")
def get_post_comments(
    post_id: str = Path(min_length=1),
    sentiment: str | None = Query(None),
    urgency: str | None = Query(None),
    language: str | None = Query(None),
    issue_category: str | None = Query(None),
    priority_only: bool = Query(False),
    limit: int = Query(500, ge=1, le=2000),
) -> dict[str, Any]:
    items = list_comments(
        post_id=post_id,
        sentiment=sentiment,
        urgency=urgency,
        language=language,
        issue_category=issue_category,
        priority_only=priority_only,
        limit=limit,
    )
    return {"post_id": post_id, "count": len(items), "items": items}


@router.get("/comments", summary="Query analyzed Facebook comments across all posts")
def get_all_comments(
    sentiment: str | None = Query(None),
    urgency: str | None = Query(None),
    language: str | None = Query(None),
    issue_category: str | None = Query(None),
    priority_only: bool = Query(False),
    limit: int = Query(500, ge=1, le=2000),
) -> dict[str, Any]:
    items = list_comments(
        post_id=None,
        sentiment=sentiment,
        urgency=urgency,
        language=language,
        issue_category=issue_category,
        priority_only=priority_only,
        limit=limit,
    )
    return {"count": len(items), "items": items}


@router.post("/comments/{comment_id}/replies", response_model=MutationResponse, status_code=status.HTTP_201_CREATED, summary="Reply to a Facebook comment via Meta Graph API")
def reply_comment(comment_id: str, body: ReplyRequest) -> MutationResponse:
    with get_graph_client() as client:
        res = client.create_reply(comment_id, body.message)
    return MutationResponse(success=True, id=res.get("id"), message="Reply posted.")


@router.post("/comments/{comment_id}/hide", response_model=MutationResponse, summary="Hide or unhide a Facebook comment")
def hide_comment(comment_id: str, hidden: bool = Query(True)) -> MutationResponse:
    with get_graph_client() as client:
        client.set_comment_hidden(comment_id, hidden=hidden)
    return MutationResponse(success=True, id=comment_id, message="Hidden" if hidden else "Unhidden")


@router.delete("/comments/{comment_id}", response_model=MutationResponse, summary="Delete a Facebook comment via Meta Graph API")
def delete_comment(comment_id: str) -> MutationResponse:
    with get_graph_client() as client:
        res = client.delete_comment(comment_id)
    return MutationResponse(success=bool(res.get("success", True)), id=comment_id)


@router.get("/reports/overview", summary="Full comment intelligence report across all synced posts")
def report_overview(preset_key: str | None = Query(None)) -> dict[str, Any]:
    return {"data": get_report(post_id=None, preset_key=preset_key)}


@router.get("/reports/posts/{post_id}", summary="Full comment intelligence report for one post")
def report_post(post_id: str, preset_key: str | None = Query(None)) -> dict[str, Any]:
    return {"data": get_report(post_id=post_id, preset_key=preset_key)}


@router.get("/reports/posts/{post_id}/pdf", summary="Export post comment report as PDF")
def report_post_pdf(post_id: str, preset_key: str | None = Query(None)) -> Response:
    rep = get_report(post_id=post_id, preset_key=preset_key)
    pdf_bytes = generate_comment_report_pdf(f"Facebook Post Report: {post_id}", rep)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=fb_report_{post_id}.pdf"},
    )


@router.get("/reports/overview/pdf", summary="Export full Facebook comment report as PDF")
def report_overview_pdf(preset_key: str | None = Query(None)) -> Response:
    rep = get_report(post_id=None, preset_key=preset_key)
    pdf_bytes = generate_comment_report_pdf("Facebook Page - Overall Comment Intelligence", rep)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=fb_overview_report.pdf"},
    )


@router.get("/comments/export/csv", summary="Export analyzed comments as CSV")
def export_comments_csv(post_id: str | None = Query(None)) -> Response:
    items = list_comments(post_id=post_id, limit=2000)
    buf = io.StringIO()
    cols = [
        "comment_id", "post_id", "author_name", "message", "created_time",
        "like_count", "reply_count", "language", "sentiment", "sentiment_score",
        "intent", "issue_category", "urgency", "churn_risk", "is_priority", "is_spam", "keywords",
    ]
    writer = csv.DictWriter(buf, fieldnames=cols)
    writer.writeheader()
    for it in items:
        an = it.get("analysis") or {}
        writer.writerow(
            {
                "comment_id": it["comment_id"],
                "post_id": it["post_id"],
                "author_name": it.get("author_name") or "",
                "message": it.get("message") or "",
                "created_time": it.get("created_time") or "",
                "like_count": it.get("like_count", 0),
                "reply_count": it.get("reply_count", 0),
                "language": an.get("language", ""),
                "sentiment": an.get("sentiment", ""),
                "sentiment_score": an.get("sentiment_score", ""),
                "intent": an.get("intent", ""),
                "issue_category": an.get("issue_category", ""),
                "urgency": an.get("urgency", ""),
                "churn_risk": an.get("churn_risk", ""),
                "is_priority": an.get("is_priority", False),
                "is_spam": an.get("is_spam", False),
                "keywords": ", ".join(an.get("keywords") or []),
            }
        )
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=facebook_comments_analyzed.csv"},
    )


@router.get("/commenters/repeat", summary="Identify repeat commenters, VIPs & churn risks")
def repeat_commenters(
    min_comments: int = Query(1, ge=1, le=100),
    limit: int = Query(50, ge=1, le=500),
) -> dict[str, Any]:
    rows = get_repeat_commenters(min_comments=min_comments, limit=limit)
    return {"count": len(rows), "items": rows}


@router.post("/reanalyze", summary="Re-run comment analysis across DB using chosen preset/backend")
def reanalyze(post_id: str | None = Query(None), preset_key: str | None = Query(None), backend: str | None = Query(None)) -> dict[str, Any]:
    return {"success": True, **reanalyze_comments(post_id=post_id, preset_key=preset_key, backend=backend)}


# ── Webhooks ────────────────────────────────────────────────────────────────


@router.get("/webhooks", response_class=PlainTextResponse, summary="Meta webhook verification handshake")
def webhook_verify(
    mode: str = Query("", alias="hub.mode"),
    token: str = Query("", alias="hub.verify_token"),
    challenge: str = Query("", alias="hub.challenge"),
) -> PlainTextResponse:
    ok = verify_webhook_handshake(mode, token, challenge)
    if ok is None:
        raise BadRequestException("Webhook verification failed.")
    return PlainTextResponse(ok)


@router.post("/webhooks", summary="Receive Meta webhook events with HMAC signature validation")
async def webhook_receive(request: Request) -> JSONResponse:
    body = await request.body()
    sig = request.headers.get("X-Hub-Signature-256")
    sig_valid, ev = record_webhook_event(body, sig)
    return JSONResponse(status_code=200, content={"status": "received", "id": ev.id, "signature_valid": sig_valid})


@router.get("/webhooks/events", summary="List recent received Meta webhook events")
def webhook_events_list(limit: int = Query(50, ge=1, le=200)) -> dict[str, Any]:
    items = list_webhook_events(limit=limit)
    return {"count": len(items), "items": items}

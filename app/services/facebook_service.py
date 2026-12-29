"""Facebook sync, analysis orchestration, SLA & repeat commenter analytics, and webhooks."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections import defaultdict
from datetime import date, datetime, timezone
from typing import Any

from sqlmodel import Session, select

from app.core.config import settings
from app.core.database import get_engine
from app.core.exceptions import BadRequestException, NotFoundException
from app.db.models import (
    AnalyzerPreset,
    CommentAnalysis,
    FacebookComment,
    FacebookPage,
    FacebookPost,
    WebhookEvent,
)
from app.libs.analyzer.engine import CommentAnalyzer
from app.libs.analyzer.presets import BUILTIN_PRESETS, PresetDefinition
from app.libs.analyzer.reports import build_comment_report
from app.libs.facebook.client import GraphClient
from app.libs.facebook.exceptions import ConfigurationError
from app.libs.facebook.models import FBComment, FBPost
from app.services import events


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _hash_author_id(author_id: str | None) -> str | None:
    if not author_id:
        return None
    if not settings.FB_HASH_AUTHOR_IDS:
        return author_id
    return "usr_" + hashlib.sha256(author_id.encode("utf-8")).hexdigest()[:16]


def get_graph_client() -> GraphClient:
    if not settings.fb_configured:
        raise ConfigurationError(
            "Facebook Graph API credentials are not configured. Set FB_PAGE_ID and FB_PAGE_ACCESS_TOKEN in .env."
        )
    return GraphClient(
        token=settings.FB_PAGE_ACCESS_TOKEN,
        page_id=settings.FB_PAGE_ID,
        base_url=settings.fb_graph_base_url,
        pagination_size=settings.FB_PAGINATION_SIZE,
    )


# ── Presets management ──────────────────────────────────────────────────────


def seed_builtin_presets() -> None:
    with Session(get_engine()) as session:
        for key, p in BUILTIN_PRESETS.items():
            if not session.get(AnalyzerPreset, key):
                session.add(
                    AnalyzerPreset(
                        key=p.key,
                        name=p.name,
                        description=p.description,
                        is_builtin=True,
                        categories_json=p.categories,
                        keywords_json=p.keywords,
                        churn_threshold=p.churn_threshold,
                        updated_at=_utcnow(),
                    )
                )
        session.commit()


def load_preset_definition(preset_key: str | None = None) -> PresetDefinition:
    key = (preset_key or settings.ANALYZER_DEFAULT_PRESET or "telecom").strip().lower()
    if key in BUILTIN_PRESETS:
        base = BUILTIN_PRESETS[key]
        with Session(get_engine()) as session:
            row = session.get(AnalyzerPreset, key)
            if row:
                return PresetDefinition(
                    key=row.key,
                    name=row.name,
                    description=row.description,
                    categories=row.categories_json or base.categories,
                    keywords=row.keywords_json or base.keywords,
                    churn_threshold=row.churn_threshold,
                    is_builtin=row.is_builtin,
                    suggested_replies=base.suggested_replies,
                )
        return base

    with Session(get_engine()) as session:
        row = session.get(AnalyzerPreset, key)
        if row:
            return PresetDefinition(
                key=row.key,
                name=row.name,
                description=row.description,
                categories=row.categories_json or {"other": "General feedback."},
                keywords=row.keywords_json or {},
                churn_threshold=row.churn_threshold,
                is_builtin=row.is_builtin,
            )
    return BUILTIN_PRESETS["telecom"]


def list_presets() -> list[dict[str, Any]]:
    with Session(get_engine()) as session:
        rows = session.exec(select(AnalyzerPreset)).all()
        return [
            {
                "key": r.key,
                "name": r.name,
                "description": r.description,
                "is_builtin": r.is_builtin,
                "categories": r.categories_json,
                "keywords": r.keywords_json,
                "churn_threshold": r.churn_threshold,
                "updated_at": r.updated_at.isoformat() if r.updated_at else None,
            }
            for r in rows
        ]


def upsert_preset(
    key: str,
    name: str,
    description: str,
    categories: dict[str, str],
    keywords: dict[str, list[str]],
    churn_threshold: float = 0.6,
) -> dict[str, Any]:
    clean_key = key.strip().lower().replace(" ", "_")
    if not clean_key:
        raise BadRequestException("Preset key is required.")
    if "other" not in categories:
        categories = {**categories, "other": "General feedback or uncategorized."}
    with Session(get_engine()) as session:
        row = session.get(AnalyzerPreset, clean_key)
        if row:
            row.name = name
            row.description = description
            row.categories_json = categories
            row.keywords_json = keywords
            row.churn_threshold = max(0.0, min(1.0, float(churn_threshold)))
            row.updated_at = _utcnow()
        else:
            row = AnalyzerPreset(
                key=clean_key,
                name=name,
                description=description,
                is_builtin=False,
                categories_json=categories,
                keywords_json=keywords,
                churn_threshold=max(0.0, min(1.0, float(churn_threshold))),
                updated_at=_utcnow(),
            )
            session.add(row)
        session.commit()
        session.refresh(row)
        return {
            "key": row.key,
            "name": row.name,
            "description": row.description,
            "is_builtin": row.is_builtin,
            "categories": row.categories_json,
            "keywords": row.keywords_json,
            "churn_threshold": row.churn_threshold,
        }


def delete_preset(key: str) -> bool:
    with Session(get_engine()) as session:
        row = session.get(AnalyzerPreset, key)
        if not row:
            return False
        if row.is_builtin:
            raise BadRequestException("Cannot delete built-in preset.")
        session.delete(row)
        session.commit()
        return True


# ── Upsert helpers (used by live sync & tests) ──────────────────────────────


def upsert_post_model(post: FBPost, page_id: str, followers_count: int | None = None, insights: dict[str, Any] | None = None) -> FacebookPost:
    total_eng = post.reaction_total + post.comment_count + post.share_count
    eng_rate = round((total_eng / followers_count) * 100.0, 3) if followers_count and followers_count > 0 else 0.0
    with Session(get_engine()) as session:
        row = session.get(FacebookPost, post.id)
        if not row:
            row = FacebookPost(post_id=post.id, created_time=_ensure_utc(post.created_time) or _utcnow())
            session.add(row)
        row.page_id = page_id
        row.message = post.message
        row.story = post.story
        row.permalink_url = post.permalink_url
        row.image_url = post.full_picture
        row.media_type = post.media_type
        row.status_type = post.status_type
        row.place_name = post.place.name if post.place else None
        row.admin_creator_name = post.admin_creator.name if post.admin_creator else None
        row.created_time = _ensure_utc(post.created_time) or _utcnow()
        row.updated_time = _ensure_utc(post.updated_time)
        row.is_hidden = bool(post.is_hidden)
        row.is_published = post.is_published
        row.comment_count = post.comment_count
        row.share_count = post.share_count
        r = post.reactions.as_dict()
        for k, v in r.items():
            setattr(row, f"reaction_{k}", v)
        row.engagement_rate = eng_rate
        if insights is not None:
            row.insights_json = insights
        row.raw_json = post.model_dump(mode="json")
        row.last_synced_at = _utcnow()
        session.commit()
        session.refresh(row)
        return row


def upsert_comment_model(comment: FBComment, post_id: str, page_id: str = "") -> FacebookComment:
    raw_author_id = comment.author.id if comment.author else None
    author_name = comment.author.name if comment.author else None
    is_page_reply = bool(page_id and raw_author_id and raw_author_id == page_id)
    att = comment.attachment
    att_url = None
    if att:
        att_url = att.url or (att.media.image.src if att.media and att.media.image else None)

    with Session(get_engine()) as session:
        row = session.get(FacebookComment, comment.id)
        if not row:
            row = FacebookComment(comment_id=comment.id, post_id=post_id, created_time=_ensure_utc(comment.created_time) or _utcnow())
            session.add(row)
        row.post_id = post_id
        row.parent_id = comment.parent_id
        row.is_reply = comment.is_reply
        row.is_page_reply = is_page_reply
        row.author_id = _hash_author_id(raw_author_id)
        row.author_name = author_name
        row.message = comment.message or ""
        row.created_time = _ensure_utc(comment.created_time) or _utcnow()
        row.permalink_url = comment.permalink_url
        row.like_count = comment.like_count
        row.reply_count = comment.comment_count
        row.is_hidden = bool(comment.is_hidden)
        row.is_private = bool(comment.is_private)
        row.can_reply_privately = comment.can_reply_privately
        row.user_likes = comment.user_likes
        row.has_attachment = att is not None
        row.attachment_type = att.type if att else None
        row.attachment_url = att_url
        row.reactions_json = comment.reactions.as_dict()
        row.raw_json = comment.model_dump(mode="json")
        row.last_synced_at = _utcnow()
        session.commit()
        session.refresh(row)
        return row


def analyze_and_store_comment(
    comment: FacebookComment,
    preset_key: str | None = None,
    backend: str | None = None,
    post_context: str = "",
) -> CommentAnalysis:
    preset = load_preset_definition(preset_key)
    analyzer = CommentAnalyzer(preset=preset, backend=backend)
    res = analyzer.analyze(comment.message, post_context=post_context)
    with Session(get_engine()) as session:
        existing = session.exec(select(CommentAnalysis).where(CommentAnalysis.comment_id == comment.comment_id)).first()
        row = existing or CommentAnalysis(comment_id=comment.comment_id)
        if not existing:
            session.add(row)
        row.preset_key = res["preset_key"]
        row.backend_used = res["backend_used"]
        row.model_version = res["model_version"]
        row.language = res["language"]
        row.sentiment = res["sentiment"]
        row.sentiment_score = float(res["sentiment_score"])
        row.intent = res["intent"]
        row.issue_category = res["issue_category"]
        row.urgency = res["urgency"]
        row.churn_risk = float(res["churn_risk"])
        row.is_priority = bool(res["is_priority"])
        row.is_spam = bool(res["is_spam"])
        row.is_actionable = bool(res["is_actionable"])
        row.is_no_message = bool(res["is_no_message"])
        row.aspects_json = res.get("aspects") or []
        row.keywords_json = res.get("keywords") or []
        row.suggested_reply = res.get("suggested_reply") or ""
        row.analyzed_at = _utcnow()
        session.commit()
        session.refresh(row)
        return row


# ── Live Meta Sync ──────────────────────────────────────────────────────────


def sync_page_and_posts(
    since: date | None = None,
    until: date | None = None,
    max_posts: int = 50,
    fetch_insights: bool = True,
) -> dict[str, Any]:
    with get_graph_client() as client:
        page = client.get_page()
        ratings = client.get_page_ratings(limit=50)
        insights = client.get_page_insights() if fetch_insights else {}
        with Session(get_engine()) as session:
            p_row = session.get(FacebookPage, page.id) or FacebookPage(page_id=page.id)
            session.add(p_row)
            p_row.name = page.name
            p_row.username = page.username
            p_row.category = page.category
            p_row.about = page.about
            p_row.description = page.description
            p_row.website = page.website
            p_row.link = page.link
            p_row.fan_count = page.fan_count
            p_row.followers_count = page.followers_count
            p_row.talking_about_count = page.talking_about_count
            p_row.were_here_count = page.were_here_count
            p_row.overall_star_rating = page.overall_star_rating
            p_row.rating_count = page.rating_count
            p_row.verification_status = page.verification_status
            p_row.raw_json = page.model_dump(mode="json")
            p_row.insights_json = insights
            p_row.ratings_json = [r.model_dump(mode="json") for r in ratings]
            p_row.last_synced_at = _utcnow()
            session.commit()

        posts_page = client.get_posts_page(since=since, until=until, get_all=True, max_results=max_posts)
        followers = page.followers_count or page.fan_count
        synced_count = 0
        for post in posts_page.data:
            p_ins = client.get_post_insights(post.id) if fetch_insights else {}
            upsert_post_model(post, page_id=page.id, followers_count=followers, insights=p_ins)
            synced_count += 1

    payload = {"page_id": page.id, "page_name": page.name, "posts_synced": synced_count, "ratings_synced": len(ratings)}
    events.broadcast("facebook_synced", payload)
    return payload


def sync_post_comments_and_analyze(
    post_id: str,
    preset_key: str | None = None,
    backend: str | None = None,
    auto_analyze: bool = True,
) -> dict[str, Any]:
    with get_graph_client() as client:
        post = client.get_post(post_id)
        upsert_post_model(post, page_id=settings.FB_PAGE_ID)
        comments = client.get_comment_threads(post_id, include_replies="flat")

    stored = 0
    analyzed = 0
    context = (post.text or "")[:300]
    for c in comments:
        row = upsert_comment_model(c, post_id=post_id, page_id=settings.FB_PAGE_ID)
        stored += 1
        if auto_analyze and not row.is_page_reply:
            analyze_and_store_comment(row, preset_key=preset_key, backend=backend, post_context=context)
            analyzed += 1

    payload = {"post_id": post_id, "comments_synced": stored, "comments_analyzed": analyzed}
    events.broadcast("facebook_comments_synced", payload)
    return payload


# ── Query, Reports, SLA & Repeat Commenters ─────────────────────────────────


def post_row_to_dict(p: FacebookPost) -> dict[str, Any]:
    return {
        "post_id": p.post_id,
        "page_id": p.page_id,
        "message": p.message,
        "story": p.story,
        "permalink_url": p.permalink_url,
        "image_url": p.image_url,
        "media_type": p.media_type,
        "status_type": p.status_type,
        "place_name": p.place_name,
        "admin_creator_name": p.admin_creator_name,
        "created_time": p.created_time.isoformat() if p.created_time else None,
        "updated_time": p.updated_time.isoformat() if p.updated_time else None,
        "is_hidden": p.is_hidden,
        "comment_count": p.comment_count,
        "share_count": p.share_count,
        "reaction_total": p.reaction_total,
        "reactions": p.reaction_summary,
        "engagement_rate": p.engagement_rate,
        "insights": p.insights_json,
        "last_synced_at": p.last_synced_at.isoformat() if p.last_synced_at else None,
    }


def comment_to_dict(c: FacebookComment, a: CommentAnalysis | None = None) -> dict[str, Any]:
    return {
        "comment_id": c.comment_id,
        "post_id": c.post_id,
        "parent_id": c.parent_id,
        "is_reply": c.is_reply,
        "is_page_reply": c.is_page_reply,
        "author_id": c.author_id,
        "author_name": c.author_name,
        "message": c.message,
        "created_time": c.created_time.isoformat() if c.created_time else None,
        "permalink_url": c.permalink_url,
        "like_count": c.like_count,
        "reply_count": c.reply_count,
        "is_hidden": c.is_hidden,
        "is_private": c.is_private,
        "can_reply_privately": c.can_reply_privately,
        "has_attachment": c.has_attachment,
        "attachment_type": c.attachment_type,
        "attachment_url": c.attachment_url,
        "reactions": c.reactions_json,
        "analysis": (
            {
                "preset_key": a.preset_key,
                "backend_used": a.backend_used,
                "model_version": a.model_version,
                "language": a.language,
                "sentiment": a.sentiment,
                "sentiment_score": a.sentiment_score,
                "intent": a.intent,
                "issue_category": a.issue_category,
                "urgency": a.urgency,
                "churn_risk": a.churn_risk,
                "is_priority": a.is_priority,
                "is_spam": a.is_spam,
                "is_actionable": a.is_actionable,
                "is_no_message": a.is_no_message,
                "aspects": a.aspects_json,
                "keywords": a.keywords_json,
                "suggested_reply": a.suggested_reply,
                "analyzed_at": a.analyzed_at.isoformat() if a.analyzed_at else None,
            }
            if a
            else None
        ),
    }


def get_cached_page() -> dict[str, Any] | None:
    with Session(get_engine()) as session:
        p = session.exec(select(FacebookPage).order_by(FacebookPage.last_synced_at.desc())).first()
        if not p:
            return None
        return {
            "page_id": p.page_id,
            "name": p.name,
            "username": p.username,
            "category": p.category,
            "about": p.about,
            "description": p.description,
            "website": p.website,
            "link": p.link,
            "fan_count": p.fan_count,
            "followers_count": p.followers_count,
            "talking_about_count": p.talking_about_count,
            "were_here_count": p.were_here_count,
            "overall_star_rating": p.overall_star_rating,
            "rating_count": p.rating_count,
            "verification_status": p.verification_status,
            "insights": p.insights_json,
            "ratings": p.ratings_json,
            "last_synced_at": p.last_synced_at.isoformat() if p.last_synced_at else None,
        }


def list_posts(query: str = "", limit: int = 100) -> list[dict[str, Any]]:
    with Session(get_engine()) as session:
        rows = list(session.exec(select(FacebookPost).order_by(FacebookPost.created_time.desc()).limit(limit)).all())
    if query:
        ql = query.lower().strip()
        rows = [r for r in rows if ql in (r.message or "").lower() or ql in (r.story or "").lower() or ql in r.post_id.lower()]
    return [post_row_to_dict(r) for r in rows]


def list_comments(
    post_id: str | None = None,
    sentiment: str | None = None,
    urgency: str | None = None,
    language: str | None = None,
    issue_category: str | None = None,
    priority_only: bool = False,
    limit: int = 500,
) -> list[dict[str, Any]]:
    with Session(get_engine()) as session:
        stmt = select(FacebookComment).order_by(FacebookComment.created_time.desc())
        if post_id:
            stmt = stmt.where(FacebookComment.post_id == post_id)
        comments = list(session.exec(stmt.limit(limit)).all())
        cids = [c.comment_id for c in comments]
        analyses: dict[str, CommentAnalysis] = {}
        if cids:
            a_rows = session.exec(select(CommentAnalysis).where(CommentAnalysis.comment_id.in_(cids))).all()
            analyses = {a.comment_id: a for a in a_rows}

    out = []
    for c in comments:
        a = analyses.get(c.comment_id)
        if sentiment and (not a or a.sentiment != sentiment):
            continue
        if urgency and (not a or a.urgency != urgency):
            continue
        if language and (not a or a.language != language):
            continue
        if issue_category and (not a or a.issue_category != issue_category):
            continue
        if priority_only and (not a or not a.is_priority):
            continue
        out.append(comment_to_dict(c, a))
    return out


def compute_sla_metrics(comments: list[FacebookComment], analyses: dict[str, CommentAnalysis]) -> dict[str, Any]:
    replies_by_parent: dict[str, list[FacebookComment]] = defaultdict(list)
    for c in comments:
        if c.is_reply and c.parent_id and c.is_page_reply:
            replies_by_parent[c.parent_id].append(c)

    reply_minutes: list[float] = []
    responded = 0
    top_customer = 0
    unanswered_priority = 0

    for c in comments:
        if c.is_reply or c.is_page_reply:
            continue
        top_customer += 1
        a = analyses.get(c.comment_id)
        if a and a.is_spam:
            continue
        reps = sorted(replies_by_parent.get(c.comment_id, []), key=lambda x: x.created_time)
        if reps:
            responded += 1
            c_dt = _ensure_utc(c.created_time)
            r_dt = _ensure_utc(reps[0].created_time)
            if c_dt and r_dt and r_dt >= c_dt:
                reply_minutes.append((r_dt - c_dt).total_seconds() / 60.0)
        elif a and a.is_priority:
            unanswered_priority += 1

    return {
        "top_level_customer_comments": top_customer,
        "responded_count": responded,
        "response_rate_pct": round(responded / top_customer * 100.0, 1) if top_customer else 0.0,
        "avg_reply_minutes": round(sum(reply_minutes) / len(reply_minutes), 1) if reply_minutes else None,
        "unanswered_priority_count": unanswered_priority,
    }


def get_report(post_id: str | None = None, preset_key: str | None = None) -> dict[str, Any]:
    preset = load_preset_definition(preset_key)
    with Session(get_engine()) as session:
        stmt = select(FacebookComment)
        if post_id:
            if not session.get(FacebookPost, post_id):
                raise NotFoundException(f"Post {post_id} not found in database.")
            stmt = stmt.where(FacebookComment.post_id == post_id)
        comments = list(session.exec(stmt).all())
        cids = [c.comment_id for c in comments]
        analyses: dict[str, CommentAnalysis] = {}
        if cids:
            a_rows = session.exec(select(CommentAnalysis).where(CommentAnalysis.comment_id.in_(cids))).all()
            analyses = {a.comment_id: a for a in a_rows}

    customer_comments = [c for c in comments if not c.is_page_reply]
    report = build_comment_report(customer_comments, analyses, list(preset.categories.keys()))
    report["sla"] = compute_sla_metrics(comments, analyses)
    report["preset"] = {"key": preset.key, "name": preset.name}
    report["post_id"] = post_id
    return report


def reanalyze_comments(post_id: str | None = None, preset_key: str | None = None, backend: str | None = None) -> dict[str, Any]:
    with Session(get_engine()) as session:
        stmt = select(FacebookComment).where(FacebookComment.is_page_reply == False)  # noqa: E712
        if post_id:
            stmt = stmt.where(FacebookComment.post_id == post_id)
        comments = list(session.exec(stmt).all())
        posts_map = {p.post_id: (p.message or p.story or "")[:300] for p in session.exec(select(FacebookPost)).all()}

    count = 0
    for c in comments:
        analyze_and_store_comment(c, preset_key=preset_key, backend=backend, post_context=posts_map.get(c.post_id, ""))
        count += 1
    events.broadcast("comments_reanalyzed", {"post_id": post_id, "count": count, "preset_key": preset_key})
    return {"analyzed_count": count, "post_id": post_id, "preset_key": preset_key or settings.ANALYZER_DEFAULT_PRESET}


def get_repeat_commenters(min_comments: int = 1, limit: int = 50) -> list[dict[str, Any]]:
    with Session(get_engine()) as session:
        comments = list(session.exec(select(FacebookComment).where(FacebookComment.is_page_reply == False)).all())  # noqa: E712
        analyses = {a.comment_id: a for a in session.exec(select(CommentAnalysis)).all()}

    groups: dict[str, dict[str, Any]] = {}
    for c in comments:
        key = c.author_id or (c.author_name or "").strip().lower()
        if not key:
            continue
        g = groups.setdefault(
            key,
            {
                "author_key": key,
                "author_id": c.author_id,
                "author_name": c.author_name or "Unknown",
                "comment_count": 0,
                "post_ids": set(),
                "sentiment_scores": [],
                "max_churn_risk": 0.0,
                "priority_count": 0,
                "issues": defaultdict(int),
                "last_seen": None,
            },
        )
        g["comment_count"] += 1
        g["post_ids"].add(c.post_id)
        dt = _ensure_utc(c.created_time)
        if dt and (g["last_seen"] is None or dt > g["last_seen"]):
            g["last_seen"] = dt
        a = analyses.get(c.comment_id)
        if a and not a.is_spam and not a.is_no_message:
            g["sentiment_scores"].append(float(a.sentiment_score))
            g["max_churn_risk"] = max(g["max_churn_risk"], float(a.churn_risk))
            if a.is_priority:
                g["priority_count"] += 1
            g["issues"][a.issue_category] += 1

    rows = []
    for g in groups.values():
        if g["comment_count"] < min_comments:
            continue
        scores = g["sentiment_scores"]
        rows.append(
            {
                "author_key": g["author_key"],
                "author_id": g["author_id"],
                "author_name": g["author_name"],
                "comment_count": g["comment_count"],
                "distinct_posts": len(g["post_ids"]),
                "avg_sentiment_score": round(sum(scores) / len(scores), 3) if scores else 0.5,
                "max_churn_risk": round(g["max_churn_risk"], 2),
                "priority_count": g["priority_count"],
                "top_issues": dict(sorted(g["issues"].items(), key=lambda x: x[1], reverse=True)[:5]),
                "last_seen": g["last_seen"].isoformat() if g["last_seen"] else None,
            }
        )
    rows.sort(key=lambda x: (-x["comment_count"], -x["max_churn_risk"]))
    return rows[:limit]


# ── Webhooks ────────────────────────────────────────────────────────────────


def verify_webhook_handshake(mode: str, token: str, challenge: str) -> str | None:
    if (
        mode == "subscribe"
        and token
        and settings.FB_VERIFY_TOKEN
        and hmac.compare_digest(token.encode("utf-8"), settings.FB_VERIFY_TOKEN.encode("utf-8"))
    ):
        return challenge
    return None


def record_webhook_event(body: bytes, signature: str | None) -> tuple[bool, WebhookEvent]:
    sig_valid = False
    if settings.FB_APP_SECRET and signature:
        expected = "sha256=" + hmac.new(settings.FB_APP_SECRET.encode("utf-8"), body, hashlib.sha256).hexdigest()
        sig_valid = hmac.compare_digest(signature.encode("utf-8"), expected.encode("utf-8"))
    try:
        payload = json.loads(body.decode("utf-8"))
    except Exception:
        payload = {"raw": body.decode("utf-8", errors="replace")}

    event_type = str(payload.get("object") or "unknown")
    with Session(get_engine()) as session:
        ev = WebhookEvent(source="facebook", event_type=event_type, signature_valid=sig_valid, payload_json=payload)
        session.add(ev)
        session.commit()
        session.refresh(ev)
    events.broadcast("webhook_received", {"id": ev.id, "event_type": event_type, "signature_valid": sig_valid})
    return sig_valid, ev


def list_webhook_events(limit: int = 50) -> list[dict[str, Any]]:
    with Session(get_engine()) as session:
        rows = session.exec(select(WebhookEvent).order_by(WebhookEvent.received_at.desc()).limit(limit)).all()
        return [
            {
                "id": r.id,
                "source": r.source,
                "event_type": r.event_type,
                "signature_valid": r.signature_valid,
                "payload": r.payload_json,
                "received_at": r.received_at.isoformat() if r.received_at else None,
            }
            for r in rows
        ]

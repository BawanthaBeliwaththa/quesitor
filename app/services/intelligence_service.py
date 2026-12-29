"""Cross-platform Person 360 Intelligence, Identity Linking, Global Search & Overview KPIs."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from difflib import SequenceMatcher
from typing import Any

from sqlmodel import Session, select

from app.core.config import settings
from app.core.database import get_engine
from app.core.exceptions import NotFoundException
from app.db.models import (
    CommentAnalysis,
    FacebookComment,
    FacebookPage,
    FacebookPost,
    IdentityLink,
    LinkedInProfile,
    ScrapeTask,
)
from app.services.facebook_service import get_cached_page, get_repeat_commenters, get_report
from app.services.linkedin_service import profile_row_to_dict
from app.services.linkedin_worker import worker_state


def _norm_name(name: str) -> str:
    return " ".join((name or "").lower().strip().split())


def suggest_identity_matches(min_confidence: float = 0.72) -> list[dict[str, Any]]:
    """Suggest links between Facebook commenters and scraped LinkedIn profiles."""
    with Session(get_engine()) as session:
        profiles = list(session.exec(select(LinkedInProfile)).all())
        existing = {
            (lnk.linkedin_profile_id, lnk.fb_author_key): lnk
            for lnk in session.exec(select(IdentityLink)).all()
        }

    commenters = get_repeat_commenters(min_comments=1, limit=500)
    suggestions: list[dict[str, Any]] = []

    for p in profiles:
        p_norm = _norm_name(p.name)
        if not p_norm:
            continue
        fb_handles = [h.lower() for h in (p.analytics_json.get("detected_social_handles") or {}).get("facebook", [])]
        for c in commenters:
            pair = (p.id, c["author_key"])
            if pair in existing:
                continue
            c_norm = _norm_name(c["author_name"])
            if not c_norm:
                continue

            method = ""
            conf = 0.0
            if any(c_norm.replace(" ", "") in h or (c.get("author_id") and str(c["author_id"]).lower() in h) for h in fb_handles):
                method, conf = "social_handle", 0.98
            elif p_norm == c_norm:
                method, conf = "exact_name", 0.95
            else:
                ratio = SequenceMatcher(None, p_norm, c_norm).ratio()
                if ratio >= min_confidence:
                    method, conf = "fuzzy_name", round(ratio, 3)

            if conf >= min_confidence:
                suggestions.append(
                    {
                        "linkedin_profile_id": p.id,
                        "linkedin_name": p.name,
                        "linkedin_headline": p.headline,
                        "linkedin_location": p.location,
                        "fb_author_key": c["author_key"],
                        "fb_author_name": c["author_name"],
                        "fb_comment_count": c["comment_count"],
                        "fb_max_churn_risk": c["max_churn_risk"],
                        "match_method": method,
                        "confidence": conf,
                    }
                )

    suggestions.sort(key=lambda x: (-x["confidence"], -x["fb_comment_count"]))
    return suggestions


def link_identity(
    linkedin_profile_id: int,
    fb_author_key: str,
    fb_author_name: str = "",
    match_method: str = "manual",
    confidence: float = 1.0,
    status: str = "confirmed",
    notes: str = "",
) -> dict[str, Any]:
    with Session(get_engine()) as session:
        prof = session.get(LinkedInProfile, linkedin_profile_id)
        if not prof:
            raise NotFoundException(f"LinkedIn profile {linkedin_profile_id} not found.")
        row = session.exec(
            select(IdentityLink).where(
                IdentityLink.linkedin_profile_id == linkedin_profile_id,
                IdentityLink.fb_author_key == fb_author_key,
            )
        ).first()
        now = datetime.now(timezone.utc)
        if row:
            row.status = status
            row.fb_author_name = fb_author_name or row.fb_author_name
            row.match_method = match_method
            row.confidence = confidence
            row.notes = notes
            row.updated_at = now
        else:
            row = IdentityLink(
                linkedin_profile_id=linkedin_profile_id,
                fb_author_key=fb_author_key,
                fb_author_name=fb_author_name,
                match_method=match_method,
                confidence=confidence,
                status=status,
                notes=notes,
                created_at=now,
                updated_at=now,
            )
            session.add(row)
        session.commit()
        session.refresh(row)
        return _link_to_dict(row, prof)


def delete_identity_link(link_id: int) -> bool:
    with Session(get_engine()) as session:
        row = session.get(IdentityLink, link_id)
        if not row:
            return False
        session.delete(row)
        session.commit()
        return True


def _link_to_dict(row: IdentityLink, prof: LinkedInProfile | None = None) -> dict[str, Any]:
    return {
        "id": row.id,
        "linkedin_profile_id": row.linkedin_profile_id,
        "linkedin_name": prof.name if prof else "",
        "linkedin_headline": prof.headline if prof else "",
        "fb_author_key": row.fb_author_key,
        "fb_author_name": row.fb_author_name,
        "match_method": row.match_method,
        "confidence": row.confidence,
        "status": row.status,
        "notes": row.notes,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def list_identity_links(status: str | None = None) -> list[dict[str, Any]]:
    with Session(get_engine()) as session:
        stmt = select(IdentityLink).order_by(IdentityLink.updated_at.desc())
        if status:
            stmt = stmt.where(IdentityLink.status == status)
        rows = list(session.exec(stmt).all())
        pids = {r.linkedin_profile_id for r in rows}
        profs = {p.id: p for p in session.exec(select(LinkedInProfile).where(LinkedInProfile.id.in_(pids))).all()} if pids else {}
        return [_link_to_dict(r, profs.get(r.linkedin_profile_id)) for r in rows]


def get_person_360(linkedin_profile_id: int) -> dict[str, Any]:
    """Build a unified dossier combining a LinkedIn profile + all linked Facebook engagement."""
    with Session(get_engine()) as session:
        prof = session.get(LinkedInProfile, linkedin_profile_id)
        if not prof:
            raise NotFoundException(f"LinkedIn profile {linkedin_profile_id} not found.")
        links = list(
            session.exec(
                select(IdentityLink).where(
                    IdentityLink.linkedin_profile_id == linkedin_profile_id,
                    IdentityLink.status == "confirmed",
                )
            ).all()
        )
        fb_keys = {lnk.fb_author_key for lnk in links}
        fb_names = {lnk.fb_author_name.lower().strip() for lnk in links if lnk.fb_author_name}

        matched_comments: list[FacebookComment] = []
        if fb_keys or fb_names:
            all_comments = list(session.exec(select(FacebookComment).where(FacebookComment.is_page_reply == False)).all())  # noqa: E712
            for c in all_comments:
                ckey = c.author_id or (c.author_name or "").strip().lower()
                if ckey in fb_keys or (c.author_name or "").strip().lower() in fb_names:
                    matched_comments.append(c)

        cids = [c.comment_id for c in matched_comments]
        analyses = (
            {a.comment_id: a for a in session.exec(select(CommentAnalysis).where(CommentAnalysis.comment_id.in_(cids))).all()}
            if cids
            else {}
        )

    matched_comments.sort(key=lambda x: x.created_time, reverse=True)
    scores: list[float] = []
    max_churn = 0.0
    priority_count = 0
    issues: dict[str, int] = defaultdict(int)
    recent: list[dict[str, Any]] = []
    author_names: set[str] = set()

    for c in matched_comments:
        if c.author_name:
            author_names.add(c.author_name)
        a = analyses.get(c.comment_id)
        if a and not a.is_spam and not a.is_no_message:
            scores.append(float(a.sentiment_score))
            max_churn = max(max_churn, float(a.churn_risk))
            if a.is_priority:
                priority_count += 1
            issues[a.issue_category] += 1
        recent.append(
            {
                "comment_id": c.comment_id,
                "post_id": c.post_id,
                "message": c.message,
                "created_time": c.created_time.isoformat() if c.created_time else None,
                "sentiment": a.sentiment if a else "unknown",
                "sentiment_score": a.sentiment_score if a else 0.5,
                "issue_category": a.issue_category if a else "other",
                "urgency": a.urgency if a else "routine",
                "churn_risk": a.churn_risk if a else 0.0,
                "is_priority": a.is_priority if a else False,
            }
        )

    return {
        "linkedin_profile": profile_row_to_dict(prof),
        "identity_links": [_link_to_dict(lnk, prof) for lnk in links],
        "facebook_engagement": {
            "author_names": sorted(author_names or {lnk.fb_author_name for lnk in links if lnk.fb_author_name}),
            "comment_count": len(matched_comments),
            "avg_sentiment_score": round(sum(scores) / len(scores), 3) if scores else 0.5,
            "max_churn_risk": round(max_churn, 2),
            "priority_count": priority_count,
            "issues": dict(sorted(issues.items(), key=lambda x: x[1], reverse=True)),
            "recent_comments": recent[:25],
        },
        "risk_badge": (
            "VIP / High Churn Risk" if max_churn >= 0.6 and prof.rank_score >= 80
            else "High Churn Risk" if max_churn >= 0.6
            else "VIP Engaged" if prof.rank_score >= 100 and matched_comments
            else "Linked" if links
            else "LinkedIn Only"
        ),
    }


def global_search(query: str, limit: int = 20) -> dict[str, Any]:
    ql = (query or "").lower().strip()
    if not ql:
        return {"query": query, "linkedin_profiles": [], "facebook_posts": [], "facebook_comments": []}
    with Session(get_engine()) as session:
        li = [
            profile_row_to_dict(p)
            for p in session.exec(select(LinkedInProfile)).all()
            if ql in (p.name or "").lower() or ql in (p.headline or "").lower() or ql in (p.location or "").lower() or ql in (p.about or "").lower()
        ][:limit]
        posts = [
            {"post_id": p.post_id, "message": p.message, "created_time": p.created_time.isoformat(), "engagement_rate": p.engagement_rate}
            for p in session.exec(select(FacebookPost)).all()
            if ql in (p.message or "").lower() or ql in (p.story or "").lower()
        ][:limit]
        comments = [
            {"comment_id": c.comment_id, "post_id": c.post_id, "author_name": c.author_name, "message": c.message, "created_time": c.created_time.isoformat()}
            for c in session.exec(select(FacebookComment)).all()
            if ql in (c.message or "").lower() or ql in (c.author_name or "").lower()
        ][:limit]
    return {"query": query, "linkedin_profiles": li, "facebook_posts": posts, "facebook_comments": comments}


def get_overview() -> dict[str, Any]:
    with Session(get_engine()) as session:
        li_rows = list(session.exec(select(LinkedInProfile)).all())
        posts_count = len(session.exec(select(FacebookPost.post_id)).all())
        comments_count = len(session.exec(select(FacebookComment.comment_id)).all())
        links_confirmed = len(session.exec(select(IdentityLink).where(IdentityLink.status == "confirmed")).all())
        tasks = list(session.exec(select(ScrapeTask)).all())

    field_dist: dict[str, int] = defaultdict(int)
    for r in li_rows:
        field_dist[r.field_category or "General"] += 1

    fb_report = get_report(post_id=None)
    suggestions = suggest_identity_matches()
    top_li = sorted(li_rows, key=lambda x: x.rank_score, reverse=True)[:5]

    return {
        "linkedin": {
            "total_profiles": len(li_rows),
            "sri_lankan_profiles": sum(1 for r in li_rows if r.is_sri_lankan),
            "avg_rank_score": round(sum(r.rank_score for r in li_rows) / len(li_rows), 1) if li_rows else 0.0,
            "avg_completeness": round(sum(r.completeness_score for r in li_rows) / len(li_rows), 1) if li_rows else 0.0,
            "fields": dict(sorted(field_dist.items(), key=lambda x: x[1], reverse=True)),
            "top_profiles": [
                {"id": r.id, "name": r.name, "headline": r.headline, "rank_score": r.rank_score, "tier_label": r.tier_label}
                for r in top_li
            ],
            "queue": {
                "pending": sum(1 for t in tasks if t.status == "pending"),
                "in_progress": sum(1 for t in tasks if t.status == "in_progress"),
                "completed": sum(1 for t in tasks if t.status == "completed"),
                "failed": sum(1 for t in tasks if t.status == "failed"),
            },
            "worker": worker_state(),
        },
        "facebook": {
            "configured": settings.fb_configured,
            "page": get_cached_page(),
            "posts_count": posts_count,
            "comments_count": comments_count,
            "report": fb_report,
        },
        "intelligence": {
            "confirmed_links": links_confirmed,
            "suggested_matches": len(suggestions),
        },
        "analyzer": {
            "configured_backend": settings.ANALYZER_BACKEND,
            "default_preset": settings.ANALYZER_DEFAULT_PRESET,
        },
    }

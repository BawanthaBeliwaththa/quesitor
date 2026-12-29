"""LinkedIn profile persistence, search, Task Bucket queue, ranking & exports."""

from __future__ import annotations

import csv
import io
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlmodel import Session, delete, select

from app.core.config import settings
from app.core.database import get_engine
from app.db.models import AppSetting, IdentityLink, LinkedInProfile, ScrapeJob, ScrapeTask
from app.libs.linkedin.cleaner import (
    clean_profile,
    compute_profile_analytics,
    format_certifications_for_csv,
    format_education_for_csv,
    format_experience_for_csv,
    format_skills_for_csv,
    normalize_url,
    parse_count,
)
from app.libs.linkedin.ranker import rank_profiles, score_profile


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def save_profile_to_db(profile: dict[str, Any], source_name_query: str = "") -> LinkedInProfile | None:
    if not profile or "error" in profile:
        return None
    cleaned = clean_profile(profile)
    url = normalize_url(cleaned.get("profile_url", ""))
    if not url:
        return None
    cleaned["profile_url"] = url

    scoring = score_profile(cleaned)
    analytics = scoring["analytics"]
    tier = scoring["tier"]

    with Session(get_engine()) as session:
        existing = session.exec(select(LinkedInProfile).where(LinkedInProfile.profile_url == url)).first()
        now = _utcnow()
        if existing:
            row = existing
        else:
            row = LinkedInProfile(profile_url=url, scraped_at=now)
            session.add(row)

        row.name = cleaned.get("name", "")
        row.headline = cleaned.get("headline", "")
        row.location = cleaned.get("location", "")
        row.connections = cleaned.get("connections", "")
        row.connections_count = parse_count(cleaned.get("connections"))
        row.followers = cleaned.get("followers", "")
        row.followers_count = parse_count(cleaned.get("followers"))
        row.pronouns = cleaned.get("pronouns", "")
        row.is_verified = bool(cleaned.get("is_verified", False))
        row.open_to_work = bool(cleaned.get("open_to_work", False))
        row.is_hiring = bool(cleaned.get("is_hiring", False))
        row.is_sri_lankan = bool(scoring["is_sri_lankan"])
        row.field_category = scoring["field_category"]
        row.career_level = analytics["career_level"]
        row.total_experience_years = float(analytics["total_experience_years"])
        row.completeness_score = float(analytics["completeness_score"])
        row.rank_score = float(scoring["total_score"])
        row.profile_strength = float(scoring["profile_strength"])
        row.field_follower_score = float(scoring["field_follower_score"])
        row.tier_label = tier["label"]
        row.profile_picture = cleaned.get("profile_picture", "")
        row.banner_picture = cleaned.get("banner_picture", "")
        row.about = cleaned.get("about", "")
        row.data_json = cleaned
        row.analytics_json = {**analytics, "breakdown": scoring["breakdown"], "tier": tier}
        if source_name_query:
            row.source_name_query = source_name_query.lower().strip()
        row.updated_at = now
        session.commit()
        session.refresh(row)
        return row


def profile_row_to_dict(row: LinkedInProfile) -> dict[str, Any]:
    return {
        "id": row.id,
        "profile_url": row.profile_url,
        "name": row.name,
        "headline": row.headline,
        "location": row.location,
        "connections": row.connections,
        "connections_count": row.connections_count,
        "followers": row.followers,
        "followers_count": row.followers_count,
        "pronouns": row.pronouns,
        "is_verified": row.is_verified,
        "open_to_work": row.open_to_work,
        "is_hiring": row.is_hiring,
        "is_sri_lankan": row.is_sri_lankan,
        "field_category": row.field_category,
        "career_level": row.career_level,
        "total_experience_years": row.total_experience_years,
        "completeness_score": row.completeness_score,
        "rank_score": row.rank_score,
        "profile_strength": row.profile_strength,
        "field_follower_score": row.field_follower_score,
        "tier_label": row.tier_label,
        "profile_picture": row.profile_picture,
        "banner_picture": row.banner_picture,
        "about": row.about,
        "profile": row.data_json,
        "analytics": row.analytics_json,
        "scraped_at": row.scraped_at.isoformat() if row.scraped_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


def list_profiles(
    query: str = "",
    field_category: str = "",
    sri_lanka_only: bool = False,
    limit: int = 200,
) -> list[dict[str, Any]]:
    with Session(get_engine()) as session:
        stmt = select(LinkedInProfile).order_by(LinkedInProfile.rank_score.desc())
        if sri_lanka_only:
            stmt = stmt.where(LinkedInProfile.is_sri_lankan == True)  # noqa: E712
        if field_category:
            stmt = stmt.where(LinkedInProfile.field_category == field_category)
        rows = list(session.exec(stmt.limit(limit)).all())
    if query:
        ql = query.lower().strip()
        rows = [
            r for r in rows
            if ql in (r.name or "").lower()
            or ql in (r.headline or "").lower()
            or ql in (r.location or "").lower()
            or ql in (r.about or "").lower()
            or ql in str(r.data_json.get("skills", [])).lower()
            or ql in (r.source_name_query or "").lower()
        ]
    return [profile_row_to_dict(r) for r in rows]


def get_profile_by_id(profile_id: int) -> dict[str, Any] | None:
    with Session(get_engine()) as session:
        row = session.get(LinkedInProfile, profile_id)
        return profile_row_to_dict(row) if row else None


def delete_profile_by_id(profile_id: int) -> bool:
    with Session(get_engine()) as session:
        row = session.get(LinkedInProfile, profile_id)
        if not row:
            return False
        session.exec(delete(IdentityLink).where(IdentityLink.linkedin_profile_id == profile_id))
        session.delete(row)
        session.commit()
        return True


def clear_all_profiles() -> int:
    with Session(get_engine()) as session:
        session.exec(delete(IdentityLink))
        rows = session.exec(select(LinkedInProfile)).all()
        count = len(rows)
        session.exec(delete(LinkedInProfile))
        session.commit()
        return count


def profiles_to_csv(profiles: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    cols = [
        "name", "headline", "location", "field_category", "career_level",
        "total_experience_years", "rank_score", "tier_label", "completeness_score",
        "connections_count", "followers_count", "is_verified", "open_to_work",
        "is_hiring", "is_sri_lankan", "profile_url", "experience", "education",
        "skills", "certifications", "projects_count", "publications_count", "activity_posts_count",
    ]
    writer = csv.DictWriter(buf, fieldnames=cols)
    writer.writeheader()
    for item in profiles:
        p = item.get("profile") if "profile" in item and isinstance(item["profile"], dict) else item
        an = item.get("analytics") or compute_profile_analytics(p)
        writer.writerow(
            {
                "name": p.get("name", ""),
                "headline": p.get("headline", ""),
                "location": p.get("location", ""),
                "field_category": item.get("field_category", ""),
                "career_level": an.get("career_level", ""),
                "total_experience_years": an.get("total_experience_years", 0),
                "rank_score": item.get("rank_score", ""),
                "tier_label": item.get("tier_label", ""),
                "completeness_score": an.get("completeness_score", 0),
                "connections_count": an.get("connections_count", 0),
                "followers_count": an.get("followers_count", 0),
                "is_verified": p.get("is_verified", False),
                "open_to_work": p.get("open_to_work", False),
                "is_hiring": p.get("is_hiring", False),
                "is_sri_lankan": item.get("is_sri_lankan", False),
                "profile_url": p.get("profile_url", ""),
                "experience": format_experience_for_csv(p.get("experience", [])),
                "education": format_education_for_csv(p.get("qualifications", [])),
                "skills": format_skills_for_csv(p.get("skills", [])),
                "certifications": format_certifications_for_csv(p.get("certifications", [])),
                "projects_count": len(p.get("projects", [])),
                "publications_count": len(p.get("publications", [])),
                "activity_posts_count": len(p.get("activity_posts", [])),
            }
        )
    return buf.getvalue()


def rank_db_profiles(sri_lanka_only: bool = False) -> list[dict[str, Any]]:
    rows = list_profiles(sri_lanka_only=sri_lanka_only, limit=1000)
    raw_profiles = [r["profile"] for r in rows]
    return rank_profiles(raw_profiles, sri_lanka_only=sri_lanka_only)


# ── Task Bucket & Jobs Persistence ──────────────────────────────────────────


def add_bucket_tasks(
    queries: list[str],
    task_type: str = "search",
    bulk_return_code: str | None = None,
    extra_params: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    created: list[dict[str, Any]] = []
    with Session(get_engine()) as session:
        for raw_q in queries:
            q = str(raw_q).strip()
            if not q:
                continue
            is_url = q.startswith("http") or "linkedin.com/in/" in q
            t_type = "url" if is_url else task_type
            tid = str(uuid.uuid4())
            task = ScrapeTask(
                id=tid,
                query=q,
                task_type=t_type,
                search_params_json=extra_params or {"first_name": q, "last_name": "", "company": "", "max_results": 5},
                status="pending",
                bulk_return_code=bulk_return_code,
                lookup_name=q.lower(),
                result_url=q if is_url else "",
            )
            session.add(task)
            created.append(task_to_dict(task))
        session.commit()
    return created


def task_to_dict(t: ScrapeTask) -> dict[str, Any]:
    return {
        "id": t.id,
        "query": t.query,
        "type": t.task_type,
        "search_params": t.search_params_json,
        "status": t.status,
        "bulk_return_code": t.bulk_return_code,
        "lookup_name": t.lookup_name,
        "result_name": t.result_name,
        "result_url": t.result_url,
        "profiles_found": t.profiles_found,
        "error": t.error,
        "added_at": t.added_at.isoformat() if t.added_at else None,
        "started_at": t.started_at.isoformat() if t.started_at else None,
        "completed_at": t.completed_at.isoformat() if t.completed_at else None,
    }


def list_bucket_tasks() -> list[dict[str, Any]]:
    with Session(get_engine()) as session:
        rows = session.exec(select(ScrapeTask).order_by(ScrapeTask.added_at.desc())).all()
        return [task_to_dict(r) for r in rows]


def remove_bucket_task(task_id: str) -> bool:
    with Session(get_engine()) as session:
        row = session.get(ScrapeTask, task_id)
        if not row or row.status == "in_progress":
            return False
        session.delete(row)
        session.commit()
        return True


def clear_finished_tasks() -> int:
    with Session(get_engine()) as session:
        rows = session.exec(select(ScrapeTask).where(ScrapeTask.status.in_(["completed", "failed"]))).all()
        cnt = len(rows)
        for r in rows:
            session.delete(r)
        session.commit()
        return cnt


def get_bucket_config() -> dict[str, Any]:
    with Session(get_engine()) as session:
        row = session.get(AppSetting, "bucket_config")
        if row and row.value_json:
            return row.value_json
    return {"rest_seconds": settings.SCRAPER_REST_SECONDS}


def update_bucket_config(rest_seconds: int) -> dict[str, Any]:
    cfg = {"rest_seconds": max(0, min(600, int(rest_seconds)))}
    with Session(get_engine()) as session:
        row = session.get(AppSetting, "bucket_config")
        if row:
            row.value_json = cfg
            row.updated_at = _utcnow()
        else:
            row = AppSetting(key="bucket_config", value_json=cfg, updated_at=_utcnow())
            session.add(row)
        session.commit()
    return cfg


def create_job(return_code: str, query: str = "", is_bulk: bool = False) -> ScrapeJob:
    with Session(get_engine()) as session:
        job = ScrapeJob(return_code=return_code, query=query, is_bulk=is_bulk, status="pending")
        session.add(job)
        session.commit()
        session.refresh(job)
        return job


def update_job(return_code: str, status: str, results: list[dict[str, Any]] | None = None, error: str | None = None) -> None:
    with Session(get_engine()) as session:
        job = session.get(ScrapeJob, return_code)
        if not job:
            return
        job.status = status
        if results is not None:
            job.results_json = results
            job.profiles_count = len(results)
        if error is not None:
            job.error = error
        job.updated_at = _utcnow()
        session.commit()


def get_job(return_code: str) -> dict[str, Any] | None:
    with Session(get_engine()) as session:
        job = session.get(ScrapeJob, return_code)
        if not job:
            return None
        return {
            "return_code": job.return_code,
            "query": job.query,
            "is_bulk": job.is_bulk,
            "status": job.status,
            "profiles_count": job.profiles_count,
            "profiles": job.results_json,
            "error": job.error,
            "created_at": job.created_at.isoformat(),
            "updated_at": job.updated_at.isoformat(),
        }


def reset_stale_tasks() -> int:
    with Session(get_engine()) as session:
        rows = session.exec(select(ScrapeTask).where(ScrapeTask.status == "in_progress")).all()
        for r in rows:
            r.status = "failed"
            r.error = "Interrupted by server restart"
            r.completed_at = _utcnow()
        session.commit()
        return len(rows)

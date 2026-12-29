"""Upgraded LinkedIn profile cleaner, normalizer & derived career analytics."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}

_DATE_RANGE_RE = re.compile(
    r"(?:(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+)?(\d{4})"
    r"\s*(?:-|–|—|to)\s*"
    r"(Present|Current|Now|(?:(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+)?(\d{4}))",
    re.I,
)

_COUNT_RE = re.compile(r"(\d+(?:[.,]\d+)?)\s*([km]?)\+?", re.I)

_SOCIAL_PATTERNS: dict[str, re.Pattern[str]] = {
    "facebook": re.compile(r"https?://(?:www\.|m\.|mbasic\.)?facebook\.com/[A-Za-z0-9._\-/?=]+", re.I),
    "github": re.compile(r"https?://(?:www\.)?github\.com/[A-Za-z0-9_\-]+", re.I),
    "twitter": re.compile(r"https?://(?:www\.)?(?:twitter|x)\.com/[A-Za-z0-9_]+", re.I),
    "instagram": re.compile(r"https?://(?:www\.)?instagram\.com/[A-Za-z0-9_.]+", re.I),
    "youtube": re.compile(r"https?://(?:www\.)?youtube\.com/(?:@|channel/|c/|user/)?[A-Za-z0-9_\-]+", re.I),
    "email": re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"),
}

_EXTENDED_LIST_FIELDS = (
    "featured",
    "projects",
    "publications",
    "courses",
    "organizations",
    "patents",
    "test_scores",
    "interests",
    "activity_posts",
)

_SENIORITY_RULES = [
    ("Executive", re.compile(r"\b(ceo|cto|coo|cfo|cio|cmo|founder|co-founder|president|managing director|vp|vice president|chief)\b", re.I)),
    ("Lead / Principal", re.compile(r"\b(principal|staff|lead|head of|director|architect|engineering manager)\b", re.I)),
    ("Senior", re.compile(r"\b(senior|sr\.?|manager|specialist|consultant)\b", re.I)),
    ("Mid-Level", re.compile(r"\b(engineer|developer|analyst|designer|officer|executive|associate|coordinator)\b", re.I)),
    ("Junior", re.compile(r"\b(junior|jr\.?|trainee|intern|graduate|entry)\b", re.I)),
    ("Student", re.compile(r"\b(student|undergrad|undergraduate|bsc|b\.sc|m\.sc|candidate)\b", re.I)),
]


def parse_count(raw: Any) -> int:
    """Parse LinkedIn count strings like '500+ connections', '1.2K followers', or '2,340'."""
    if isinstance(raw, (int, float)):
        return max(0, int(raw))
    if not raw:
        return 0
    s = str(raw).replace(",", "").strip()
    m = _COUNT_RE.search(s)
    if not m:
        return 0
    val = float(m.group(1))
    suffix = m.group(2).lower()
    if suffix == "k":
        val *= 1_000
    elif suffix == "m":
        val *= 1_000_000
    return max(0, int(val))


def skill_name(item: Any) -> str:
    if isinstance(item, str):
        return item.strip()
    if isinstance(item, dict):
        return str(item.get("skill") or item.get("name") or "").strip()
    return ""


def normalize_url(url: str) -> str:
    if not url:
        return ""
    u = url.strip().split("?")[0].rstrip("/")
    return u


def _clean_empty(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, str):
        s = value.strip()
        if s.lower() in ("", "none", "null", "n/a", "na"):
            return None
        return s
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            cv = _clean_empty(v)
            if cv is not None and cv != [] and cv != {}:
                out[k] = cv
        return out
    if isinstance(value, list):
        out_l = []
        for item in value:
            cv = _clean_empty(item)
            if cv is not None and cv != [] and cv != {}:
                out_l.append(cv)
        return out_l
    return value


def _dedupe_list_of_dicts(items: list[Any], key_fields: tuple[str, ...]) -> list[Any]:
    seen: set[str] = set()
    out: list[Any] = []
    for item in items:
        if isinstance(item, dict):
            sig = "|".join(str(item.get(f, "")).strip().lower() for f in key_fields)
            if not sig.replace("|", ""):
                sig = str(sorted(item.items())).lower()
        else:
            sig = str(item).strip().lower()
        if sig and sig not in seen:
            seen.add(sig)
            out.append(item)
    return out


def clean_profile(profile: dict[str, Any]) -> dict[str, Any]:
    """Normalize both legacy linkedin_module keys and new extended sections without dropping valid data."""
    if not isinstance(profile, dict):
        return {}

    p = dict(profile)
    # Harmonize experience/experiences and qualifications/education aliases
    exp = p.get("experience") or p.get("experiences") or []
    edu = p.get("qualifications") or p.get("education") or []
    p["experience"] = _dedupe_list_of_dicts(exp if isinstance(exp, list) else [], ("title", "company", "duration"))
    p["qualifications"] = _dedupe_list_of_dicts(edu if isinstance(edu, list) else [], ("institution", "degree", "dates"))

    # Keep skills as deduplicated normalized entries (preserve dict w/ endorsements if available)
    raw_skills = p.get("skills") or []
    seen_skills: set[str] = set()
    norm_skills: list[dict[str, Any]] = []
    for s in raw_skills:
        nm = skill_name(s)
        if not nm or nm.lower() in seen_skills:
            continue
        seen_skills.add(nm.lower())
        if isinstance(s, dict):
            entry = {k: v for k, v in s.items() if v not in (None, "")}
            entry["skill"] = nm
            norm_skills.append(entry)
        else:
            norm_skills.append({"skill": nm})
    p["skills"] = norm_skills

    # Deduplicate standard sections
    for field, keys in (
        ("certifications", ("name", "issuer")),
        ("languages", ("language",)),
        ("volunteer", ("role", "organization")),
        ("honors", ("title", "issuer")),
        ("recommendations", ("recommender", "text")),
        ("featured", ("title", "url")),
        ("projects", ("title", "dates")),
        ("publications", ("title", "publisher")),
        ("courses", ("name", "number")),
        ("organizations", ("name", "role")),
        ("patents", ("title", "number")),
        ("test_scores", ("name", "score")),
        ("interests", ("name", "category")),
        ("activity_posts", ("text", "date")),
    ):
        val = p.get(field)
        if isinstance(val, list):
            p[field] = _dedupe_list_of_dicts(val, keys)
        else:
            p[field] = []

    p["profile_url"] = normalize_url(str(p.get("profile_url") or ""))
    p["name"] = str(p.get("name") or "").strip()
    p["headline"] = str(p.get("headline") or "").strip()
    p["location"] = str(p.get("location") or "").strip()
    p["about"] = str(p.get("about") or "").strip()
    p["connections"] = str(p.get("connections") or "").strip()
    p["followers"] = str(p.get("followers") or "").strip()
    p["pronouns"] = str(p.get("pronouns") or "").strip()
    p["profile_picture"] = str(p.get("profile_picture") or "").strip()
    p["banner_picture"] = str(p.get("banner_picture") or "").strip()
    p["custom_link"] = str(p.get("custom_link") or "").strip()
    p["mutual_connections"] = str(p.get("mutual_connections") or "").strip()
    p["is_verified"] = bool(p.get("is_verified", False))
    p["open_to_work"] = bool(p.get("open_to_work", False))
    p["is_hiring"] = bool(p.get("is_hiring", False))
    p["contact_info"] = p.get("contact_info") if isinstance(p.get("contact_info"), dict) else {}
    p["current_job"] = p.get("current_job") if isinstance(p.get("current_job"), dict) else {}
    if not p["current_job"] and p["experience"]:
        p["current_job"] = p["experience"][0]
    p["scraped_at"] = p.get("scraped_at") or datetime.now().isoformat()

    # Clean empty strings inside nested dicts while preserving top-level schema keys
    for k in list(p.keys()):
        if isinstance(p[k], list):
            p[k] = [_clean_empty(item) for item in p[k] if _clean_empty(item)]
    return p


def _parse_experience_intervals(experiences: list[dict[str, Any]]) -> tuple[float, float]:
    """Compute merged total years of experience (no double-counting overlaps) & avg tenure in months."""
    now = datetime.now()
    now_m = now.year * 12 + now.month
    intervals: list[tuple[int, int]] = []
    tenures: list[int] = []

    for exp in experiences:
        dur = str(exp.get("duration") or "")
        m = _DATE_RANGE_RE.search(dur)
        if not m:
            continue
        start_mon = _MONTHS.get((m.group(1) or "jan").lower()[:3], 1)
        start_yr = int(m.group(2))
        end_token = (m.group(3) or "").lower()
        if any(tok in end_token for tok in ("present", "current", "now")):
            end_yr, end_mon = now.year, now.month
        else:
            end_mon = _MONTHS.get((m.group(4) or "dec").lower()[:3], 12)
            end_yr = int(m.group(5))

        start_idx = start_yr * 12 + start_mon
        end_idx = max(start_idx, end_yr * 12 + end_mon)
        span = max(1, end_idx - start_idx)
        if 1970 * 12 <= start_idx <= now_m + 12 and span <= 600:
            intervals.append((start_idx, min(end_idx, now_m)))
            tenures.append(span)

    if not intervals:
        return 0.0, 0.0

    intervals.sort()
    merged: list[tuple[int, int]] = [intervals[0]]
    for s, e in intervals[1:]:
        ls, le = merged[-1]
        if s <= le:
            merged[-1] = (ls, max(le, e))
        else:
            merged.append((s, e))

    total_months = sum(max(1, e - s) for s, e in merged)
    avg_tenure = sum(tenures) / len(tenures) if tenures else 0.0
    return round(total_months / 12.0, 1), round(avg_tenure, 1)


def detect_career_level(profile: dict[str, Any], total_years: float) -> str:
    headline = str(profile.get("headline") or "")
    current_title = str((profile.get("current_job") or {}).get("title") or "")
    text = f"{current_title} | {headline}"

    for level, pattern in _SENIORITY_RULES:
        if pattern.search(text):
            return level

    if total_years >= 10:
        return "Lead / Principal"
    if total_years >= 5:
        return "Senior"
    if total_years >= 2:
        return "Mid-Level"
    if total_years > 0:
        return "Junior"
    return "Unknown"


def extract_social_handles(profile: dict[str, Any]) -> dict[str, list[str]]:
    """Scan about, contact_info, custom_link, featured & activity_posts for cross-platform handles."""
    blobs: list[str] = [
        str(profile.get("about") or ""),
        str(profile.get("custom_link") or ""),
        str(profile.get("contact_info") or ""),
    ]
    for item in profile.get("featured") or []:
        if isinstance(item, dict):
            blobs.append(f"{item.get('url', '')} {item.get('title', '')} {item.get('description', '')}")
    for item in profile.get("activity_posts") or []:
        if isinstance(item, dict):
            blobs.append(str(item.get("text") or ""))
    haystack = "\n".join(blobs)

    handles: dict[str, list[str]] = {}
    for platform, pat in _SOCIAL_PATTERNS.items():
        found = sorted(set(m.group(0).rstrip(".,;)") for m in pat.finditer(haystack)))
        if found:
            handles[platform] = found
    return handles


def compute_activity_summary(posts: list[dict[str, Any]]) -> dict[str, Any]:
    if not posts:
        return {"post_count": 0, "total_reactions": 0, "avg_reactions": 0.0, "total_comments": 0, "avg_comments": 0.0, "top_hashtags": []}
    total_r = 0
    total_c = 0
    tag_counts: dict[str, int] = {}
    for post in posts:
        total_r += parse_count(post.get("reactions", 0))
        total_c += parse_count(post.get("comments", 0))
        text = str(post.get("text") or "")
        for tag in re.findall(r"#([A-Za-z0-9_]+)", text):
            tl = tag.lower()
            tag_counts[tl] = tag_counts.get(tl, 0) + 1
    n = len(posts)
    top_tags = [{"tag": f"#{k}", "count": v} for k, v in sorted(tag_counts.items(), key=lambda x: x[1], reverse=True)[:10]]
    return {
        "post_count": n,
        "total_reactions": total_r,
        "avg_reactions": round(total_r / n, 1),
        "total_comments": total_c,
        "avg_comments": round(total_c / n, 1),
        "top_hashtags": top_tags,
    }


def compute_profile_analytics(profile: dict[str, Any]) -> dict[str, Any]:
    """Compute derived career, social, and completeness analytics for any profile."""
    p = clean_profile(profile)
    exp = p.get("experience", [])
    total_years, avg_tenure_months = _parse_experience_intervals(exp)
    career_level = detect_career_level(p, total_years)
    social_handles = extract_social_handles(p)
    activity_summary = compute_activity_summary(p.get("activity_posts", []))

    checklist = {
        "name": bool(p.get("name")),
        "headline": bool(p.get("headline")),
        "location": bool(p.get("location")),
        "profile_picture": bool(p.get("profile_picture")),
        "about": bool(p.get("about")),
        "experience": bool(exp),
        "education": bool(p.get("qualifications")),
        "skills": bool(p.get("skills")),
        "certifications": bool(p.get("certifications")),
        "languages": bool(p.get("languages")),
        "volunteer": bool(p.get("volunteer")),
        "honors": bool(p.get("honors")),
        "recommendations": bool(p.get("recommendations")),
        "featured": bool(p.get("featured")),
        "projects": bool(p.get("projects")),
        "contact_info": bool(p.get("contact_info")),
        "activity_posts": bool(p.get("activity_posts")),
        "followers": parse_count(p.get("followers")) > 0,
    }
    present = sum(1 for v in checklist.values() if v)
    completeness = round(present / len(checklist) * 100.0, 1)

    return {
        "total_experience_years": total_years,
        "avg_tenure_months": avg_tenure_months,
        "roles_count": len(exp),
        "companies_count": len({str(e.get("company") or "").strip().lower() for e in exp if e.get("company")}),
        "education_count": len(p.get("qualifications", [])),
        "skills_count": len(p.get("skills", [])),
        "certifications_count": len(p.get("certifications", [])),
        "projects_count": len(p.get("projects", [])),
        "publications_count": len(p.get("publications", [])),
        "featured_count": len(p.get("featured", [])),
        "recommendations_count": len(p.get("recommendations", [])),
        "connections_count": parse_count(p.get("connections")),
        "followers_count": parse_count(p.get("followers")),
        "career_level": career_level,
        "completeness_score": completeness,
        "sections_present": [k for k, v in checklist.items() if v],
        "sections_missing": [k for k, v in checklist.items() if not v],
        "detected_social_handles": social_handles,
        "activity_summary": activity_summary,
        "top_skills": [skill_name(s) for s in p.get("skills", [])[:12]],
    }


def format_experience_for_csv(exp_list: list[dict[str, Any]]) -> str:
    parts = []
    for e in exp_list or []:
        t = e.get("title", "")
        c = e.get("company", "")
        d = e.get("duration", "")
        parts.append(" | ".join(x for x in (t, c, d) if x))
    return "; ".join(parts)


def format_education_for_csv(edu_list: list[dict[str, Any]]) -> str:
    parts = []
    for e in edu_list or []:
        i = e.get("institution", "")
        deg = e.get("degree", "")
        dt = e.get("dates", "")
        parts.append(" | ".join(x for x in (i, deg, dt) if x))
    return "; ".join(parts)


def format_skills_for_csv(skills: list[Any]) -> str:
    return ", ".join(filter(None, (skill_name(s) for s in skills or [])))


def format_certifications_for_csv(certs: list[dict[str, Any]]) -> str:
    parts = []
    for c in certs or []:
        nm = c.get("name", "")
        iss = c.get("issuer", "")
        parts.append(" - ".join(x for x in (nm, iss) if x))
    return "; ".join(parts)

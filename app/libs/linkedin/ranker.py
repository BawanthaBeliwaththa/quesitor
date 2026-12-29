"""Upgraded LinkedIn Profile Ranker — supports both Sri Lankan & Global modes."""

from __future__ import annotations

from typing import Any

from app.libs.linkedin.cleaner import (
    clean_profile,
    compute_profile_analytics,
    parse_count,
    skill_name,
)

SL_KEYWORDS: list[str] = [
    "sri lanka", "srilanka", "colombo", "kandy", "galle", "negombo",
    "jaffna", "trincomalee", "batticaloa", "ratnapura", "kurunegala",
    "anuradhapura", "polonnaruwa", "badulla", "matara", "hambantota",
    "nuwara eliya", "kegalle", "kalutara", "gampaha", "puttalam",
    "mannar", "vavuniya", "mullaitivu", "kilinochchi", "ampara",
    "moneragala", "matale", "dehiwala", "maharagama", "moratuwa", "lk",
]

FIELD_CATEGORIES: dict[str, list[str]] = {
    "Software & IT": [
        "software", "developer", "engineer", "devops", "cloud", "sre",
        "backend", "frontend", "fullstack", "full stack", "data engineer",
        "machine learning", "ai", "artificial intelligence", "cyber",
        "security", "qa", "python", "java", "javascript", "typescript",
        "react", "angular", "node", "aws", "azure", "gcp", "docker", "kubernetes",
    ],
    "Data & Analytics": [
        "data science", "data analyst", "business intelligence", "analytics",
        "tableau", "power bi", "sql", "database", "etl", "data warehouse",
        "big data", "spark", "hadoop", "nlp", "statistics",
    ],
    "Finance & Banking": [
        "finance", "financial", "banking", "bank", "accountant", "accounting",
        "cfo", "treasury", "investment", "equity", "audit", "risk",
        "actuar", "insurance", "fintech",
    ],
    "Marketing & Sales": [
        "marketing", "digital marketing", "seo", "sem", "social media",
        "brand", "content", "growth", "sales", "business development",
        "account manager", "crm",
    ],
    "Telecom & Networking": [
        "telecom", "telecommunications", "network", "rf engineer", "5g", "4g",
        "lte", "fiber", "broadband", "mobitel", "dialog", "airtel", "hutch", "slt",
    ],
    "Healthcare & Medicine": [
        "doctor", "physician", "nurse", "medical", "health", "hospital",
        "pharma", "dentist", "surgeon", "therapist", "clinical",
    ],
    "Education & Research": [
        "teacher", "lecturer", "professor", "academic", "research",
        "scientist", "education", "curriculum", "tutor", "phd",
    ],
    "Engineering & Manufacturing": [
        "civil", "mechanical", "electrical", "structural", "manufacturing",
        "production", "quality control", "supply chain", "logistics",
        "procurement", "erp",
    ],
    "Design & Creative": [
        "designer", "graphic", "ux", "ui", "product design", "creative",
        "illustrator", "animator", "film", "video", "photography",
    ],
    "Legal & Compliance": [
        "lawyer", "attorney", "legal", "counsel", "compliance", "paralegal", "law",
    ],
    "Management & Leadership": [
        "ceo", "cto", "coo", "vp", "director", "manager", "head of",
        "president", "founder", "co-founder", "executive", "leadership",
    ],
    "HR & People": [
        "human resource", "hr ", "talent", "recruiter", "recruitment",
        "people operations", "training", "l&d",
    ],
}

WEIGHTS = {
    "has_headline": 8,
    "headline_length": 4,
    "has_about": 8,
    "about_length": 6,
    "experience_count": 14,
    "experience_quality": 8,
    "education_count": 7,
    "skills_count": 10,
    "certifications": 7,
    "featured": 5,
    "projects_pubs": 5,
    "connections_known": 6,
    "profile_photo": 4,
    "recommendations": 4,
    "volunteer": 2,
    "languages": 2,
    "field_match_followers": 50,
}


def is_sri_lankan(profile: dict[str, Any]) -> bool:
    haystack = " ".join(
        [
            str(profile.get("location") or ""),
            str(profile.get("headline") or ""),
            str(profile.get("about") or ""),
        ]
    ).lower()
    return any(kw in haystack for kw in SL_KEYWORDS)


def detect_field_category(profile: dict[str, Any]) -> str:
    exps = profile.get("experience") or profile.get("experiences") or []
    skills = profile.get("skills") or []
    text = " ".join(
        [
            str(profile.get("headline") or "").lower(),
            str(profile.get("about") or "").lower(),
            " ".join(skill_name(s).lower() for s in skills),
            " ".join(f"{e.get('title', '')} {e.get('company', '')}".lower() for e in exps if isinstance(e, dict)),
        ]
    )
    scores: dict[str, int] = {}
    for category, keywords in FIELD_CATEGORIES.items():
        hits = sum(1 for kw in keywords if kw in text)
        if hits:
            scores[category] = hits
    return max(scores, key=scores.get) if scores else "General"


def _experience_quality_score(experiences: list[dict[str, Any]]) -> float:
    total = 0.0
    for exp in experiences or []:
        if not isinstance(exp, dict):
            continue
        desc = str(exp.get("description") or "")
        dur = str(exp.get("duration") or "")
        if len(desc) > 80:
            total += 2.0
        elif desc:
            total += 1.0
        if dur:
            total += 0.5
    return min(total, WEIGHTS["experience_quality"])


def get_score_tier(score: float) -> dict[str, str]:
    if score >= 120:
        return {"label": "Elite", "color": "#8b5cf6", "icon": "crown"}
    if score >= 100:
        return {"label": "Expert", "color": "#10b981", "icon": "star"}
    if score >= 80:
        return {"label": "Strong", "color": "#3b82f6", "icon": "thumbs-up"}
    if score >= 60:
        return {"label": "Moderate", "color": "#f59e0b", "icon": "trending-up"}
    return {"label": "Beginner", "color": "#64748b", "icon": "sprout"}


def score_profile(profile: dict[str, Any]) -> dict[str, Any]:
    """Score a LinkedIn profile on a 0–150 scale and return analytics & breakdown."""
    p = clean_profile(profile)
    analytics = compute_profile_analytics(p)
    breakdown: dict[str, float] = {}

    headline = p.get("headline", "")
    about = p.get("about", "")
    exps = p.get("experience", [])
    edus = p.get("qualifications", [])
    skills = p.get("skills", [])
    certs = p.get("certifications", [])
    featured = p.get("featured", [])
    projects_pubs = p.get("projects", []) + p.get("publications", []) + p.get("patents", [])
    recs = p.get("recommendations", [])
    volunteer = p.get("volunteer", [])
    langs = p.get("languages", [])
    conn_num = parse_count(p.get("connections"))
    follower_num = parse_count(p.get("followers"))
    reach_num = max(conn_num, follower_num)

    breakdown["has_headline"] = WEIGHTS["has_headline"] if headline else 0
    breakdown["headline_length"] = round(min(len(headline) / 120 * WEIGHTS["headline_length"], WEIGHTS["headline_length"]), 2)
    breakdown["has_about"] = WEIGHTS["has_about"] if about else 0
    breakdown["about_length"] = round(min(len(about) / 800 * WEIGHTS["about_length"], WEIGHTS["about_length"]), 2)
    breakdown["experience_count"] = min(len(exps) * 2.8, WEIGHTS["experience_count"])
    breakdown["experience_quality"] = round(_experience_quality_score(exps), 2)
    breakdown["education_count"] = min(len(edus) * 3.5, WEIGHTS["education_count"])
    breakdown["skills_count"] = min(len(skills), WEIGHTS["skills_count"])
    breakdown["certifications"] = min(len(certs) * 2, WEIGHTS["certifications"])
    breakdown["featured"] = WEIGHTS["featured"] if featured else 0
    breakdown["projects_pubs"] = min(len(projects_pubs) * 2.5, WEIGHTS["projects_pubs"])
    breakdown["connections_known"] = WEIGHTS["connections_known"] if reach_num >= 500 else round(reach_num / 500 * WEIGHTS["connections_known"], 2)
    # Only award photo bonus when an actual profile picture URL exists (improved over V3 baseline!)
    breakdown["profile_photo"] = WEIGHTS["profile_photo"] if p.get("profile_picture") else 0
    breakdown["recommendations"] = round(min(len(recs) * 2.0, WEIGHTS["recommendations"]), 2)
    breakdown["volunteer"] = WEIGHTS["volunteer"] if volunteer else 0
    breakdown["languages"] = min(len(langs) * 1.0, WEIGHTS["languages"])

    profile_strength = round(min(sum(breakdown.values()), 100.0), 2)

    field_category = detect_field_category(p)
    field_text = " ".join([headline.lower(), about.lower(), " ".join(skill_name(s).lower() for s in skills)])
    kws = FIELD_CATEGORIES.get(field_category, [])
    hit_ratio = sum(1 for kw in kws if kw in field_text) / max(len(kws), 1)
    conn_ratio = min(reach_num / 1000.0, 1.0)
    field_score = round(WEIGHTS["field_match_followers"] * (0.6 * conn_ratio + 0.4 * hit_ratio), 2)
    breakdown["field_match_followers"] = field_score

    total = round(profile_strength + field_score, 2)
    return {
        "total_score": total,
        "profile_strength": profile_strength,
        "field_follower_score": field_score,
        "field_category": field_category,
        "is_sri_lankan": is_sri_lankan(p),
        "connections_count": conn_num,
        "followers_count": follower_num,
        "breakdown": breakdown,
        "analytics": analytics,
        "tier": get_score_tier(total),
    }


def rank_profiles(profiles: list[dict[str, Any]], sri_lanka_only: bool = True) -> list[dict[str, Any]]:
    results = []
    for profile in profiles:
        scoring = score_profile(profile)
        if sri_lanka_only and not scoring["is_sri_lankan"]:
            continue
        results.append(
            {
                "profile": profile,
                "scoring": scoring,
                "tier": scoring["tier"],
            }
        )
    results.sort(key=lambda x: x["scoring"]["total_score"], reverse=True)
    for idx, item in enumerate(results, 1):
        item["rank"] = idx
    return results


# Backward-compatibility alias for linkedin_module
def rank_sri_lankan_profiles(profiles: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return rank_profiles(profiles, sri_lanka_only=True)

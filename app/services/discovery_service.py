"""Authorized Public-Information Discovery & Identity-Matching Service.

Design principles:
- Searches ONLY authorized internal databases and permitted public APIs.
- NEVER scrapes private/login-gated profiles, NEVER queries breach databases,
  NEVER bypasses authentication, CAPTCHAs, or rate limits.
- Every finding carries a direct source URL, retrieval UTC timestamp, documented
  confidence score, and match level ('verified' | 'possible' | 'uncertain').
- Never automatically assumes two records belong to the same person.
- Raw phone numbers are hashed with SHA-256 before writing audit logs.
"""

from __future__ import annotations

import hashlib
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from difflib import SequenceMatcher
from typing import Any

import requests
from sqlmodel import Session, select

from app.core.database import get_engine
from app.db.models import (
    AuthorizedRecord,
    FacebookComment,
    LinkedInProfile,
    SearchAuditLog,
)

USER_AGENT = "Quesitor-Discovery/1.0 (+authorized-public-research)"
TIMEOUT = 18


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso_now() -> str:
    return _utcnow().isoformat()


# ── Normalization Helpers ───────────────────────────────────────────────────


def normalize_name(name: str) -> str:
    cleaned = re.sub(r"[^a-z0-9\s]", " ", (name or "").lower())
    return " ".join(cleaned.split())


def normalize_phone(raw_phone: str | None, default_region: str = "LK") -> dict[str, Any]:
    """Normalize international phone numbers via libphonenumber (`phonenumbers`) when installed,
    with a deterministic E.164 fallback."""
    if not raw_phone or not raw_phone.strip():
        return {"raw": "", "e164": None, "valid": False, "engine": "none"}

    raw = raw_phone.strip()
    try:
        import phonenumbers  # type: ignore

        parsed = phonenumbers.parse(raw, default_region)
        valid = phonenumbers.is_valid_number(parsed)
        e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164) if valid else None
        return {
            "raw": raw,
            "e164": e164,
            "valid": valid,
            "country_code": f"+{parsed.country_code}",
            "region": phonenumbers.region_code_for_number(parsed),
            "engine": "libphonenumber",
        }
    except ImportError:
        digits = re.sub(r"\D", "", raw)
        if not (7 <= len(digits) <= 15):
            return {"raw": raw, "e164": None, "valid": False, "engine": "fallback"}
        if raw.startswith("+"):
            e164 = f"+{digits}"
        elif digits.startswith("0") and len(digits) == 10 and default_region == "LK":
            e164 = f"+94{digits[1:]}"
        else:
            e164 = f"+{digits}"
        return {"raw": raw, "e164": e164, "valid": True, "engine": "fallback"}
    except Exception:
        return {"raw": raw, "e164": None, "valid": False, "engine": "libphonenumber"}


def hash_phone(e164: str | None) -> str | None:
    if not e164:
        return None
    return hashlib.sha256(e164.encode("utf-8")).hexdigest()


# ── Documented Weighted Identity Matching ───────────────────────────────────


_NAME_CONNECTORS = {"van", "von", "de", "del", "della", "la", "le", "da", "di", "bin", "al", "el", "the", "of", "and", "mr", "mrs", "ms", "dr", "prof"}

_PLATFORM_SUFFIX_RE = re.compile(
    r"\s+[-|–—]\s+(?:LinkedIn|Facebook|Instagram|TikTok|YouTube|X|Twitter|Medium|Substack|Quora|Reddit|Reuters|BBC|CNN|AP News)\s*$",
    re.I,
)


def _clean_rss_title(title: str) -> str:
    return _PLATFORM_SUFFIX_RE.sub("", (title or "").strip()).strip() or (title or "").strip()


def _parse_pubdate_iso(raw_pub: str) -> str | None:
    if not raw_pub:
        return None
    try:
        from email.utils import parsedate_to_datetime

        dt = parsedate_to_datetime(raw_pub)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return None


def _canonical_url(url: str) -> str:
    from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

    raw = (url or "").strip()
    if not raw:
        return ""
    try:
        p = urlparse(raw)
        host = (p.hostname or "").lower().removeprefix("www.")
        path = p.path.rstrip("/")
        clean_q = [
            (k, v)
            for k, v in parse_qsl(p.query, keep_blank_values=False)
            if not k.lower().startswith(("utm_", "fbclid", "gclid", "mc_", "ref"))
        ]
        return urlunparse(("https", host, path, "", urlencode(clean_q), ""))
    except Exception:
        return raw.rstrip("/").lower()


def _meaningful_tokens(norm_text: str) -> list[str]:
    toks = [t for t in norm_text.split() if len(t) >= 2]
    filtered = [t for t in toks if t not in _NAME_CONNECTORS]
    return filtered or toks


def score_match(
    query_name: str,
    query_phone_e164: str | None,
    candidate_name: str,
    candidate_phone_e164: str | None = None,
    candidate_verified: bool = False,
    *,
    candidate_subtitle: str = "",
    candidate_url: str = "",
    username_hint: str = "",
    context_org: str = "",
    context_location: str = "",
    query_mode: str = "",
) -> dict[str, Any]:
    """Precision multi-signal identity & relevance scorer (0.0 -> 1.0).

    Signals:
    - Exact normalized full name match: +0.55
    - Word-boundary exact phrase inside headline/bio: +0.52 (+0.05 if starts headline)
    - All meaningful tokens present (order-independent): +0.44 (+0.03 if ordered)
    - Partial meaningful-token recall (never penalized by long headlines): up to +0.28
    - Username/handle match in title, subtitle, or URL path: +0.20
    - Optional disambiguation context match: Org +0.12, Location +0.10
    - Exact E.164 phone match (authorized records only): +0.40
    - Verified source flag: +0.05
    - Note: Public mentions without verified ID/phone/context cap at 0.80 ('possible')
      so similarly named people are never falsely labeled 'verified'.
    """
    qn = normalize_name(query_name)
    cn = normalize_name(candidate_name)
    sub_n = normalize_name(candidate_subtitle)
    url_n = normalize_name(candidate_url.replace("/", " ").replace("-", " ").replace("_", " "))
    combined = f"{cn} {sub_n} {url_n}".strip()

    score = 0.0
    reasons: list[str] = []
    signals: list[str] = []
    exact_hit = False

    if qn and cn:
        if qn == cn:
            score += 0.55
            exact_hit = True
            signals.append("Exact Name")
            reasons.append("Exact normalized name match (+0.55)")
        elif re.search(rf"(?<![a-z0-9]){re.escape(qn)}(?![a-z0-9])", cn):
            score += 0.52
            exact_hit = True
            signals.append("Exact Phrase")
            reasons.append("Exact phrase in headline/title (+0.52)")
            if cn.startswith(qn):
                score += 0.05
                signals.append("Starts Title")
                reasons.append("Name leads headline/profile title (+0.05)")
        elif re.search(rf"(?<![a-z0-9]){re.escape(qn)}(?![a-z0-9])", sub_n or ""):
            score += 0.42
            exact_hit = True
            signals.append("Exact in Bio")
            reasons.append("Exact phrase in snippet/bio (+0.42)")
        else:
            q_mean = _meaningful_tokens(qn)
            c_toks = set(combined.split())
            matched = [t for t in q_mean if t in c_toks]
            recall = len(matched) / max(len(q_mean), 1)
            ratio = SequenceMatcher(None, qn, cn).ratio()
            if len(q_mean) >= 2 and recall == 1.0:
                score += 0.44
                signals.append("All Tokens")
                reasons.append(f"All {len(q_mean)} key tokens present (+0.44)")
                # Bonus if tokens appear in the expected order inside headline
                positions = [cn.find(t) for t in q_mean if t in cn]
                if len(positions) == len(q_mean) and positions == sorted(positions):
                    score += 0.03
                    signals.append("Ordered")
                    reasons.append("Token order preserved (+0.03)")
            elif ratio >= 0.82:
                add = round(ratio * 0.48, 3)
                score += add
                signals.append("Fuzzy Match")
                reasons.append(f"High fuzzy name similarity ({ratio:.2f}, +{add:.2f})")
            elif len(q_mean) >= 2 and recall >= 0.5:
                add = round(recall * 0.30, 3)
                score += add
                signals.append("Partial Match")
                reasons.append(f"Partial token recall {len(matched)}/{len(q_mean)} (+{add:.2f})")
            elif ratio >= 0.55:
                add = round(ratio * 0.30, 3)
                score += add
                signals.append("Partial Match")
                reasons.append(f"Partial similarity ({ratio:.2f}, +{add:.2f})")
            elif matched:
                score += 0.12
                reasons.append(f"Weak single-token overlap ({', '.join(matched)}, +0.12)")

    handle = (username_hint or "").strip().lstrip("@").lower()
    if handle and len(handle) >= 3:
        raw_hay = f"{candidate_name} {candidate_subtitle} {candidate_url}".lower()
        if f"@{handle}" in raw_hay or f"/{handle}" in raw_hay or f"({handle})" in raw_hay or normalize_name(handle) in cn.split():
            score += 0.20
            signals.append("Handle Match")
            reasons.append(f"Username/handle '{handle}' matched (+0.20)")

    org_n = normalize_name(context_org)
    if org_n and org_n in combined:
        score += 0.12
        signals.append("Org Match")
        reasons.append(f"Organization '{context_org.strip()}' corroborated (+0.12)")

    loc_n = normalize_name(context_location)
    if loc_n and loc_n in combined:
        score += 0.10
        signals.append("Location Match")
        reasons.append(f"Location '{context_location.strip()}' corroborated (+0.10)")

    phone_exact = False
    if query_phone_e164 and candidate_phone_e164:
        if query_phone_e164 == candidate_phone_e164:
            score += 0.40
            phone_exact = True
            signals.append("Phone Match")
            reasons.append("Exact E.164 phone match in authorized record (+0.40)")
        else:
            reasons.append("Phone number present in record does not match query")

    if candidate_verified:
        score += 0.05
        signals.append("Verified Source")
        reasons.append("Source marked verified (+0.05)")

    if query_mode == "broad_fallback":
        score = max(0.0, score - 0.08)
        signals.append("Broad Fallback")
        reasons.append("Matched via broad fallback (no exact-phrase RSS hit, -0.08)")
    elif query_mode == "exact_phrase":
        signals.append("Exact RSS")

    # Never falsely claim 'verified' for uncorroborated public mentions
    if not phone_exact and not (candidate_verified and exact_hit and ("Org Match" in signals or "Location Match" in signals or "Handle Match" in signals)):
        score = min(score, 0.80)

    score = round(min(1.0, score), 3)
    if score >= 0.85:
        level = "verified"
    elif score >= 0.50:
        level = "possible"
    else:
        level = "uncertain"

    q_mean_len = len(_meaningful_tokens(qn)) if qn else 0
    low_rel = (not exact_hit) and (not phone_exact) and (score < 0.25) and (q_mean_len >= 2 or not qn)
    return {
        "confidence": score,
        "match_level": level,
        "match_reasons": reasons,
        "signals": list(dict.fromkeys(signals)),
        "low_relevance": low_rel,
    }


# ── Permitted Source Adapters ───────────────────────────────────────────────


def _search_authorized_db(query_name: str, phone_e164: str | None) -> dict[str, Any]:
    now = _iso_now()
    qn = normalize_name(query_name)
    results: list[dict[str, Any]] = []
    with Session(get_engine()) as session:
        rows = list(session.exec(select(AuthorizedRecord)).all())
    for r in rows:
        name_hit = bool(qn) and (qn in r.normalized_name or SequenceMatcher(None, qn, r.normalized_name).ratio() >= 0.55)
        phone_hit = bool(phone_e164) and r.phone_e164 == phone_e164
        if not name_hit and not phone_hit:
            continue
        match = score_match(query_name, phone_e164, r.full_name, r.phone_e164, r.verified)
        results.append(
            {
                "source": "authorized_db",
                "title": r.full_name,
                "subtitle": " · ".join(filter(None, [r.title, r.organization, r.location])),
                "source_url": r.source_url or "",
                "retrieved_at": r.retrieved_at.isoformat() if r.retrieved_at else now,
                "record_id": r.id,
                "consent_basis": r.consent_basis,
                "verified_source": r.verified,
                "_phone_matched": bool(phone_hit),
                **match,
            }
        )
    return {"status": "ok", "source": "authorized_db", "count": len(results), "results": results}


def _search_internal_linkedin(query_name: str, phone_e164: str | None) -> dict[str, Any]:
    now = _iso_now()
    qn = normalize_name(query_name)
    if not qn:
        return {"status": "skipped", "source": "linkedin_internal", "reason": "Name required for internal LinkedIn search.", "count": 0, "results": []}
    results: list[dict[str, Any]] = []
    with Session(get_engine()) as session:
        rows = list(session.exec(select(LinkedInProfile)).all())
    for r in rows:
        rn = normalize_name(r.name)
        if qn not in rn and SequenceMatcher(None, qn, rn).ratio() < 0.55:
            continue
        match = score_match(query_name, phone_e164, r.name, None, bool(r.is_verified))
        results.append(
            {
                "source": "linkedin_internal",
                "title": r.name,
                "subtitle": " · ".join(filter(None, [r.headline, r.location, r.field_category])),
                "source_url": r.profile_url,
                "retrieved_at": r.scraped_at.isoformat() if r.scraped_at else now,
                "verified_source": bool(r.is_verified),
                **match,
            }
        )
    return {"status": "ok", "source": "linkedin_internal", "count": len(results), "results": results}


def _search_wikipedia_public(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    if not query_name.strip():
        return {"status": "skipped", "source": "wikipedia", "reason": "Name required.", "count": 0, "results": []}
    try:
        resp = requests.get(
            "https://en.wikipedia.org/w/api.php",
            params={"action": "query", "list": "search", "srsearch": query_name, "srlimit": 5, "format": "json"},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        items = []
        for row in resp.json().get("query", {}).get("search", []):
            title = row.get("title", "")
            snippet = re.sub(r"<[^>]+>", "", str(row.get("snippet", "")))
            match = score_match(query_name, None, title, None, False)
            items.append(
                {
                    "source": "wikipedia",
                    "title": title,
                    "subtitle": snippet[:220],
                    "source_url": f"https://en.wikipedia.org/wiki/{title.replace(' ', '_')}",
                    "retrieved_at": now,
                    "verified_source": False,
                    **match,
                }
            )
        return {"status": "ok", "source": "wikipedia", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "wikipedia", "reason": str(exc), "count": 0, "results": []}


def _search_openalex_authors(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    if not query_name.strip():
        return {"status": "skipped", "source": "openalex_authors", "reason": "Name required.", "count": 0, "results": []}
    try:
        resp = requests.get(
            "https://api.openalex.org/authors",
            params={"search": query_name, "per-page": 5},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        items = []
        for a in resp.json().get("results", []):
            display = a.get("display_name") or ""
            inst = ((a.get("last_known_institutions") or [{}])[0] or {}).get("display_name") or ""
            works = a.get("works_count", 0)
            match = score_match(query_name, None, display, None, bool(a.get("orcid")))
            items.append(
                {
                    "source": "openalex_authors",
                    "title": display,
                    "subtitle": f"{inst} · {works} publication(s)" if inst else f"{works} publication(s)",
                    "source_url": a.get("orcid") or a.get("id") or "",
                    "retrieved_at": now,
                    "verified_source": bool(a.get("orcid")),
                    **match,
                }
            )
        return {"status": "ok", "source": "openalex_authors", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "openalex_authors", "reason": str(exc), "count": 0, "results": []}


def _search_github_users(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    if not query_name.strip():
        return {"status": "skipped", "source": "github_users", "reason": "Name required.", "count": 0, "results": []}
    headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    tok = os.getenv("GITHUB_TOKEN", "").strip()
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    try:
        resp = requests.get(
            "https://api.github.com/search/users",
            params={"q": f"{query_name} type:user", "per_page": 5},
            headers=headers,
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        items = []
        for u in resp.json().get("items", []):
            login = u.get("login", "")
            match = score_match(query_name, None, login, None, False)
            items.append(
                {
                    "source": "github_users",
                    "title": login,
                    "subtitle": "Public GitHub user account",
                    "source_url": u.get("html_url", ""),
                    "retrieved_at": now,
                    "verified_source": False,
                    **match,
                }
            )
        return {"status": "ok", "source": "github_users", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "github_users", "reason": str(exc), "count": 0, "results": []}


def _search_wikidata(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    if not query_name.strip():
        return {"status": "skipped", "source": "wikidata", "reason": "Name required.", "count": 0, "results": []}
    try:
        resp = requests.get(
            "https://www.wikidata.org/w/api.php",
            params={"action": "wbsearchentities", "search": query_name, "language": "en", "format": "json", "limit": 5},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        items = []
        for row in resp.json().get("search", []):
            label = row.get("label") or ""
            match = score_match(query_name, None, label, None, False)
            items.append({
                "source": "wikidata",
                "title": f"{label} ({row.get('id', '')})",
                "subtitle": row.get("description") or "Wikidata structured entity",
                "source_url": row.get("concepturi") or f"https://www.wikidata.org/wiki/{row.get('id', '')}",
                "retrieved_at": now,
                "verified_source": False,
                **match,
            })
        return {"status": "ok", "source": "wikidata", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "wikidata", "reason": str(exc), "count": 0, "results": []}


def _search_duckduckgo_ia(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    if not query_name.strip():
        return {"status": "skipped", "source": "duckduckgo", "reason": "Query required.", "count": 0, "results": []}
    try:
        resp = requests.get(
            "https://api.duckduckgo.com/",
            params={"q": query_name, "format": "json", "no_html": 1, "skip_disambig": 1},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        d = resp.json()
        items = []
        if d.get("AbstractText") and d.get("AbstractURL"):
            title = d.get("Heading") or query_name
            match = score_match(query_name, None, title, None, False)
            items.append({
                "source": "duckduckgo",
                "title": title,
                "subtitle": d["AbstractText"][:240],
                "source_url": d["AbstractURL"],
                "retrieved_at": now,
                "verified_source": False,
                **match,
            })
        for topic in (d.get("RelatedTopics") or [])[:5]:
            if isinstance(topic, dict) and topic.get("Text") and topic.get("FirstURL"):
                items.append({
                    "source": "duckduckgo",
                    "title": topic["Text"][:80],
                    "subtitle": topic["Text"][:220],
                    "source_url": topic["FirstURL"],
                    "retrieved_at": now,
                    "verified_source": False,
                    "confidence": 0.4,
                    "match_level": "uncertain",
                    "match_reasons": ["Related topic from DuckDuckGo Instant Answer"],
                })
        return {"status": "ok", "source": "duckduckgo", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "duckduckgo", "reason": str(exc), "count": 0, "results": []}


def _search_orcid(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    if not query_name.strip():
        return {"status": "skipped", "source": "orcid", "reason": "Name required.", "count": 0, "results": []}
    try:
        resp = requests.get(
            "https://pub.orcid.org/v3.0/search/",
            params={"q": query_name, "rows": 5},
            headers={"Accept": "application/json", "User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        items = []
        for row in (resp.json().get("result") or [])[:5]:
            oid = ((row.get("orcid-identifier") or {}).get("path") or "").strip()
            if not oid:
                continue
            items.append({
                "source": "orcid",
                "title": f"ORCID Researcher ({oid})",
                "subtitle": "Public verified academic identifier",
                "source_url": f"https://orcid.org/{oid}",
                "retrieved_at": now,
                "verified_source": True,
                "confidence": 0.55,
                "match_level": "possible",
                "match_reasons": ["Matched public ORCID directory query (+0.55)"],
            })
        return {"status": "ok", "source": "orcid", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "orcid", "reason": str(exc), "count": 0, "results": []}


def _search_gitlab_users(username_or_name: str) -> dict[str, Any]:
    now = _iso_now()
    if not username_or_name.strip():
        return {"status": "skipped", "source": "gitlab_users", "reason": "Name/username required.", "count": 0, "results": []}
    try:
        tok = os.getenv("GITLAB_TOKEN", "").strip()
        if tok:
            resp = requests.get(
                "https://gitlab.com/api/v4/users",
                params={"search": username_or_name, "per_page": 5},
                headers={"User-Agent": USER_AGENT, "PRIVATE-TOKEN": tok},
                timeout=TIMEOUT,
            )
            resp.raise_for_status()
            items = []
            for u in resp.json()[:5]:
                nm = u.get("name") or u.get("username") or ""
                match = score_match(username_or_name, None, nm, None, False)
                items.append({
                    "source": "gitlab_users",
                    "title": f"{nm} (@{u.get('username', '')})",
                    "subtitle": "Public GitLab profile",
                    "source_url": u.get("web_url") or "",
                    "retrieved_at": now,
                    "verified_source": False,
                    **match,
                })
            return {"status": "ok", "source": "gitlab_users", "count": len(items), "results": items}
        # Keyless fallback: GitLab /api/v4/users requires auth (403); public projects endpoint works keyless
        resp = requests.get(
            "https://gitlab.com/api/v4/projects",
            params={"search": username_or_name, "per_page": 5},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        items = []
        for p in resp.json()[:5]:
            nm = p.get("path_with_namespace") or p.get("name") or ""
            match = score_match(username_or_name, None, nm, None, False)
            items.append({
                "source": "gitlab_users",
                "title": nm,
                "subtitle": f"Public GitLab project (set GITLAB_TOKEN for user directory) · {(p.get('description') or '')[:100]}",
                "source_url": p.get("web_url") or "",
                "retrieved_at": now,
                "verified_source": False,
                **match,
            })
        return {"status": "ok", "source": "gitlab_users", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "gitlab_users", "reason": str(exc), "count": 0, "results": []}


def _search_hn_algolia(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    if not query_name.strip():
        return {"status": "skipped", "source": "hacker_news", "reason": "Query required.", "count": 0, "results": []}
    try:
        resp = requests.get(
            "https://hn.algolia.com/api/v1/search",
            params={"query": query_name, "hitsPerPage": 5},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        items = []
        for h in (resp.json().get("hits") or [])[:5]:
            title = h.get("title") or h.get("story_title") or h.get("comment_text", "")[:80]
            url = h.get("url") or f"https://news.ycombinator.com/item?id={h.get('objectID', '')}"
            items.append({
                "source": "hacker_news",
                "title": title,
                "subtitle": f"Author: {h.get('author', '')} · {h.get('created_at', '')[:10]}",
                "source_url": url,
                "retrieved_at": now,
                "verified_source": False,
                "confidence": 0.45,
                "match_level": "uncertain",
                "match_reasons": ["Public Hacker News mention"],
            })
        return {"status": "ok", "source": "hacker_news", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "hacker_news", "reason": str(exc), "count": 0, "results": []}


def _search_gleif_orgs(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    if not query_name.strip():
        return {"status": "skipped", "source": "gleif_orgs", "reason": "Query required.", "count": 0, "results": []}
    try:
        resp = requests.get(
            "https://api.gleif.org/api/v1/lei-records",
            params={"filter[entity.legalName]": query_name, "page[size]": 5},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        items = []
        for row in (resp.json().get("data") or [])[:5]:
            attrs = row.get("attributes") or {}
            ent = attrs.get("entity") or {}
            legal = (ent.get("legalName") or {}).get("name") or ""
            juris = ent.get("jurisdiction") or ""
            lei = row.get("id") or ""
            match = score_match(query_name, None, legal, None, True)
            items.append({
                "source": "gleif_orgs",
                "title": f"{legal} (LEI: {lei})",
                "subtitle": f"Jurisdiction: {juris} · Status: {ent.get('status', '')}",
                "source_url": f"https://search.gleif.org/#/record/{lei}",
                "retrieved_at": now,
                "verified_source": True,
                **match,
            })
        return {"status": "ok", "source": "gleif_orgs", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "gleif_orgs", "reason": str(exc), "count": 0, "results": []}


def _search_bluesky(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    if not query_name.strip():
        return {"status": "skipped", "source": "bluesky", "reason": "Query required.", "count": 0, "results": []}
    try:
        resp = requests.get(
            "https://public.api.bsky.app/xrpc/app.bsky.actor.searchActors",
            params={"q": query_name, "limit": 5},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        items = []
        for a in (resp.json().get("actors") or [])[:5]:
            handle = a.get("handle") or ""
            display = a.get("displayName") or handle
            match = score_match(query_name, None, f"{display} {handle}", None, False)
            items.append({
                "source": "bluesky",
                "title": f"{display} (@{handle})",
                "subtitle": (a.get("description") or "")[:180],
                "source_url": f"https://bsky.app/profile/{handle}",
                "retrieved_at": now,
                "verified_source": False,
                **match,
            })
        return {"status": "ok", "source": "bluesky", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "bluesky", "reason": str(exc), "count": 0, "results": []}


def _search_stackoverflow_users(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    if not query_name.strip():
        return {"status": "skipped", "source": "stackoverflow_users", "reason": "Query required.", "count": 0, "results": []}
    try:
        resp = requests.get(
            "https://api.stackexchange.com/2.3/users",
            params={"order": "desc", "sort": "reputation", "inname": query_name, "site": "stackoverflow", "pagesize": 5},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        items = []
        for u in (resp.json().get("items") or [])[:5]:
            dname = u.get("display_name") or ""
            match = score_match(query_name, None, dname, None, False)
            items.append({
                "source": "stackoverflow_users",
                "title": dname,
                "subtitle": f"Reputation: {u.get('reputation', 0)} · {u.get('location') or 'Stack Overflow'}",
                "source_url": u.get("link") or "",
                "retrieved_at": now,
                "verified_source": False,
                **match,
            })
        return {"status": "ok", "source": "stackoverflow_users", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "stackoverflow_users", "reason": str(exc), "count": 0, "results": []}


def _search_dblp_authors(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    if not query_name.strip():
        return {"status": "skipped", "source": "dblp_authors", "reason": "Query required.", "count": 0, "results": []}
    try:
        resp = requests.get(
            "https://dblp.org/search/author/api",
            params={"q": query_name, "format": "json", "h": 5},
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            timeout=TIMEOUT,
        )
        if resp.status_code == 202 or "json" not in resp.headers.get("content-type", "").lower():
            return {"status": "unavailable", "source": "dblp_authors", "reason": "DBLP API returned an anti-bot verification page (HTTP 202); use the manual DBLP link.", "count": 0, "results": []}
        resp.raise_for_status()
        hits = ((resp.json().get("result") or {}).get("hits") or {}).get("hit") or []
        items = []
        for h in hits[:5]:
            info = h.get("info") or {}
            author = info.get("author") or ""
            match = score_match(query_name, None, author, None, True)
            items.append({
                "source": "dblp_authors",
                "title": author,
                "subtitle": "DBLP Computer Science Bibliography Author",
                "source_url": info.get("url") or "",
                "retrieved_at": now,
                "verified_source": True,
                **match,
            })
        return {"status": "ok", "source": "dblp_authors", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "dblp_authors", "reason": str(exc), "count": 0, "results": []}


def _search_keybase(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    handle = re.sub(r"[^a-zA-Z0-9_]", "", (query_name or "").strip().lower().replace(" ", ""))
    if not handle:
        return {"status": "skipped", "source": "keybase", "reason": "Username required.", "count": 0, "results": []}
    try:
        resp = requests.get(
            "https://keybase.io/_/api/1.0/user/lookup.json",
            params={"usernames": handle},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        items = []
        for them in (resp.json().get("them") or [])[:5]:
            if not them or not isinstance(them, dict):
                continue
            basics = them.get("basics") or {}
            prof = them.get("profile") or {}
            uname = basics.get("username") or handle
            fname = prof.get("full_name") or uname
            match = score_match(query_name, None, f"{fname} {uname}", None, False)
            items.append({
                "source": "keybase",
                "title": f"{fname} ({uname})" if fname and fname != uname else uname,
                "subtitle": (prof.get("bio") or "Keybase public cryptographic identity directory")[:160],
                "source_url": f"https://keybase.io/{uname}",
                "retrieved_at": now,
                "verified_source": False,
                **match,
            })
        return {"status": "ok", "source": "keybase", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "keybase", "reason": str(exc), "count": 0, "results": []}


def _search_ror_orgs(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    if not query_name.strip():
        return {"status": "skipped", "source": "ror_orgs", "reason": "Query required.", "count": 0, "results": []}
    try:
        resp = requests.get(
            "https://api.ror.org/organizations",
            params={"query": query_name},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        items = []
        for org in (resp.json().get("items") or [])[:5]:
            names = org.get("names") or []
            label = org.get("name") or next((n.get("value") for n in names if "ror_display" in (n.get("types") or [])), "") or (names[0].get("value") if names else "")
            locs = org.get("locations") or []
            country = ((locs[0].get("geonames_details") or {}).get("country_name") if locs else None) or (org.get("country") or {}).get("country_name") or ""
            match = score_match(query_name, None, label, None, True)
            items.append({
                "source": "ror_orgs",
                "title": label,
                "subtitle": f"{country} · {', '.join(org.get('types') or [])}",
                "source_url": org.get("id") or "",
                "retrieved_at": now,
                "verified_source": True,
                **match,
            })
        return {"status": "ok", "source": "ror_orgs", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "ror_orgs", "reason": str(exc), "count": 0, "results": []}


def _parse_news_rss(xml_text: str, source_name: str, query_name: str, limit: int = 8, query_mode: str = "") -> dict[str, Any]:
    import xml.etree.ElementTree as ET

    if "<!DOCTYPE" in xml_text.upper() or "<!ENTITY" in xml_text.upper():
        raise ValueError("Refused unsafe XML containing DOCTYPE/ENTITY.")
    clean_xml = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", xml_text)
    now = _iso_now()
    root = ET.fromstring(clean_xml)
    items = []
    for node in root.findall(".//item")[:limit]:
        raw_title = (node.findtext("title") or "").strip()
        title = _clean_rss_title(raw_title)
        link = (node.findtext("link") or "").strip()
        pub = (node.findtext("pubDate") or "").strip()
        pub_iso = _parse_pubdate_iso(pub)
        src_el = node.find("source")
        publisher = (src_el.text or "").strip() if src_el is not None else ""
        if not (title or link):
            continue
        sub = " · ".join(filter(None, [publisher, (pub_iso[:10] if pub_iso else pub)]))
        match = score_match(query_name, None, title, None, False, candidate_subtitle=sub, candidate_url=link, query_mode=query_mode)
        items.append({
            "source": source_name,
            "title": title or link,
            "subtitle": sub,
            "publisher": publisher,
            "published_at": pub_iso,
            "query_mode": query_mode,
            "source_url": link,
            "retrieved_at": now,
            "verified_source": False,
            **match,
        })
    return {"status": "ok", "source": source_name, "count": len(items), "query_mode": query_mode, "results": items}


_SOCIAL_RSS_PLATFORMS: list[tuple[str, str, str, str]] = [
    ("social_linkedin", "linkedin.com", "LinkedIn (Public Index)", "Social Index"),
    ("profile_linkedin_in", "linkedin.com/in", "LinkedIn Profiles (Public)", "Social Index"),
    ("social_facebook", "facebook.com", "Facebook (Public Index)", "Social Index"),
    ("social_instagram", "instagram.com", "Instagram (Public Index)", "Social Index"),
    ("social_tiktok", "tiktok.com", "TikTok (Public Index)", "Social Index"),
    ("social_youtube", "youtube.com", "YouTube (Public Index)", "Social Index"),
    ("social_x", "x.com", "X / Twitter (Public Index)", "Social Index"),
    ("social_medium", "medium.com", "Medium (Public Index)", "Social Index"),
    ("social_substack", "substack.com", "Substack (Public Index)", "Social Index"),
    ("social_quora", "quora.com", "Quora (Public Index)", "Social Index"),
    ("web_imdb", "imdb.com", "IMDb (Film & TV)", "Arts & Media"),
    ("web_goodreads", "goodreads.com", "Goodreads (Books & Authors)", "Arts & Media"),
    ("web_spotify", "open.spotify.com", "Spotify (Music & Podcasts)", "Arts & Media"),
    ("web_behance", "behance.net", "Behance (Design & Art)", "Arts & Media"),
    ("web_pinterest", "pinterest.com", "Pinterest (Lifestyle & Crafts)", "Arts & Media"),
    ("web_espn", "espn.com", "ESPN (Sports & Athletes)", "Sports"),
    ("web_forbes", "forbes.com", "Forbes (Business & Leaders)", "Business"),
    ("web_bbc", "bbc.com", "BBC (Global News & Culture)", "News"),
    ("web_crunchbase", "crunchbase.com", "Crunchbase (Companies & Founders)", "Business"),
    ("web_eventbrite", "eventbrite.com", "Eventbrite (Speakers & Events)", "Events"),
    ("web_researchgate", "researchgate.net", "ResearchGate (Medical & Science)", "Academic"),
    ("web_reuters", "reuters.com", "Reuters (Global News & Business)", "News"),
    ("web_soundcloud", "soundcloud.com", "SoundCloud (Audio & Creators)", "Arts & Media"),
    ("web_flickr", "flickr.com", "Flickr (Photography)", "Arts & Media"),
    ("web_vimeo", "vimeo.com", "Vimeo (Film & Video)", "Arts & Media"),
]

_GNEWS_LOCK = threading.Lock()
_GNEWS_SESSION: requests.Session | None = None


def _gnews_rss_get(rss_query: str) -> str:
    """Fetch Google News RSS over one warm keep-alive TLS socket to avoid parallel handshake drops."""
    global _GNEWS_SESSION
    with _GNEWS_LOCK:
        last_exc: Exception | None = None
        for attempt in range(2):
            try:
                if _GNEWS_SESSION is None:
                    _GNEWS_SESSION = requests.Session()
                    _GNEWS_SESSION.headers.update({"User-Agent": USER_AGENT})
                resp = _GNEWS_SESSION.get(
                    "https://news.google.com/rss/search",
                    params={"q": rss_query, "hl": "en-US", "gl": "US", "ceid": "US:en"},
                    timeout=TIMEOUT,
                )
                resp.raise_for_status()
                time.sleep(0.15)
                return resp.text
            except Exception as exc:
                last_exc = exc
                try:
                    if _GNEWS_SESSION is not None:
                        _GNEWS_SESSION.close()
                except Exception:
                    pass
                _GNEWS_SESSION = None
                if attempt == 0:
                    time.sleep(0.5)
        raise last_exc  # type: ignore[misc]


def _make_social_rss_fn(source_key: str, domain: str):
    def _fn(query_name: str) -> dict[str, Any]:
        clean = (query_name or "").strip().strip('"')
        if not clean:
            return {"status": "skipped", "source": source_key, "reason": "Query required.", "count": 0, "results": []}
        try:
            # High-precision exact phrase first for multi-word names, falling back only if 0 hits
            if len(clean.split()) >= 2:
                exact_xml = _gnews_rss_get(f'site:{domain} "{clean}"')
                exact_res = _parse_news_rss(exact_xml, source_key, clean, limit=8, query_mode="exact_phrase")
                if exact_res["count"] >= 1:
                    return exact_res
                broad_xml = _gnews_rss_get(f"site:{domain} {clean}")
                return _parse_news_rss(broad_xml, source_key, clean, limit=6, query_mode="broad_fallback")
            xml_text = _gnews_rss_get(f"site:{domain} {clean}")
            return _parse_news_rss(xml_text, source_key, clean, limit=8, query_mode="exact_phrase")
        except Exception as exc:
            return {"status": "unavailable", "source": source_key, "reason": str(exc), "count": 0, "results": []}
    return _fn


def _search_tvmaze_people(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    try:
        resp = requests.get("https://api.tvmaze.com/search/people", params={"q": query_name}, headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT)
        resp.raise_for_status()
        items = []
        for row in (resp.json() or [])[:5]:
            p = row.get("person") or {}
            nm = p.get("name") or ""
            ctry = (p.get("country") or {}).get("name") or ""
            items.append({
                "source": "tvmaze_people",
                "title": nm,
                "subtitle": " · ".join(filter(None, ["TV/Film Person", ctry, f"b. {p['birthday'][:4]}" if p.get("birthday") else ""])),
                "source_url": p.get("url") or "",
                "retrieved_at": now,
                "verified_source": False,
                **score_match(query_name, None, nm, None, False),
            })
        return {"status": "ok", "source": "tvmaze_people", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "tvmaze_people", "reason": str(exc), "count": 0, "results": []}


def _search_musicbrainz_artists(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    try:
        resp = requests.get(
            "https://musicbrainz.org/ws/2/artist/",
            params={"query": query_name, "fmt": "json", "limit": 5},
            headers={"User-Agent": "Quesitor-OSINT/1.0 (https://localhost)"},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        items = []
        for a in (resp.json().get("artists") or [])[:5]:
            nm = a.get("name") or ""
            sub = " · ".join(filter(None, [a.get("type") or "Artist", a.get("country") or "", a.get("disambiguation") or ""]))
            items.append({
                "source": "musicbrainz_artists",
                "title": nm,
                "subtitle": sub,
                "source_url": f"https://musicbrainz.org/artist/{a.get('id', '')}",
                "retrieved_at": now,
                "verified_source": True,
                **score_match(query_name, None, nm, None, True),
            })
        return {"status": "ok", "source": "musicbrainz_artists", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "musicbrainz_artists", "reason": str(exc), "count": 0, "results": []}


def _search_itunes_catalog(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    try:
        resp = requests.get("https://itunes.apple.com/search", params={"term": query_name, "limit": 6}, headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT)
        resp.raise_for_status()
        items = []
        for r in (resp.json().get("results") or [])[:6]:
            title = r.get("trackName") or r.get("collectionName") or r.get("artistName") or ""
            sub = " · ".join(filter(None, [r.get("artistName"), r.get("kind") or r.get("wrapperType"), r.get("primaryGenreName")]))
            items.append({
                "source": "itunes_catalog",
                "title": title,
                "subtitle": sub,
                "source_url": r.get("trackViewUrl") or r.get("collectionViewUrl") or r.get("artistViewUrl") or "",
                "retrieved_at": now,
                "verified_source": False,
                **score_match(query_name, None, f"{r.get('artistName','')} {title}".strip(), None, False),
            })
        return {"status": "ok", "source": "itunes_catalog", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "itunes_catalog", "reason": str(exc), "count": 0, "results": []}


def _search_openlibrary_authors(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    try:
        resp = requests.get("https://openlibrary.org/search/authors.json", params={"q": query_name, "limit": 5}, headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT)
        resp.raise_for_status()
        items = []
        for d in (resp.json().get("docs") or [])[:5]:
            nm = d.get("name") or ""
            sub = " · ".join(filter(None, [f"Top work: {d['top_work']}" if d.get("top_work") else "", f"{d.get('work_count', 0)} works", d.get("birth_date") or ""]))
            items.append({
                "source": "openlibrary_authors",
                "title": nm,
                "subtitle": sub,
                "source_url": f"https://openlibrary.org/authors/{d.get('key', '')}",
                "retrieved_at": now,
                "verified_source": True,
                **score_match(query_name, None, nm, None, True),
            })
        return {"status": "ok", "source": "openlibrary_authors", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "openlibrary_authors", "reason": str(exc), "count": 0, "results": []}


def _search_sec_edgar(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    try:
        resp = requests.get(
            "https://efts.sec.gov/LATEST/search-index",
            params={"q": query_name},
            headers={"User-Agent": "Quesitor-OSINT/1.0 (contact=local@localhost)", "Accept": "application/json"},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        items = []
        for h in (((resp.json().get("hits") or {}).get("hits")) or [])[:6]:
            src = h.get("_source") or {}
            names = src.get("display_names") or []
            title = names[0] if names else (src.get("form") or h.get("_id") or "SEC Filing")
            adsh = str(h.get("_id") or "").split(":")[0]
            items.append({
                "source": "sec_edgar",
                "title": str(title),
                "subtitle": " · ".join(filter(None, [src.get("form"), src.get("file_date"), src.get("biz_locations")[0] if src.get("biz_locations") else ""])),
                "published_at": f"{src['file_date']}T00:00:00Z" if src.get("file_date") else None,
                "source_url": f"https://www.sec.gov/edgar/search/#/q={query_name.replace(' ', '%20')}" if not adsh else f"https://www.sec.gov/Archives/edgar/data/{(src.get('ciks') or [''])[0].lstrip('0') or '0'}/{adsh.replace('-', '')}",
                "retrieved_at": now,
                "verified_source": True,
                **score_match(query_name, None, str(title), None, True),
            })
        return {"status": "ok", "source": "sec_edgar", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "sec_edgar", "reason": str(exc), "count": 0, "results": []}


def _search_thesportsdb_players(query_name: str) -> dict[str, Any]:
    api_key = os.getenv("THESPORTSDB_API_KEY", "").strip()
    if not api_key:
        return {
            "status": "unconfigured",
            "source": "thesportsdb_players",
            "reason": "TheSportsDB disabled free key '3'; set THESPORTSDB_API_KEY in Settings/.env (ESPN public RSS index still runs keyless).",
            "count": 0,
            "results": [],
        }
    now = _iso_now()
    try:
        resp = requests.get(f"https://www.thesportsdb.com/api/v1/json/{api_key}/searchplayers.php", params={"p": query_name}, headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT)
        resp.raise_for_status()
        items = []
        for p in (resp.json().get("player") or [])[:5]:
            nm = p.get("strPlayer") or ""
            sub = " · ".join(filter(None, [p.get("strSport"), p.get("strTeam"), p.get("strNationality"), p.get("strPosition")]))
            items.append({
                "source": "thesportsdb_players",
                "title": nm,
                "subtitle": sub,
                "source_url": f"https://www.thesportsdb.com/player/{p.get('idPlayer', '')}" if p.get("idPlayer") else "",
                "retrieved_at": now,
                "verified_source": False,
                **score_match(query_name, None, nm, None, False),
            })
        return {"status": "ok", "source": "thesportsdb_players", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "thesportsdb_players", "reason": str(exc), "count": 0, "results": []}


def _search_clinicaltrials(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    try:
        resp = requests.get("https://clinicaltrials.gov/api/v2/studies", params={"query.term": query_name, "pageSize": 5}, headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT)
        resp.raise_for_status()
        items = []
        for st in (resp.json().get("studies") or [])[:5]:
            ps = st.get("protocolSection") or {}
            ident = ps.get("identificationModule") or {}
            nct = ident.get("nctId") or ""
            title = ident.get("briefTitle") or nct
            stat = (ps.get("statusModule") or {}).get("overallStatus") or ""
            org = (ident.get("organization") or {}).get("fullName") or ""
            items.append({
                "source": "clinicaltrials_studies",
                "title": title,
                "subtitle": " · ".join(filter(None, [nct, stat, org])),
                "source_url": f"https://clinicaltrials.gov/study/{nct}" if nct else "",
                "retrieved_at": now,
                "verified_source": True,
                **score_match(query_name, None, f"{title} {org}", None, True),
            })
        return {"status": "ok", "source": "clinicaltrials_studies", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "clinicaltrials_studies", "reason": str(exc), "count": 0, "results": []}


def _search_federalregister(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    try:
        resp = requests.get(
            "https://www.federalregister.gov/api/v1/documents.json",
            params={"conditions[term]": query_name, "per_page": 5},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        items = []
        for doc in (resp.json().get("results") or [])[:5]:
            title = doc.get("title") or ""
            agencies = ", ".join(a.get("name", "") for a in (doc.get("agencies") or [])[:2] if a.get("name"))
            items.append({
                "source": "federalregister_docs",
                "title": title,
                "subtitle": " · ".join(filter(None, [doc.get("type"), agencies, doc.get("publication_date")])),
                "published_at": f"{doc['publication_date']}T00:00:00Z" if doc.get("publication_date") else None,
                "source_url": doc.get("html_url") or "",
                "retrieved_at": now,
                "verified_source": True,
                **score_match(query_name, None, title, None, True),
            })
        return {"status": "ok", "source": "federalregister_docs", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "federalregister_docs", "reason": str(exc), "count": 0, "results": []}


def _search_archive_org(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    try:
        resp = requests.get(
            "https://archive.org/advancedsearch.php",
            params={"q": query_name, "rows": 6, "output": "json", "fl[]": ["identifier", "title", "mediatype", "creator", "date"]},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        items = []
        for doc in (resp.json().get("response") or {}).get("docs") or []:
            title = str(doc.get("title") or doc.get("identifier") or "")
            creator = doc.get("creator")
            if isinstance(creator, list):
                creator = ", ".join(str(c) for c in creator[:2])
            items.append({
                "source": "archive_org",
                "title": title,
                "subtitle": " · ".join(filter(None, [str(creator or ""), str(doc.get("mediatype") or ""), str(doc.get("date") or "")[:10]])),
                "source_url": f"https://archive.org/details/{doc.get('identifier', '')}",
                "retrieved_at": now,
                "verified_source": False,
                **score_match(query_name, None, f"{title} {creator or ''}".strip(), None, False),
            })
        return {"status": "ok", "source": "archive_org", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "archive_org", "reason": str(exc), "count": 0, "results": []}


def _search_wikimedia_commons(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    try:
        resp = requests.get(
            "https://commons.wikimedia.org/w/api.php",
            params={"action": "query", "list": "search", "srnamespace": 6, "srsearch": query_name, "srlimit": 6, "format": "json"},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        items = []
        for s in ((resp.json().get("query") or {}).get("search") or [])[:6]:
            raw_t = s.get("title") or ""
            clean_t = raw_t.removeprefix("File:")
            items.append({
                "source": "wikimedia_commons",
                "title": clean_t,
                "subtitle": "Wikimedia Commons public photo / media",
                "source_url": f"https://commons.wikimedia.org/wiki/{raw_t.replace(' ', '_')}",
                "retrieved_at": now,
                "verified_source": False,
                **score_match(query_name, None, clean_t, None, False),
            })
        return {"status": "ok", "source": "wikimedia_commons", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "wikimedia_commons", "reason": str(exc), "count": 0, "results": []}


def _search_pubmed(query_name: str) -> dict[str, Any]:
    now = _iso_now()
    try:
        sr = requests.get(
            "https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esearch.fcgi",
            params={"db": "pubmed", "term": query_name, "retmax": 5, "retmode": "json"},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        sr.raise_for_status()
        ids = (sr.json().get("esearchresult") or {}).get("idlist") or []
        if not ids:
            return {"status": "ok", "source": "pubmed", "count": 0, "results": []}
        sm = requests.get(
            "https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esummary.fcgi",
            params={"db": "pubmed", "id": ",".join(ids), "retmode": "json"},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        sm.raise_for_status()
        res = sm.json().get("result") or {}
        items = []
        for pmid in ids:
            d = res.get(pmid) or {}
            title = d.get("title") or f"PMID {pmid}"
            items.append({
                "source": "pubmed",
                "title": title,
                "subtitle": " · ".join(filter(None, [d.get("source"), d.get("pubdate")])),
                "source_url": f"https://pubmed.ncbi.nlm.nih.gov/{pmid}/",
                "retrieved_at": now,
                "verified_source": True,
                **score_match(query_name, None, title, None, True),
            })
        return {"status": "ok", "source": "pubmed", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "pubmed", "reason": str(exc), "count": 0, "results": []}


def _search_google_news_rss(query_name: str) -> dict[str, Any]:
    clean = (query_name or "").strip().strip('"')
    if not clean:
        return {"status": "skipped", "source": "google_news_rss", "reason": "Query required.", "count": 0, "results": []}
    try:
        if len(clean.split()) >= 2:
            exact_xml = _gnews_rss_get(f'"{clean}"')
            exact_res = _parse_news_rss(exact_xml, "google_news_rss", clean, limit=8, query_mode="exact_phrase")
            if exact_res["count"] >= 1:
                return exact_res
        xml_text = _gnews_rss_get(clean)
        return _parse_news_rss(xml_text, "google_news_rss", clean, limit=8, query_mode="broad_fallback")
    except Exception as exc:
        return {"status": "unavailable", "source": "google_news_rss", "reason": str(exc), "count": 0, "results": []}


def _search_bing_news_rss(query_name: str) -> dict[str, Any]:
    if not query_name.strip():
        return {"status": "skipped", "source": "bing_news_rss", "reason": "Query required.", "count": 0, "results": []}
    try:
        resp = requests.get(
            "https://www.bing.com/news/search",
            params={"q": query_name, "format": "rss"},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        return _parse_news_rss(resp.text, "bing_news_rss", query_name)
    except Exception as exc:
        return {"status": "unavailable", "source": "bing_news_rss", "reason": str(exc), "count": 0, "results": []}


def _search_brave_search(query_name: str) -> dict[str, Any]:
    api_key = os.getenv("BRAVE_SEARCH_API_KEY", "").strip()
    if not api_key:
        return {
            "status": "unconfigured",
            "source": "brave_search",
            "reason": "Set BRAVE_SEARCH_API_KEY in Settings/.env to search Brave's web index directly.",
            "count": 0,
            "results": [],
        }
    now = _iso_now()
    try:
        resp = requests.get(
            "https://api.search.brave.com/res/v1/web/search",
            params={"q": query_name, "count": 6},
            headers={"Accept": "application/json", "X-Subscription-Token": api_key, "User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        items = []
        for r in (((resp.json().get("web") or {}).get("results")) or [])[:6]:
            title = r.get("title") or r.get("url") or ""
            match = score_match(query_name, None, title, None, False)
            items.append({
                "source": "brave_search",
                "title": title,
                "subtitle": (r.get("description") or "")[:200],
                "source_url": r.get("url") or "",
                "retrieved_at": now,
                "verified_source": False,
                **match,
            })
        return {"status": "ok", "source": "brave_search", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "brave_search", "reason": str(exc), "count": 0, "results": []}


def _search_searxng(query_name: str) -> dict[str, Any]:
    base = os.getenv("SEARXNG_URL", "").strip().rstrip("/")
    if not base:
        return {
            "status": "unconfigured",
            "source": "searxng",
            "reason": "Set SEARXNG_URL (e.g. http://127.0.0.1:8888) after starting docker-compose.searxng.yml.",
            "count": 0,
            "results": [],
        }
    now = _iso_now()
    try:
        resp = requests.get(
            f"{base}/search",
            params={"q": query_name, "format": "json"},
            headers={"User-Agent": USER_AGENT},
            timeout=15,
        )
        resp.raise_for_status()
        items = []
        for r in (resp.json().get("results") or [])[:8]:
            if not r.get("url"):
                continue
            title = r.get("title") or r["url"]
            match = score_match(query_name, None, title, None, False)
            items.append({
                "source": "searxng",
                "title": title,
                "subtitle": f"[{', '.join(r.get('engines') or [r.get('engine', '')])}] {(r.get('content') or '')[:180]}",
                "source_url": r["url"],
                "retrieved_at": now,
                "verified_source": False,
                **match,
            })
        return {"status": "ok", "source": "searxng", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "searxng", "reason": str(exc), "count": 0, "results": []}


def _search_gemini_search(query_name: str) -> dict[str, Any]:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        return {
            "status": "unconfigured",
            "source": "gemini_search",
            "reason": "Set GEMINI_API_KEY in Settings/.env to enable live Gemini Google Search grounding.",
            "count": 0,
            "results": [],
        }
    model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
    now = _iso_now()
    try:
        resp = requests.post(
            f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
            headers={"Content-Type": "application/json", "x-goog-api-key": api_key, "User-Agent": USER_AGENT},
            json={
                "contents": [{"parts": [{"text": f"List verifiable public information and citations matching: {query_name}"}]}],
                "tools": [{"google_search": {}}],
            },
            timeout=20,
        )
        resp.raise_for_status()
        data = resp.json()
        cand = (data.get("candidates") or [{}])[0]
        chunks = ((cand.get("groundingMetadata") or {}).get("groundingChunks") or [])
        items = []
        for ch in chunks[:6]:
            web = ch.get("web") or {}
            if not web.get("uri"):
                continue
            title = web.get("title") or web["uri"]
            match = score_match(query_name, None, title, None, False)
            items.append({
                "source": "gemini_search",
                "title": title,
                "subtitle": f"Gemini ({model}) Google Search grounding citation",
                "source_url": web["uri"],
                "retrieved_at": now,
                "verified_source": False,
                **match,
            })
        return {"status": "ok", "source": "gemini_search", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "gemini_search", "reason": str(exc), "count": 0, "results": []}


def _search_google_cse(query_name: str) -> dict[str, Any]:
    api_key = os.getenv("GOOGLE_CSE_API_KEY", "").strip()
    cx = os.getenv("GOOGLE_CSE_CX", "").strip()
    if not api_key or not cx:
        return {
            "status": "unconfigured",
            "source": "google_cse",
            "reason": "Set GOOGLE_CSE_API_KEY and GOOGLE_CSE_CX in .env to enable authorized Google Custom Search.",
            "count": 0,
            "results": [],
        }
    now = _iso_now()
    try:
        resp = requests.get(
            "https://www.googleapis.com/customsearch/v1",
            params={"key": api_key, "cx": cx, "q": query_name, "num": 5},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        items = []
        for it in resp.json().get("items", []):
            title = it.get("title", "")
            match = score_match(query_name, None, title, None, False)
            items.append(
                {
                    "source": "google_cse",
                    "title": title,
                    "subtitle": (it.get("snippet") or "")[:220],
                    "source_url": it.get("link", ""),
                    "retrieved_at": now,
                    "verified_source": False,
                    **match,
                }
            )
        return {"status": "ok", "source": "google_cse", "count": len(items), "results": items}
    except Exception as exc:
        return {"status": "unavailable", "source": "google_cse", "reason": str(exc), "count": 0, "results": []}


def _detect_duplicates(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Cluster duplicates by canonical URL or high title similarity (>=0.88) without auto-merging."""
    clusters: list[dict[str, Any]] = []
    for idx, r in enumerate(results):
        canon = _canonical_url(str(r.get("source_url") or ""))
        tnorm = normalize_name(_clean_rss_title(str(r.get("title") or "")))
        entry = {"index": idx, "source": r.get("source"), "title": r.get("title"), "url": r.get("source_url")}
        placed = False
        for cl in clusters:
            if canon and canon in cl["_urls"]:
                cl["entries"].append(entry)
                cl["_sources"].add(r.get("source"))
                placed = True
                break
            if tnorm and len(tnorm) >= 8 and cl["_tnorm"] and SequenceMatcher(None, tnorm, cl["_tnorm"]).ratio() >= 0.88:
                cl["entries"].append(entry)
                cl["_sources"].add(r.get("source"))
                if canon:
                    cl["_urls"].add(canon)
                placed = True
                break
        if not placed:
            clusters.append({
                "normalized_key": tnorm or canon or str(idx),
                "_tnorm": tnorm,
                "_urls": {canon} if canon else set(),
                "_sources": {r.get("source")},
                "entries": [entry],
            })
    out = []
    for cl in clusters:
        if len(cl["entries"]) >= 2:
            out.append({
                "normalized_key": cl["normalized_key"],
                "count": len(cl["entries"]),
                "cross_sources": sorted(s for s in cl["_sources"] if s),
                "entries": cl["entries"],
                "note": "Duplicate / cross-source corroboration — review manually before merging.",
            })
    return out


def _enrich_and_rank_results(
    all_results: list[dict[str, Any]],
    effective_name: str,
    username: str,
    phone_e164: str | None,
    organization: str,
    location: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Unified precision re-scoring, canonical URL annotation, cross-source corroboration & ranking."""
    url_sources: dict[str, set[str]] = {}
    name_sources: dict[str, set[str]] = {}
    enriched: list[dict[str, Any]] = []
    for r in all_results:
        item = dict(r)
        # Keep exact profile_url_lookup & verified authorized phone records intact, enhance all others
        canon = _canonical_url(str(item.get("source_url") or ""))
        item["canonical_url"] = canon
        if item.get("source") != "profile_url_lookup" and effective_name:
            phone_matched = bool(item.pop("_phone_matched", False))
            re_scored = score_match(
                effective_name,
                phone_e164 if phone_matched else None,
                str(item.get("title") or ""),
                phone_e164 if phone_matched else None,
                bool(item.get("verified_source")),
                candidate_subtitle=str(item.get("subtitle") or ""),
                candidate_url=str(item.get("source_url") or ""),
                username_hint=username,
                context_org=organization,
                context_location=location,
                query_mode=str(item.get("query_mode") or ""),
            )
            item.update(re_scored)
        else:
            item.setdefault("signals", ["URL Match" if item.get("source") == "profile_url_lookup" else "Local"])
            item.setdefault("low_relevance", False)
        if canon:
            url_sources.setdefault(canon, set()).add(str(item.get("source") or ""))
        tk = normalize_name(_clean_rss_title(str(item.get("title") or "")))
        if tk:
            name_sources.setdefault(tk, set()).add(str(item.get("source") or ""))
        enriched.append(item)

    for item in enriched:
        cross = set()
        if item["canonical_url"]:
            cross |= url_sources.get(item["canonical_url"], set())
        tk = normalize_name(_clean_rss_title(str(item.get("title") or "")))
        if tk:
            cross |= name_sources.get(tk, set())
        item["cross_source_count"] = max(1, len(cross))
        if item["cross_source_count"] >= 2:
            sigs = list(item.get("signals") or [])
            sigs.append(f"Cross-Source ×{item['cross_source_count']}")
            item["signals"] = list(dict.fromkeys(sigs))

    enriched.sort(
        key=lambda r: (
            0 if r.get("low_relevance") else 1,
            float(r.get("confidence", 0.0)),
            int(r.get("cross_source_count", 1)),
            str(r.get("published_at") or ""),
        ),
        reverse=True,
    )
    duplicates = _detect_duplicates(enriched)
    summary = {
        "exact_hits": sum(1 for r in enriched if any(s in (r.get("signals") or []) for s in ("Exact Name", "Exact Phrase", "Starts Title", "Exact in Bio"))),
        "verified_count": sum(1 for r in enriched if r.get("match_level") == "verified"),
        "possible_count": sum(1 for r in enriched if r.get("match_level") == "possible"),
        "uncertain_count": sum(1 for r in enriched if r.get("match_level") == "uncertain" and not r.get("low_relevance")),
        "low_relevance_count": sum(1 for r in enriched if r.get("low_relevance")),
        "duplicate_clusters": len(duplicates),
        "unique_sources_hit": len({r.get("source") for r in enriched}),
    }
    return enriched, duplicates, summary


# ── Systematic Auto-API Provider Registry, TTL Cache & Telemetry ────────────

DISCOVERY_CACHE_TTL_S = 300
_DISC_LOCK = threading.Lock()
_DISC_CACHE: dict[tuple[str, str], tuple[float, dict[str, Any]]] = {}
_DISC_STATS: dict[str, dict[str, Any]] = {}

DISCOVERY_PROVIDERS: dict[str, dict[str, Any]] = {
    "authorized_db": {"label": "Authorized Internal DB", "category": "Local", "mode": "local", "requires_env": [], "fn": None, "desc": "Consented internal database records."},
    "linkedin_internal": {"label": "LinkedIn Local Store", "category": "Local", "mode": "local", "requires_env": [], "fn": None, "desc": "Locally imported/scraped LinkedIn personas."},
    "profile_url_lookup": {"label": "Profile URL Lookup", "category": "Local", "mode": "local", "requires_env": [], "fn": None, "desc": "Exact public profile URL match in local DB."},
    "wikipedia": {"label": "Wikipedia", "category": "Knowledge", "mode": "keyless", "requires_env": [], "query_field": "name", "fn": _search_wikipedia_public, "desc": "Public encyclopedic summaries."},
    "wikidata": {"label": "Wikidata", "category": "Knowledge", "mode": "keyless", "requires_env": [], "query_field": "name", "fn": _search_wikidata, "desc": "Structured open knowledge graph entities."},
    "duckduckgo": {"label": "DuckDuckGo Instant Answer", "category": "Search", "mode": "keyless", "requires_env": [], "query_field": "name", "fn": _search_duckduckgo_ia, "desc": "Keyless instant answer lookup."},
    "bluesky": {"label": "Bluesky Actors", "category": "Social", "mode": "keyless", "requires_env": [], "query_field": "user", "fn": _search_bluesky, "desc": "AT Protocol public profiles."},
    "keybase": {"label": "Keybase Directory", "category": "Identity", "mode": "keyless", "requires_env": [], "query_field": "user", "fn": _search_keybase, "desc": "Public cryptographic identity directory."},
    "openalex_authors": {"label": "OpenAlex Authors", "category": "Academic", "mode": "keyless", "requires_env": [], "query_field": "name", "fn": _search_openalex_authors, "desc": "Scholarly author profiles."},
    "orcid": {"label": "ORCID Researchers", "category": "Academic", "mode": "keyless", "requires_env": [], "query_field": "name", "fn": _search_orcid, "desc": "Public researcher identifiers."},
    "dblp_authors": {"label": "DBLP Authors", "category": "Academic", "mode": "keyless", "requires_env": [], "query_field": "name", "fn": _search_dblp_authors, "desc": "Computer science bibliography authors."},
    "github_users": {"label": "GitHub Users", "category": "Code", "mode": "keyless", "requires_env": [], "query_field": "user", "fn": _search_github_users, "desc": "Public GitHub user accounts."},
    "gitlab_users": {"label": "GitLab Users", "category": "Code", "mode": "keyless", "requires_env": [], "query_field": "user", "fn": _search_gitlab_users, "desc": "Public GitLab user accounts."},
    "stackoverflow_users": {"label": "Stack Overflow Users", "category": "Code", "mode": "keyless", "requires_env": [], "query_field": "user", "fn": _search_stackoverflow_users, "desc": "Public developer reputation profiles."},
    "hacker_news": {"label": "Hacker News (Algolia)", "category": "News", "mode": "keyless", "requires_env": [], "query_field": "effective", "fn": _search_hn_algolia, "desc": "Public tech mentions & posts."},
    "gleif_orgs": {"label": "GLEIF Business Registry", "category": "Companies", "mode": "keyless", "requires_env": [], "query_field": "name", "fn": _search_gleif_orgs, "desc": "Global LEI legal entity records."},
    "ror_orgs": {"label": "ROR Organizations", "category": "Companies", "mode": "keyless", "requires_env": [], "query_field": "name", "fn": _search_ror_orgs, "desc": "Global universities & research orgs."},
    "google_news_rss": {"label": "Google News RSS (Index)", "category": "News", "mode": "keyless", "requires_env": [], "query_field": "effective", "fn": _search_google_news_rss, "desc": "Official keyless Google News RSS index."},
    "bing_news_rss": {"label": "Bing News RSS (Index)", "category": "News", "mode": "keyless", "requires_env": [], "query_field": "effective", "fn": _search_bing_news_rss, "desc": "Official keyless Bing News RSS index."},
    "tvmaze_people": {"label": "TVMaze (Actors & TV/Film)", "category": "Arts & Media", "mode": "keyless", "requires_env": [], "query_field": "name", "fn": _search_tvmaze_people, "desc": "Actors, hosts, directors & TV/film personalities."},
    "musicbrainz_artists": {"label": "MusicBrainz (Artists & Bands)", "category": "Arts & Media", "mode": "keyless", "requires_env": [], "query_field": "name", "fn": _search_musicbrainz_artists, "desc": "Musicians, singers, bands & composers."},
    "itunes_catalog": {"label": "Apple iTunes (Media & Podcasts)", "category": "Arts & Media", "mode": "keyless", "requires_env": [], "query_field": "effective", "fn": _search_itunes_catalog, "desc": "Podcasts, music, audiobooks, movies & creators."},
    "openlibrary_authors": {"label": "Open Library (Authors & Writers)", "category": "Arts & Media", "mode": "keyless", "requires_env": [], "query_field": "name", "fn": _search_openlibrary_authors, "desc": "Novelists, historians, journalists, teachers & poets."},
    "thesportsdb_players": {"label": "TheSportsDB (Athletes & Coaches)", "category": "Sports", "mode": "api_key", "requires_env": ["THESPORTSDB_API_KEY"], "query_field": "name", "fn": _search_thesportsdb_players, "desc": "Athletes & coaches (requires THESPORTSDB_API_KEY after free key '3' retirement)."},
    "sec_edgar": {"label": "SEC EDGAR (Corporate Filings)", "category": "Legal & Gov", "mode": "keyless", "requires_env": [], "query_field": "effective", "fn": _search_sec_edgar, "desc": "Official US SEC public filings, executives & companies."},
    "clinicaltrials_studies": {"label": "ClinicalTrials.gov (Medical)", "category": "Medical", "mode": "keyless", "requires_env": [], "query_field": "effective", "fn": _search_clinicaltrials, "desc": "Official NIH clinical trials & medical studies."},
    "federalregister_docs": {"label": "Federal Register (Legal & Gov)", "category": "Legal & Gov", "mode": "keyless", "requires_env": [], "query_field": "effective", "fn": _search_federalregister, "desc": "Official public regulatory, policy & legal filings."},
    "pubmed": {"label": "PubMed (Doctors & Biomedical)", "category": "Medical", "mode": "keyless", "requires_env": [], "query_field": "name", "fn": _search_pubmed, "desc": "NIH PubMed peer-reviewed medical publications."},
    "archive_org": {"label": "Internet Archive (All Media)", "category": "Archive", "mode": "keyless", "requires_env": [], "query_field": "effective", "fn": _search_archive_org, "desc": "Public books, speeches, audio, video & newspapers."},
    "wikimedia_commons": {"label": "Wikimedia Commons (Photos)", "category": "Media", "mode": "keyless", "requires_env": [], "query_field": "effective", "fn": _search_wikimedia_commons, "desc": "Public portraits, event photos & open media."},
    **{
        skey: {
            "label": label,
            "category": cat,
            "mode": "keyless",
            "requires_env": [],
            "query_field": "effective",
            "fn": _make_social_rss_fn(skey, dom),
            "desc": f"Publicly indexed {dom} pages via official Google RSS feed (zero scraping, zero login).",
        }
        for skey, dom, label, cat in _SOCIAL_RSS_PLATFORMS
    },
    "brave_search": {"label": "Brave Web Search API", "category": "Web Search", "mode": "api_key", "requires_env": ["BRAVE_SEARCH_API_KEY"], "query_field": "effective", "fn": _search_brave_search, "desc": "Official Brave independent web index API (optional)."},
    "searxng": {"label": "SearXNG Metasearch (Local)", "category": "Web Search", "mode": "api_key", "requires_env": ["SEARXNG_URL"], "query_field": "effective", "fn": _search_searxng, "desc": "Self-hosted Google/Bing/DDG/Brave metasearch JSON API."},
    "gemini_search": {"label": "Gemini Search Grounding", "category": "AI Search", "mode": "api_key", "requires_env": ["GEMINI_API_KEY"], "query_field": "effective", "fn": _search_gemini_search, "desc": "Official Gemini API Google Search grounding (optional)."},
    "google_cse": {"label": "Google Custom Search", "category": "Search", "mode": "api_key", "requires_env": ["GOOGLE_CSE_API_KEY", "GOOGLE_CSE_CX"], "query_field": "effective", "fn": _search_google_cse, "desc": "Official Google Programmable Search API (optional)."},
}


def _provider_configured(meta: dict[str, Any]) -> bool:
    return all(bool(os.getenv(k, "").strip()) for k in (meta.get("requires_env") or []))


def clear_discovery_cache() -> int:
    with _DISC_LOCK:
        n = len(_DISC_CACHE)
        _DISC_CACHE.clear()
        return n


def get_discovery_providers_status() -> dict[str, Any]:
    with _DISC_LOCK:
        cache_entries = len(_DISC_CACHE)
        stats_snap = {k: dict(v) for k, v in _DISC_STATS.items()}
    items = []
    ready_keyless = ready_api_key = unconfigured = 0
    for key, meta in DISCOVERY_PROVIDERS.items():
        cfg = _provider_configured(meta)
        if meta["mode"] == "keyless":
            ready_keyless += 1
        elif meta["mode"] == "api_key":
            if cfg:
                ready_api_key += 1
            else:
                unconfigured += 1
        st = stats_snap.get(key, {})
        items.append({
            "key": key,
            "label": meta["label"],
            "category": meta["category"],
            "mode": meta["mode"],
            "requires_env": meta["requires_env"],
            "configured": cfg,
            "status": "ready" if cfg else "unconfigured",
            "cache_ttl_s": DISCOVERY_CACHE_TTL_S if meta["mode"] != "local" else 0,
            "calls": int(st.get("calls", 0)),
            "cache_hits": int(st.get("cache_hits", 0)),
            "errors": int(st.get("errors", 0)),
            "last_latency_ms": st.get("last_latency_ms"),
            "last_status": st.get("last_status", "idle"),
            "description": meta["desc"],
        })
    return {
        "total": len(items),
        "ready_keyless": ready_keyless,
        "ready_api_key": ready_api_key,
        "unconfigured": unconfigured,
        "cache_entries": cache_entries,
        "items": items,
    }


def _call_provider_cached(sk: str, query_text: str) -> dict[str, Any]:
    meta = DISCOVERY_PROVIDERS[sk]
    ckey = (sk, query_text.strip().lower())
    now = time.monotonic()
    with _DISC_LOCK:
        hit = _DISC_CACHE.get(ckey)
        if hit and now < hit[0]:
            st = _DISC_STATS.setdefault(sk, {"calls": 0, "cache_hits": 0, "errors": 0})
            st["calls"] += 1
            st["cache_hits"] += 1
            st["last_status"] = "cached"
            st["last_latency_ms"] = 0
            out = dict(hit[1])
            out["cached"] = True
            out["latency_ms"] = 0
            return out

    t0 = time.perf_counter()
    res = meta["fn"](query_text)
    if res.get("status") == "unavailable" and any(code in str(res.get("reason", "")) for code in ("429", "502", "503", "504")):
        time.sleep(0.4)
        res = meta["fn"](query_text)
    ms = int((time.perf_counter() - t0) * 1000)
    out = dict(res)
    out["latency_ms"] = ms
    out["cached"] = False
    with _DISC_LOCK:
        st = _DISC_STATS.setdefault(sk, {"calls": 0, "cache_hits": 0, "errors": 0})
        st["calls"] += 1
        if out.get("status") not in ("ok", "skipped", "unconfigured"):
            st["errors"] += 1
        st["last_latency_ms"] = ms
        st["last_status"] = out.get("status", "ok")
        if out.get("status") == "ok":
            _DISC_CACHE[ckey] = (now + DISCOVERY_CACHE_TTL_S, dict(res))
    return out


SEARCH_PROFILES: dict[str, set[str] | None] = {
    "all": None,
    "general": {
        "wikipedia", "wikidata", "duckduckgo", "google_news_rss", "bing_news_rss",
        "archive_org", "wikimedia_commons", "social_linkedin", "profile_linkedin_in",
        "social_facebook", "social_instagram", "social_tiktok", "social_youtube",
        "social_x", "social_medium", "social_substack", "social_quora",
        "web_bbc", "web_forbes", "web_eventbrite", "brave_search", "searxng",
        "gemini_search", "google_cse",
    },
    "arts_media": {
        "wikipedia", "wikidata", "tvmaze_people", "musicbrainz_artists", "itunes_catalog",
        "openlibrary_authors", "archive_org", "wikimedia_commons", "web_imdb", "web_goodreads",
        "web_spotify", "web_behance", "web_pinterest", "social_instagram", "social_tiktok",
        "social_youtube", "social_facebook", "social_x", "google_news_rss", "bing_news_rss",
    },
    "business_legal": {
        "wikipedia", "wikidata", "gleif_orgs", "ror_orgs", "federalregister_docs", "sec_edgar",
        "profile_linkedin_in", "social_linkedin", "web_crunchbase", "web_forbes", "web_bbc",
        "web_reuters", "web_eventbrite", "google_news_rss", "bing_news_rss", "duckduckgo",
        "archive_org", "brave_search", "searxng", "gemini_search", "google_cse",
    },
    "medical_academic": {
        "wikipedia", "wikidata", "pubmed", "clinicaltrials_studies", "openalex_authors",
        "orcid", "ror_orgs", "web_researchgate", "openlibrary_authors", "google_news_rss",
        "bing_news_rss", "archive_org", "profile_linkedin_in",
    },
    "sports": {
        "wikipedia", "wikidata", "thesportsdb_players", "web_espn", "web_bbc",
        "google_news_rss", "bing_news_rss", "social_instagram", "social_tiktok",
        "social_youtube", "social_x", "social_facebook", "archive_org", "wikimedia_commons",
    },
    "tech": {
        "wikipedia", "wikidata", "github_users", "gitlab_users", "stackoverflow_users",
        "hacker_news", "bluesky", "keybase", "dblp_authors", "openalex_authors",
        "profile_linkedin_in", "social_linkedin", "social_x", "social_medium", "social_substack",
        "google_news_rss", "bing_news_rss",
    },
}


def run_discovery_search(
    full_name: str = "",
    phone: str | None = None,
    username: str = "",
    profile_url: str = "",
    organization: str = "",
    location: str = "",
    profile: str = "all",
    consent_confirmed: bool = False,
    allow_public_apis: bool = False,
    actor: str = "local_user",
) -> dict[str, Any]:
    """Execute authorized internal & permitted public-API discovery with full audit trail."""
    name_clean = (full_name or "").strip()
    user_clean = (username or "").strip().lstrip("@")
    url_clean = (profile_url or "").strip()
    effective_name = name_clean or user_clean
    phone_info = normalize_phone(phone)
    phone_e164 = phone_info["e164"]

    if not effective_name and not phone_e164 and not url_clean:
        raise ValueError("Provide a full name, mobile phone number, public username, or profile URL.")
    if phone and phone.strip() and not consent_confirmed:
        raise ValueError("Explicit consent confirmation is required for searches involving a phone number.")

    source_reports: dict[str, dict[str, Any]] = {}
    source_reports["authorized_db"] = _search_authorized_db(effective_name, phone_e164)
    source_reports["linkedin_internal"] = _search_internal_linkedin(effective_name, phone_e164)

    # Direct match by public professional profile URL inside internal DB
    if url_clean:
        url_norm = url_clean.split("?")[0].rstrip("/").lower()
        now = _iso_now()
        url_hits = []
        with Session(get_engine()) as session:
            for r in session.exec(select(LinkedInProfile)).all():
                if url_norm in (r.profile_url or "").lower():
                    url_hits.append(
                        {
                            "source": "profile_url_lookup",
                            "title": r.name,
                            "subtitle": " · ".join(filter(None, [r.headline, r.location])),
                            "source_url": r.profile_url,
                            "retrieved_at": r.scraped_at.isoformat() if r.scraped_at else now,
                            "verified_source": True,
                            "confidence": 0.95,
                            "match_level": "verified",
                            "match_reasons": ["Exact public profile URL match in authorized local DB (+0.95)"],
                        }
                    )
        source_reports["profile_url_lookup"] = {
            "status": "ok",
            "source": "profile_url_lookup",
            "count": len(url_hits),
            "results": url_hits,
        }

    allowed_set = SEARCH_PROFILES.get((profile or "all").strip().lower())
    public_keys = [
        k for k, m in DISCOVERY_PROVIDERS.items()
        if m["mode"] != "local" and (allowed_set is None or k in allowed_set)
    ]
    if allow_public_apis and effective_name:
        field_map = {
            "name": name_clean or effective_name,
            "user": user_clean or effective_name,
            "effective": effective_name,
        }
        to_run: list[tuple[str, str]] = []
        for sk in public_keys:
            meta = DISCOVERY_PROVIDERS[sk]
            if not _provider_configured(meta):
                req_env = ", ".join(meta["requires_env"])
                source_reports[sk] = {
                    "status": "unconfigured",
                    "source": sk,
                    "reason": f"Auto-API skipped: set {req_env} in Settings/.env to enable.",
                    "count": 0,
                    "results": [],
                    "cached": False,
                    "latency_ms": 0,
                }
            else:
                to_run.append((sk, field_map[meta.get("query_field", "effective")]))
        with ThreadPoolExecutor(max_workers=min(5, max(1, len(to_run)))) as pool:
            futs = {pool.submit(_call_provider_cached, sk, qt): sk for sk, qt in to_run}
            for fut in as_completed(futs):
                sk = futs[fut]
                try:
                    source_reports[sk] = fut.result()
                except Exception as exc:
                    source_reports[sk] = {"status": "unavailable", "source": sk, "reason": str(exc), "count": 0, "results": [], "cached": False, "latency_ms": 0}
    else:
        for sk in public_keys:
            source_reports[sk] = {
                "status": "skipped",
                "source": sk,
                "reason": "Public API lookups disabled for this query (enable opt-in checkbox to query).",
                "count": 0,
                "results": [],
                "cached": False,
                "latency_ms": 0,
            }

    all_results: list[dict[str, Any]] = []
    for rep in source_reports.values():
        all_results.extend(rep.get("results", []))
    all_results, duplicates, accuracy_summary = _enrich_and_rank_results(
        all_results=all_results,
        effective_name=name_clean or effective_name,
        username=user_clean,
        phone_e164=phone_e164,
        organization=(organization or "").strip(),
        location=(location or "").strip(),
    )

    # Privacy-safe audit logging (raw phone number is hashed!)
    with Session(get_engine()) as session:
        audit = SearchAuditLog(
            actor=actor,
            query_name=effective_name or url_clean,
            phone_hash=hash_phone(phone_e164),
            has_phone=bool(phone_e164),
            consent_confirmed=consent_confirmed,
            sources_queried_json=list(source_reports.keys()),
            results_count=len(all_results),
            created_at=_utcnow(),
        )
        session.add(audit)
        session.commit()

    return {
        "query": {
            "full_name": name_clean,
            "username": user_clean,
            "profile_url": url_clean,
            "organization": (organization or "").strip(),
            "location": (location or "").strip(),
            "phone": phone_info,
        },
        "retrieved_at": _iso_now(),
        "total_results": len(all_results),
        "accuracy_summary": accuracy_summary,
        "potential_duplicates": duplicates,
        "sources": source_reports,
        "results": all_results,
    }


def synthesize_discovery_results(query: str, results: list[dict[str, Any]], allow_network: bool = False) -> dict[str, Any]:
    """Synthesize authorized discovery findings via Gemini -> Ollama -> OpenAI -> Local Extractive."""
    evidence = [
        {
            "source": str(r.get("source") or ""),
            "title": str(r.get("title") or ""),
            "snippet": f"{r.get('match_level', '')} ({int(float(r.get('confidence', 0))*100)}%) — {r.get('subtitle') or ''}".strip(),
            "url": str(r.get("source_url") or ""),
        }
        for r in (results or [])[:25]
    ]
    ctx = "\n".join(f"[{i+1}] ({e['source']}) {e['title']} — {e['snippet']} | {e['url']}" for i, e in enumerate(evidence))
    prompt = (
        f"Summarize verified public findings for query: {query}\n"
        "Never assume two similarly named profiles belong to the same person. Cite items inline as [1], [2].\n\n"
        f"{ctx}"
    )

    gem_key = os.getenv("GEMINI_API_KEY", "").strip()
    if gem_key and allow_network:
        model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
        try:
            resp = requests.post(
                f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                headers={"Content-Type": "application/json", "x-goog-api-key": gem_key, "User-Agent": USER_AGENT},
                json={"contents": [{"parts": [{"text": prompt}]}], "tools": [{"google_search": {}}]},
                timeout=25,
            )
            resp.raise_for_status()
            parts = ((((resp.json().get("candidates") or [{}])[0]).get("content") or {}).get("parts") or [])
            text = "\n".join(str(p.get("text") or "") for p in parts if p.get("text")).strip()
            if text:
                return {"backend": "gemini", "model": model, "summary": text, "evidence_count": len(evidence), "prompt_for_ai": prompt}
        except Exception:
            pass

    oll_base = os.getenv("COMMENT_ANALYZER_BASE_URL", "http://localhost:11434").rstrip("/")
    try:
        tags = requests.get(f"{oll_base}/api/tags", timeout=2)
        if tags.ok:
            models = [m.get("name", "") for m in (tags.json().get("models") or []) if m.get("name")]
            if models:
                chosen = os.getenv("COMMENT_ANALYZER_MODEL", "")
                model = chosen if chosen in models else models[0]
                resp = requests.post(f"{oll_base}/api/generate", json={"model": model, "prompt": prompt, "stream": False}, timeout=45)
                resp.raise_for_status()
                text = str(resp.json().get("response") or "").strip()
                if text:
                    return {"backend": "ollama", "model": model, "summary": text, "evidence_count": len(evidence), "prompt_for_ai": prompt}
    except Exception:
        pass

    oai_key = os.getenv("OPENAI_API_KEY", "").strip()
    if oai_key and allow_network:
        try:
            resp = requests.post(
                f"{os.getenv('OPENAI_BASE_URL', 'https://api.openai.com/v1').rstrip('/')}/chat/completions",
                headers={"Authorization": f"Bearer {oai_key}", "Content-Type": "application/json"},
                json={"model": os.getenv("OPENAI_MODEL", "gpt-4o-mini"), "messages": [{"role": "user", "content": prompt}], "temperature": 0.1},
                timeout=25,
            )
            resp.raise_for_status()
            text = str(resp.json()["choices"][0]["message"]["content"]).strip()
            if text:
                return {"backend": "openai", "model": os.getenv("OPENAI_MODEL", "gpt-4o-mini"), "summary": text, "evidence_count": len(evidence), "prompt_for_ai": prompt}
        except Exception:
            pass

    if not evidence:
        return {
            "backend": "local_extractive",
            "model": "deterministic-ranker-v1",
            "summary": f'No matched findings yet for "{query}". Enable Auto-API public lookups, start local SearXNG, or launch a Chrome/Firefox Incognito Search Pack.',
            "evidence_count": 0,
            "prompt_for_ai": f"Search public records with cited sources for: {query}",
        }
    lines = [
        f'Synthesized {len(evidence)} public finding(s) for "{query}" (manual review required; profiles are never auto-merged):',
        "",
    ]
    for i, e in enumerate(evidence[:10], start=1):
        lines.append(f"[{i}] ({e['source']}) {e['title']} — {e['snippet']}")
    return {"backend": "local_extractive", "model": "deterministic-ranker-v1", "summary": "\n".join(lines), "evidence_count": len(evidence), "prompt_for_ai": prompt}


def add_authorized_record(data: dict[str, Any]) -> AuthorizedRecord:
    name = (data.get("full_name") or "").strip()
    if not name:
        raise ValueError("full_name is required.")
    phone_info = normalize_phone(data.get("phone"))
    with Session(get_engine()) as session:
        rec = AuthorizedRecord(
            full_name=name,
            normalized_name=normalize_name(name),
            phone_e164=phone_info["e164"],
            organization=(data.get("organization") or "").strip(),
            title=(data.get("title") or "").strip(),
            location=(data.get("location") or "").strip(),
            source_name=(data.get("source_name") or "authorized_import").strip(),
            source_url=(data.get("source_url") or "").strip(),
            consent_basis=(data.get("consent_basis") or "explicit_consent").strip(),
            verified=bool(data.get("verified", False)),
            metadata_json=data.get("metadata") or {},
            retrieved_at=_utcnow(),
        )
        session.add(rec)
        session.commit()
        session.refresh(rec)
        return rec

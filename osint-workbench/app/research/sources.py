"""Public, legal, open-API OSINT source adapters (zero private scraping, zero API keys)."""

from __future__ import annotations

import ipaddress
import os
import socket
import ssl
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import requests

from app.research.classifier import build_search_links, classify_query

USER_AGENT = "OSINT-Workbench-Research/0.2 (+local-first-educational-tool)"
TIMEOUT = 18
_CC_CACHE: dict[str, Any] = {"ts": 0.0, "cdx_api": ""}


def _assert_public_host(host: str) -> str:
    """Block loopback/RFC1918/link-local targets for SSRF safety during TLS/HTTP audits."""
    clean = (host or "").strip().lower().rstrip(".")
    if not clean or clean in ("localhost", "127.0.0.1", "::1") or clean.endswith(".local"):
        raise ValueError("Blocked loopback/local hostname.")
    infos = socket.getaddrinfo(clean, None)
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ValueError(f"Blocked non-public IP range ({ip}).")
    return clean


def _host_from_query(query: str) -> str:
    info = classify_query(query)
    if info["kind"] == "url":
        return str(info.get("host") or "")
    if info["kind"] == "domain":
        return str(info.get("normalized") or "")
    parsed = urlparse(query if "://" in query else f"https://{query}")
    return (parsed.hostname or "").lower()


# ── Local / Offline Sources ─────────────────────────────────────────────────


def source_query_builder(query: str) -> dict[str, Any]:
    links = build_search_links(query)
    return {"ok": True, "source": "query_builder", "offline": True, "count": len(links), "links": links}


def source_local_hash(query: str) -> dict[str, Any]:
    info = classify_query(query)
    if info["kind"] != "hash":
        return {"ok": False, "source": "local_hash", "offline": True, "error": "Input is not an MD5, SHA-1, or SHA-256 hex digest."}
    return {
        "ok": True,
        "source": "local_hash",
        "offline": True,
        "algorithm": info["hash_algo"],
        "length": len(info["normalized"]),
        "digest": info["normalized"],
        "note": "No local malware database queried; use generated VirusTotal / MalwareBazaar links for manual lookup.",
    }


# ── Domain & Infrastructure Verification Sources ────────────────────────────


def source_dns(query: str) -> dict[str, Any]:
    host = _host_from_query(query)
    records: dict[str, list[str]] = {}

    def _fetch(rtype: str) -> tuple[str, list[str]]:
        try:
            resp = requests.get(
                "https://cloudflare-dns.com/dns-query",
                params={"name": host, "type": rtype},
                headers={"Accept": "application/dns-json", "User-Agent": USER_AGENT},
                timeout=TIMEOUT,
            )
            if resp.ok:
                return rtype, [a.get("data", "") for a in resp.json().get("Answer", []) if a.get("data")]
        except Exception:
            pass
        return rtype, []

    with ThreadPoolExecutor(max_workers=6) as pool:
        for rtype, ans in pool.map(_fetch, ("A", "AAAA", "MX", "NS", "TXT", "CNAME")):
            if ans:
                records[rtype] = ans
    return {"ok": bool(records), "source": "dns", "host": host, "records": records}


def source_rdap(query: str) -> dict[str, Any]:
    host = _host_from_query(query)
    resp = requests.get(f"https://rdap.org/domain/{host}", headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT)
    resp.raise_for_status()
    d = resp.json()
    events = {ev.get("eventAction"): ev.get("eventDate") for ev in d.get("events", []) if ev.get("eventAction")}
    nameservers = [ns.get("ldhName") for ns in d.get("nameservers", []) if ns.get("ldhName")]
    return {
        "ok": True,
        "source": "rdap",
        "host": host,
        "handle": d.get("handle"),
        "status": d.get("status", []),
        "events": events,
        "nameservers": nameservers,
    }


def source_ip_rdap(query: str) -> dict[str, Any]:
    ip = ipaddress.ip_address(query.strip())
    if ip.is_private or ip.is_loopback or ip.is_link_local:
        raise ValueError("Refused lookup for private/loopback IP.")
    resp = requests.get(f"https://rdap.org/ip/{ip}", headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT)
    resp.raise_for_status()
    d = resp.json()
    return {
        "ok": True,
        "source": "ip_rdap",
        "ip": str(ip),
        "name": d.get("name"),
        "country": d.get("country"),
        "start_address": d.get("startAddress"),
        "end_address": d.get("endAddress"),
        "type": d.get("type"),
    }


def source_tls_cert(query: str) -> dict[str, Any]:
    host = _assert_public_host(_host_from_query(query))
    try:
        import certifi
        ctx = ssl.create_default_context(cafile=certifi.where())
    except Exception:
        ctx = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()
    sans = [val for kind, val in cert.get("subjectAltName", []) if kind == "DNS"]
    issuer = dict(x[0] for x in cert.get("issuer", []))
    subject = dict(x[0] for x in cert.get("subject", []))
    return {
        "ok": True,
        "source": "tls_cert",
        "host": host,
        "subject": subject.get("commonName"),
        "issuer": issuer.get("organizationName") or issuer.get("commonName"),
        "not_before": cert.get("notBefore"),
        "not_after": cert.get("notAfter"),
        "san_count": len(sans),
        "sans": sans[:25],
    }


def source_http_headers(query: str) -> dict[str, Any]:
    host = _assert_public_host(_host_from_query(query))
    url = query if query.lower().startswith(("http://", "https://")) else f"https://{host}"
    resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT, allow_redirects=True)
    # Only report standard defensive posture headers
    keys = [
        "Server", "Content-Type", "Strict-Transport-Security", "Content-Security-Policy",
        "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy",
    ]
    found = {k: resp.headers.get(k) for k in keys if resp.headers.get(k)}
    missing = [k for k in ("Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options") if k not in found]
    return {
        "ok": True,
        "source": "http_headers",
        "final_url": resp.url,
        "status_code": resp.status_code,
        "security_headers": found,
        "missing_recommended": missing,
    }


def source_crtsh(query: str) -> dict[str, Any]:
    host = _host_from_query(query)
    resp = None
    for attempt in range(2):
        resp = requests.get(
            "https://crt.sh/",
            params={"q": f"%.{host}", "output": "json"},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        if resp.status_code not in (502, 503, 504) or attempt == 1:
            break
        time.sleep(0.8)
    assert resp is not None
    if resp.status_code in (502, 503, 504):
        return {"ok": False, "source": "crtsh", "error": f"crt.sh temporarily unavailable (HTTP {resp.status_code}); retry shortly."}
    resp.raise_for_status()
    rows = resp.json() if resp.text.strip().startswith("[") else []
    subdomains: set[str] = set()
    for r in rows[:300]:
        for name in str(r.get("name_value") or "").splitlines():
            clean = name.strip().lower().lstrip("*.")
            if clean and clean.endswith(host):
                subdomains.add(clean)
    return {
        "ok": True,
        "source": "crtsh",
        "host": host,
        "cert_entries": len(rows),
        "subdomains": sorted(subdomains)[:60],
    }


def source_wayback(query: str) -> dict[str, Any]:
    target = query.strip()
    if not target.lower().startswith(("http://", "https://")):
        target = _host_from_query(target)
    resp = requests.get(
        "https://web.archive.org/cdx/search/cdx",
        params={"url": target, "output": "json", "limit": 20, "fl": "timestamp,original,statuscode,mimetype"},
        headers={"User-Agent": USER_AGENT},
        timeout=15,
    )
    resp.raise_for_status()
    data = resp.json()
    rows = data[1:] if len(data) > 1 else []
    snaps = [
        {
            "timestamp": r[0],
            "date": f"{r[0][:4]}-{r[0][4:6]}-{r[0][6:8]}" if len(r[0]) >= 8 else r[0],
            "url": r[1],
            "status": r[2],
            "archive_url": f"https://web.archive.org/web/{r[0]}/{r[1]}",
        }
        for r in rows
    ]
    return {"ok": True, "source": "wayback", "target": target, "count": len(snaps), "snapshots": snaps}


# ── Public Knowledge, Maps, Academic, Code & News Sources ───────────────────


def source_wikipedia(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://en.wikipedia.org/w/api.php",
        params={
            "action": "query",
            "list": "search",
            "srsearch": query,
            "srlimit": 6,
            "format": "json",
        },
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    items = []
    for row in resp.json().get("query", {}).get("search", []):
        title = row.get("title", "")
        snippet = str(row.get("snippet", "")).replace('<span class="searchmatch">', "").replace("</span>", "")
        items.append(
            {
                "title": title,
                "snippet": snippet,
                "url": f"https://en.wikipedia.org/wiki/{title.replace(' ', '_')}",
            }
        )
    return {"ok": True, "source": "wikipedia", "count": len(items), "items": items}


def source_nominatim(query: str) -> dict[str, Any]:
    info = classify_query(query)
    if info["kind"] == "coordinates":
        resp = requests.get(
            "https://nominatim.openstreetmap.org/reverse",
            params={"lat": info["lat"], "lon": info["lon"], "format": "jsonv2"},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        d = resp.json()
        places = [{"name": d.get("display_name"), "lat": float(d["lat"]), "lon": float(d["lon"]), "type": d.get("type")}] if d.get("lat") else []
    else:
        resp = requests.get(
            "https://nominatim.openstreetmap.org/search",
            params={"q": query, "format": "jsonv2", "limit": 6},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        places = [
            {"name": r.get("display_name"), "lat": float(r["lat"]), "lon": float(r["lon"]), "type": r.get("type")}
            for r in resp.json()
            if r.get("lat") and r.get("lon")
        ]
    return {"ok": True, "source": "nominatim", "count": len(places), "places": places}


def source_github(query: str) -> dict[str, Any]:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    tok = os.getenv("GITHUB_TOKEN", "").strip()
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    resp = requests.get(
        "https://api.github.com/search/repositories",
        params={"q": query, "per_page": 8, "sort": "stars"},
        headers=headers,
        timeout=TIMEOUT,
    )
    if resp.status_code == 403 and "rate limit" in resp.text.lower():
        return {"ok": False, "source": "github", "error": "GitHub unauthenticated rate limit reached — retry in ~60s or set GITHUB_TOKEN."}
    resp.raise_for_status()
    items = [
        {
            "full_name": r.get("full_name"),
            "description": r.get("description"),
            "stars": r.get("stargazers_count"),
            "language": r.get("language"),
            "updated_at": r.get("updated_at"),
            "url": r.get("html_url"),
        }
        for r in resp.json().get("items", [])
    ]
    return {"ok": True, "source": "github", "count": len(items), "items": items}


def source_openalex(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://api.openalex.org/works",
        params={"search": query, "per-page": 8},
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    items = [
        {
            "title": w.get("title"),
            "year": w.get("publication_year"),
            "cited_by_count": w.get("cited_by_count"),
            "doi": w.get("doi"),
            "url": w.get("doi") or w.get("id"),
        }
        for w in resp.json().get("results", [])
    ]
    return {"ok": True, "source": "openalex", "count": len(items), "items": items}


def source_arxiv(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://export.arxiv.org/api/query",
        params={"search_query": f"all:{query}", "start": 0, "max_results": 6},
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    root = ET.fromstring(resp.text)
    ns = {"a": "http://www.w3.org/2005/Atom"}
    items = []
    for entry in root.findall("a:entry", ns):
        title = (entry.findtext("a:title", "", ns) or "").strip().replace("\n", " ")
        summary = (entry.findtext("a:summary", "", ns) or "").strip().replace("\n", " ")[:240]
        url = (entry.findtext("a:id", "", ns) or "").strip()
        published = (entry.findtext("a:published", "", ns) or "").strip()[:10]
        items.append({"title": title, "published": published, "summary": summary, "url": url})
    return {"ok": True, "source": "arxiv", "count": len(items), "items": items}


def source_gdelt(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://api.gdeltproject.org/api/v2/doc/doc",
        params={"query": query, "mode": "artlist", "maxrecords": 8, "format": "json"},
        headers={"User-Agent": USER_AGENT},
        timeout=25,
    )
    resp.raise_for_status()
    articles = [
        {
            "title": a.get("title"),
            "domain": a.get("domain"),
            "seendate": a.get("seendate"),
            "language": a.get("language"),
            "url": a.get("url"),
        }
        for a in resp.json().get("articles", [])
    ]
    return {"ok": True, "source": "gdelt", "count": len(articles), "items": articles}


def source_wikidata(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://www.wikidata.org/w/api.php",
        params={"action": "wbsearchentities", "search": query, "language": "en", "format": "json", "limit": 6},
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    items = [
        {
            "title": f"{r.get('label', '')} ({r.get('id', '')})",
            "snippet": r.get("description") or "",
            "url": r.get("concepturi") or f"https://www.wikidata.org/wiki/{r.get('id', '')}",
        }
        for r in resp.json().get("search", [])
    ]
    return {"ok": True, "source": "wikidata", "count": len(items), "items": items}


def source_duckduckgo(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://api.duckduckgo.com/",
        params={"q": query, "format": "json", "no_html": 1, "skip_disambig": 1},
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    d = resp.json()
    items = []
    if d.get("AbstractText") and d.get("AbstractURL"):
        items.append({"title": d.get("Heading") or query, "snippet": d["AbstractText"][:240], "url": d["AbstractURL"]})
    for t in (d.get("RelatedTopics") or [])[:6]:
        if isinstance(t, dict) and t.get("Text") and t.get("FirstURL"):
            items.append({"title": t["Text"][:80], "snippet": t["Text"][:220], "url": t["FirstURL"]})
    return {"ok": True, "source": "duckduckgo", "count": len(items), "items": items}


def source_orcid(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://pub.orcid.org/v3.0/search/",
        params={"q": query, "rows": 6},
        headers={"Accept": "application/json", "User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    items = []
    for row in (resp.json().get("result") or [])[:6]:
        oid = ((row.get("orcid-identifier") or {}).get("path") or "").strip()
        if oid:
            items.append({"title": f"ORCID {oid}", "snippet": "Public academic identifier", "url": f"https://orcid.org/{oid}"})
    return {"ok": True, "source": "orcid", "count": len(items), "items": items}


def source_crossref(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://api.crossref.org/works",
        params={"query": query, "rows": 6},
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    items = [
        {
            "title": (w.get("title") or ["Untitled"])[0],
            "snippet": w.get("publisher") or "",
            "url": w.get("URL") or "",
        }
        for w in resp.json().get("message", {}).get("items", [])
    ]
    return {"ok": True, "source": "crossref", "count": len(items), "items": items}


def source_semantic_scholar(query: str) -> dict[str, Any]:
    headers = {"User-Agent": USER_AGENT}
    s2_key = os.getenv("SEMANTIC_SCHOLAR_API_KEY", "").strip()
    if s2_key:
        headers["x-api-key"] = s2_key
    resp = requests.get(
        "https://api.semanticscholar.org/graph/v1/paper/search",
        params={"query": query, "limit": 6, "fields": "title,year,citationCount,url"},
        headers=headers,
        timeout=TIMEOUT,
    )
    if resp.status_code == 429:
        return {"ok": False, "source": "semantic_scholar", "error": "Semantic Scholar rate-limited (429) — retry shortly or set SEMANTIC_SCHOLAR_API_KEY."}
    resp.raise_for_status()
    items = [
        {
            "title": p.get("title") or "",
            "year": p.get("year"),
            "snippet": f"Citations: {p.get('citationCount', 0)}",
            "url": p.get("url") or "",
        }
        for p in resp.json().get("data", [])
    ]
    return {"ok": True, "source": "semantic_scholar", "count": len(items), "items": items}


def source_archive_org(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://archive.org/advancedsearch.php",
        params={"q": query, "rows": 6, "output": "json", "fl[]": ["identifier", "title", "mediatype", "date"]},
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    items = [
        {
            "title": doc.get("title") or doc.get("identifier") or "",
            "snippet": f"{doc.get('mediatype', '')} · {str(doc.get('date', ''))[:10]}",
            "url": f"https://archive.org/details/{doc.get('identifier', '')}",
        }
        for doc in resp.json().get("response", {}).get("docs", [])
    ]
    return {"ok": True, "source": "archive_org", "count": len(items), "items": items}


def source_gitlab(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://gitlab.com/api/v4/projects",
        params={"search": query, "per_page": 6},
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    items = [
        {
            "title": p.get("path_with_namespace") or "",
            "snippet": p.get("description") or "",
            "stars": p.get("star_count"),
            "url": p.get("web_url") or "",
        }
        for p in resp.json()
    ]
    return {"ok": True, "source": "gitlab", "count": len(items), "items": items}


def source_hn_algolia(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://hn.algolia.com/api/v1/search",
        params={"query": query, "hitsPerPage": 6},
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    items = [
        {
            "title": h.get("title") or h.get("story_title") or "HN Comment",
            "snippet": f"by {h.get('author', '')} · {str(h.get('created_at', ''))[:10]}",
            "url": h.get("url") or f"https://news.ycombinator.com/item?id={h.get('objectID', '')}",
        }
        for h in resp.json().get("hits", [])
    ]
    return {"ok": True, "source": "hn_algolia", "count": len(items), "items": items}


def source_gleif(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://api.gleif.org/api/v1/lei-records",
        params={"filter[entity.legalName]": query, "page[size]": 6},
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    items = []
    for r in resp.json().get("data", []):
        ent = (r.get("attributes") or {}).get("entity") or {}
        legal = (ent.get("legalName") or {}).get("name") or ""
        items.append({
            "title": f"{legal} (LEI: {r.get('id', '')})",
            "snippet": f"{ent.get('jurisdiction', '')} · {ent.get('status', '')}",
            "url": f"https://search.gleif.org/#/record/{r.get('id', '')}",
        })
    return {"ok": True, "source": "gleif", "count": len(items), "items": items}


def source_bluesky_actors(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://public.api.bsky.app/xrpc/app.bsky.actor.searchActors",
        params={"q": query, "limit": 6},
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    items = [
        {
            "title": f"{a.get('displayName') or a.get('handle')} (@{a.get('handle', '')})",
            "snippet": (a.get("description") or "")[:180],
            "url": f"https://bsky.app/profile/{a.get('handle', '')}",
        }
        for a in resp.json().get("actors", [])
    ]
    return {"ok": True, "source": "bluesky_actors", "count": len(items), "items": items}


def source_bluesky_posts(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://public.api.bsky.app/xrpc/app.bsky.feed.searchPosts",
        params={"q": query, "limit": 6},
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    if resp.status_code == 403:
        return {"ok": False, "source": "bluesky_posts", "error": "Bluesky restricts unauthenticated post search (HTTP 403); use Bluesky Public Profiles or the manual Bluesky link."}
    resp.raise_for_status()
    items = []
    for p in resp.json().get("posts", []):
        handle = (p.get("author") or {}).get("handle") or ""
        uri_tail = str(p.get("uri") or "").rsplit("/", 1)[-1]
        text = ((p.get("record") or {}).get("text") or "")[:180]
        items.append({
            "title": f"@{handle}: {text[:80]}" if text else f"@{handle}",
            "snippet": text,
            "url": f"https://bsky.app/profile/{handle}/post/{uri_tail}" if handle and uri_tail else f"https://bsky.app/profile/{handle}",
        })
    return {"ok": True, "source": "bluesky_posts", "count": len(items), "items": items}


def source_stackoverflow(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://api.stackexchange.com/2.3/search/advanced",
        params={"order": "desc", "sort": "relevance", "q": query, "site": "stackoverflow", "pagesize": 6},
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    items = [
        {
            "title": q_it.get("title") or "",
            "snippet": f"score {q_it.get('score', 0)} · answers {q_it.get('answer_count', 0)}",
            "url": q_it.get("link") or "",
        }
        for q_it in resp.json().get("items", [])
    ]
    return {"ok": True, "source": "stackoverflow", "count": len(items), "items": items}


def source_codeberg(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://codeberg.org/api/v1/repos/search",
        params={"q": query, "limit": 6},
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    if resp.status_code == 429:
        return {"ok": False, "source": "codeberg", "error": "Codeberg search is temporarily throttled (429); retry later or use manual Codeberg link."}
    resp.raise_for_status()
    items = [
        {
            "title": r.get("full_name") or "",
            "snippet": r.get("description") or "",
            "stars": r.get("stars_count"),
            "url": r.get("html_url") or "",
        }
        for r in resp.json().get("data", [])
    ]
    return {"ok": True, "source": "codeberg", "count": len(items), "items": items}


def source_npm_packages(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://registry.npmjs.org/-/v1/search",
        params={"text": query, "size": 6},
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    items = []
    for obj in resp.json().get("objects", []):
        pkg = obj.get("package") or {}
        items.append({
            "title": f"{pkg.get('name', '')}@{pkg.get('version', '')}",
            "snippet": pkg.get("description") or "",
            "url": (pkg.get("links") or {}).get("npm") or f"https://www.npmjs.com/package/{pkg.get('name', '')}",
        })
    return {"ok": True, "source": "npm_packages", "count": len(items), "items": items}


def source_huggingface(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://huggingface.co/api/models",
        params={"search": query, "limit": 6},
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    items = [
        {
            "title": m.get("id") or m.get("modelId") or "",
            "snippet": f"downloads {m.get('downloads', 0)} · likes {m.get('likes', 0)}",
            "url": f"https://huggingface.co/{m.get('id') or m.get('modelId') or ''}",
        }
        for m in resp.json()
    ]
    return {"ok": True, "source": "huggingface", "count": len(items), "items": items}


def source_pubmed(query: str) -> dict[str, Any]:
    s = requests.get(
        "https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esearch.fcgi",
        params={"db": "pubmed", "term": query, "retmax": 6, "retmode": "json"},
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    s.raise_for_status()
    ids = (s.json().get("esearchresult") or {}).get("idlist") or []
    if not ids:
        return {"ok": True, "source": "pubmed", "count": 0, "items": []}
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
        items.append({
            "title": d.get("title") or f"PMID {pmid}",
            "snippet": f"{d.get('source', '')} · {d.get('pubdate', '')}",
            "url": f"https://pubmed.ncbi.nlm.nih.gov/{pmid}/",
        })
    return {"ok": True, "source": "pubmed", "count": len(items), "items": items}


def source_europepmc(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://www.ebi.ac.uk/europepmc/webservices/rest/search",
        params={"query": query, "format": "json", "pageSize": 6},
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    items = [
        {
            "title": r.get("title") or "",
            "snippet": f"{r.get('authorString', '')[:100]} · {r.get('pubYear', '')}",
            "url": f"https://europepmc.org/article/{r.get('source', 'MED')}/{r.get('id', '')}" if r.get("id") else "",
        }
        for r in ((resp.json().get("resultList") or {}).get("result") or [])
    ]
    return {"ok": True, "source": "europepmc", "count": len(items), "items": items}


def source_dblp(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://dblp.org/search/publ/api",
        params={"q": query, "format": "json", "h": 6},
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        timeout=TIMEOUT,
    )
    ct = resp.headers.get("content-type", "")
    if resp.status_code == 202 or "json" not in ct.lower():
        return {"ok": False, "source": "dblp", "error": "DBLP API returned an anti-bot verification page (HTTP 202); use the manual DBLP link in the Link Hub."}
    resp.raise_for_status()
    hits = ((resp.json().get("result") or {}).get("hits") or {}).get("hit") or []
    items = []
    for h in hits:
        info = h.get("info") or {}
        items.append({
            "title": info.get("title") or "",
            "snippet": f"{info.get('venue', '')} · {info.get('year', '')}",
            "url": info.get("ee") or info.get("url") or "",
        })
    return {"ok": True, "source": "dblp", "count": len(items), "items": items}


def source_zenodo(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://zenodo.org/api/records",
        params={"q": query, "size": 6},
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    items = []
    for rec in ((resp.json().get("hits") or {}).get("hits") or []):
        md = rec.get("metadata") or {}
        items.append({
            "title": md.get("title") or "",
            "snippet": f"{md.get('publication_date', '')} · {(md.get('resource_type') or {}).get('title', '')}",
            "url": (rec.get("links") or {}).get("self_html") or f"https://zenodo.org/records/{rec.get('id', '')}",
        })
    return {"ok": True, "source": "zenodo", "count": len(items), "items": items}


def source_openlibrary(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://openlibrary.org/search.json",
        params={"q": query, "limit": 6},
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    items = [
        {
            "title": doc.get("title") or "",
            "snippet": f"{', '.join((doc.get('author_name') or [])[:3])} · {doc.get('first_publish_year', '')}",
            "url": f"https://openlibrary.org{doc.get('key', '')}",
        }
        for doc in resp.json().get("docs", [])
    ]
    return {"ok": True, "source": "openlibrary", "count": len(items), "items": items}


def source_wikimedia_commons(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://commons.wikimedia.org/w/api.php",
        params={"action": "query", "list": "search", "srnamespace": 6, "srsearch": query, "srlimit": 6, "format": "json"},
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    items = [
        {
            "title": s.get("title") or "",
            "snippet": "Wikimedia Commons public media file",
            "url": f"https://commons.wikimedia.org/wiki/{(s.get('title') or '').replace(' ', '_')}",
        }
        for s in ((resp.json().get("query") or {}).get("search") or [])
    ]
    return {"ok": True, "source": "wikimedia_commons", "count": len(items), "items": items}


def source_ror_orgs(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://api.ror.org/organizations",
        params={"query": query},
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    items = []
    for org in (resp.json().get("items") or [])[:6]:
        names = org.get("names") or []
        label = org.get("name") or next((n.get("value") for n in names if "ror_display" in (n.get("types") or [])), "") or (names[0].get("value") if names else "")
        locs = org.get("locations") or []
        country = ((locs[0].get("geonames_details") or {}).get("country_name") if locs else None) or (org.get("country") or {}).get("country_name") or ""
        items.append({
            "title": label,
            "snippet": f"{country} · {', '.join(org.get('types') or [])}",
            "url": org.get("id") or "",
        })
    return {"ok": True, "source": "ror_orgs", "count": len(items), "items": items}


def source_loc_gov(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://www.loc.gov/search/",
        params={"q": query, "fo": "json", "c": 6},
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        timeout=TIMEOUT,
    )
    if resp.status_code == 403 or "json" not in resp.headers.get("content-type", "").lower():
        return {"ok": False, "source": "loc_gov", "error": "Library of Congress blocked automated JSON lookup (HTTP 403); use the manual Library of Congress link."}
    resp.raise_for_status()
    items = [
        {
            "title": r.get("title") or "",
            "snippet": f"{r.get('date', '')} · {', '.join((r.get('subject') or [])[:3])}",
            "url": r.get("id") or r.get("url") or "",
        }
        for r in resp.json().get("results", [])[:6]
    ]
    return {"ok": True, "source": "loc_gov", "count": len(items), "items": items}


def _parse_rss_items(xml_text: str, limit: int = 8) -> list[dict[str, str]]:
    import re as _re

    if "<!DOCTYPE" in xml_text.upper() or "<!ENTITY" in xml_text.upper():
        raise ValueError("Refused unsafe XML containing DOCTYPE/ENTITY.")
    clean_xml = _re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", xml_text)
    root = ET.fromstring(clean_xml)
    items: list[dict[str, str]] = []
    for node in root.findall(".//item")[:limit]:
        title = (node.findtext("title") or "").strip()
        link = (node.findtext("link") or "").strip()
        pub = (node.findtext("pubDate") or "").strip()
        src_el = node.find("source")
        publisher = (src_el.text or "").strip() if src_el is not None else ""
        if title or link:
            items.append({
                "title": title or link,
                "snippet": " · ".join(filter(None, [publisher, pub])),
                "url": link,
            })
    return items


_SOCIAL_RSS_PLATFORMS: list[tuple[str, str, str]] = [
    ("social_linkedin", "linkedin.com", "LinkedIn (Public Index)"),
    ("social_facebook", "facebook.com", "Facebook (Public Index)"),
    ("social_instagram", "instagram.com", "Instagram (Public Index)"),
    ("social_tiktok", "tiktok.com", "TikTok (Public Index)"),
    ("social_youtube", "youtube.com", "YouTube (Public Index)"),
    ("social_x", "x.com", "X / Twitter (Public Index)"),
    ("social_medium", "medium.com", "Medium (Public Index)"),
    ("social_substack", "substack.com", "Substack (Public Index)"),
    ("social_quora", "quora.com", "Quora (Public Index)"),
    ("profile_linkedin_in", "linkedin.com/in", "LinkedIn Profiles (Public)"),
    ("web_imdb", "imdb.com", "IMDb (Film & TV)"),
    ("web_goodreads", "goodreads.com", "Goodreads (Books & Authors)"),
    ("web_spotify", "open.spotify.com", "Spotify (Music & Podcasts)"),
    ("web_behance", "behance.net", "Behance (Design & Art)"),
    ("web_pinterest", "pinterest.com", "Pinterest (Lifestyle & Crafts)"),
    ("web_espn", "espn.com", "ESPN (Sports & Athletes)"),
    ("web_forbes", "forbes.com", "Forbes (Business & Leaders)"),
    ("web_bbc", "bbc.com", "BBC (Global News & Culture)"),
    ("web_crunchbase", "crunchbase.com", "Crunchbase (Companies & Founders)"),
    ("web_eventbrite", "eventbrite.com", "Eventbrite (Speakers & Events)"),
    ("web_researchgate", "researchgate.net", "ResearchGate (Medical & Science)"),
    ("web_reuters", "reuters.com", "Reuters (Global News & Business)"),
    ("web_soundcloud", "soundcloud.com", "SoundCloud (Audio & Creators)"),
    ("web_flickr", "flickr.com", "Flickr (Photography)"),
    ("web_vimeo", "vimeo.com", "Vimeo (Film & Video)"),
]


def source_tvmaze_people(query: str) -> dict[str, Any]:
    resp = requests.get("https://api.tvmaze.com/search/people", params={"q": query}, headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT)
    resp.raise_for_status()
    items = [
        {"title": (r.get("person") or {}).get("name") or "", "snippet": f"TV/Film · {((r.get('person') or {}).get('country') or {}).get('name', '')}", "url": (r.get("person") or {}).get("url") or ""}
        for r in (resp.json() or [])[:6]
    ]
    return {"ok": True, "source": "tvmaze_people", "count": len(items), "items": items}


def source_musicbrainz_artists(query: str) -> dict[str, Any]:
    resp = requests.get("https://musicbrainz.org/ws/2/artist/", params={"query": query, "fmt": "json", "limit": 6}, headers={"User-Agent": "OSINT-Workbench/1.0 (https://localhost)"}, timeout=TIMEOUT)
    resp.raise_for_status()
    items = [
        {"title": a.get("name") or "", "snippet": " · ".join(filter(None, [a.get("type"), a.get("country"), a.get("disambiguation")])), "url": f"https://musicbrainz.org/artist/{a.get('id', '')}"}
        for a in (resp.json().get("artists") or [])[:6]
    ]
    return {"ok": True, "source": "musicbrainz_artists", "count": len(items), "items": items}


def source_itunes_catalog(query: str) -> dict[str, Any]:
    resp = requests.get("https://itunes.apple.com/search", params={"term": query, "limit": 6}, headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT)
    resp.raise_for_status()
    items = [
        {"title": r.get("trackName") or r.get("collectionName") or r.get("artistName") or "", "snippet": " · ".join(filter(None, [r.get("artistName"), r.get("kind") or r.get("wrapperType"), r.get("primaryGenreName")])), "url": r.get("trackViewUrl") or r.get("collectionViewUrl") or r.get("artistViewUrl") or ""}
        for r in (resp.json().get("results") or [])[:6]
    ]
    return {"ok": True, "source": "itunes_catalog", "count": len(items), "items": items}


def source_openlibrary_authors(query: str) -> dict[str, Any]:
    resp = requests.get("https://openlibrary.org/search/authors.json", params={"q": query, "limit": 6}, headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT)
    resp.raise_for_status()
    items = [
        {"title": d.get("name") or "", "snippet": " · ".join(filter(None, [d.get("top_work"), f"{d.get('work_count', 0)} works"])), "url": f"https://openlibrary.org/authors/{d.get('key', '')}"}
        for d in (resp.json().get("docs") or [])[:6]
    ]
    return {"ok": True, "source": "openlibrary_authors", "count": len(items), "items": items}


def source_sec_edgar(query: str) -> dict[str, Any]:
    resp = requests.get(
        "https://efts.sec.gov/LATEST/search-index",
        params={"q": query},
        headers={"User-Agent": "OSINT-Workbench/1.0 (contact=local@localhost)", "Accept": "application/json"},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    items = []
    for h in (((resp.json().get("hits") or {}).get("hits")) or [])[:6]:
        src = h.get("_source") or {}
        names = src.get("display_names") or []
        title = names[0] if names else (src.get("form") or h.get("_id") or "SEC Filing")
        items.append({
            "title": str(title),
            "snippet": " · ".join(filter(None, [src.get("form"), src.get("file_date")])),
            "url": f"https://www.sec.gov/edgar/search/#/q={query.replace(' ', '%20')}",
        })
    return {"ok": True, "source": "sec_edgar", "count": len(items), "items": items}


def source_thesportsdb_players(query: str) -> dict[str, Any]:
    api_key = os.getenv("THESPORTSDB_API_KEY", "").strip()
    if not api_key:
        return {"ok": False, "unconfigured": True, "source": "thesportsdb_players", "error": "TheSportsDB disabled free key '3'; set THESPORTSDB_API_KEY (ESPN RSS index remains keyless)."}
    resp = requests.get(f"https://www.thesportsdb.com/api/v1/json/{api_key}/searchplayers.php", params={"p": query}, headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT)
    resp.raise_for_status()
    items = [
        {"title": p.get("strPlayer") or "", "snippet": " · ".join(filter(None, [p.get("strSport"), p.get("strTeam"), p.get("strNationality")])), "url": f"https://www.thesportsdb.com/player/{p.get('idPlayer', '')}" if p.get("idPlayer") else ""}
        for p in (resp.json().get("player") or [])[:6]
    ]
    return {"ok": True, "source": "thesportsdb_players", "count": len(items), "items": items}


def source_clinicaltrials_studies(query: str) -> dict[str, Any]:
    resp = requests.get("https://clinicaltrials.gov/api/v2/studies", params={"query.term": query, "pageSize": 6}, headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT)
    resp.raise_for_status()
    items = []
    for st in (resp.json().get("studies") or [])[:6]:
        ident = ((st.get("protocolSection") or {}).get("identificationModule") or {})
        nct = ident.get("nctId") or ""
        items.append({"title": ident.get("briefTitle") or nct, "snippet": f"{nct} · {(ident.get('organization') or {}).get('fullName', '')}", "url": f"https://clinicaltrials.gov/study/{nct}" if nct else ""})
    return {"ok": True, "source": "clinicaltrials_studies", "count": len(items), "items": items}


def source_federalregister_docs(query: str) -> dict[str, Any]:
    resp = requests.get("https://www.federalregister.gov/api/v1/documents.json", params={"conditions[term]": query, "per_page": 6}, headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT)
    resp.raise_for_status()
    items = [
        {"title": d.get("title") or "", "snippet": f"{d.get('type', '')} · {d.get('publication_date', '')}", "url": d.get("html_url") or ""}
        for d in (resp.json().get("results") or [])[:6]
    ]
    return {"ok": True, "source": "federalregister_docs", "count": len(items), "items": items}

import threading as _threading
_GNEWS_LOCK = _threading.Lock()
_GNEWS_SESSION: requests.Session | None = None


def _gnews_rss_get(rss_query: str) -> str:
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


def _make_social_rss_source(source_key: str, domain: str):
    def _fn(query: str) -> dict[str, Any]:
        clean = (query or "").strip().strip('"')
        if len(clean.split()) >= 2 and "site:" not in clean.lower():
            items = _parse_rss_items(_gnews_rss_get(f'site:{domain} "{clean}"'), limit=8)
            if items:
                return {"ok": True, "source": source_key, "query_mode": "exact_phrase", "count": len(items), "items": items}
        items = _parse_rss_items(_gnews_rss_get(f"site:{domain} {clean}"), limit=8)
        return {"ok": True, "source": source_key, "query_mode": "broad_fallback" if len(clean.split()) >= 2 else "exact_phrase", "count": len(items), "items": items}
    return _fn


def source_google_news_rss(query: str) -> dict[str, Any]:
    """Official Google News public RSS search feed (exact-phrase first, zero HTML scraping)."""
    clean = (query or "").strip().strip('"')
    if len(clean.split()) >= 2 and "site:" not in clean.lower():
        items = _parse_rss_items(_gnews_rss_get(f'"{clean}"'), limit=8)
        if items:
            return {"ok": True, "source": "google_news_rss", "query_mode": "exact_phrase", "count": len(items), "items": items}
    items = _parse_rss_items(_gnews_rss_get(clean), limit=8)
    return {"ok": True, "source": "google_news_rss", "query_mode": "broad_fallback", "count": len(items), "items": items}


def source_bing_news_rss(query: str) -> dict[str, Any]:
    """Official Bing News public RSS search feed (keyless, zero HTML scraping)."""
    resp = requests.get(
        "https://www.bing.com/news/search",
        params={"q": query, "format": "rss"},
        headers={"User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    items = _parse_rss_items(resp.text, limit=8)
    return {"ok": True, "source": "bing_news_rss", "count": len(items), "items": items}


def source_commoncrawl(query: str) -> dict[str, Any]:
    """Public Common Crawl CDX web-crawl index lookup for domains/URLs (keyless)."""
    import json as _json

    host = _host_from_query(query)
    if not host:
        return {"ok": False, "source": "commoncrawl", "error": "Provide a domain or URL for Common Crawl CDX lookup."}
    now = time.monotonic()
    cdx_api = _CC_CACHE["cdx_api"] if (now - _CC_CACHE["ts"]) < 86400 else ""
    if not cdx_api:
        colls = requests.get("https://index.commoncrawl.org/collinfo.json", headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT)
        colls.raise_for_status()
        cdx_api = (colls.json() or [{}])[0].get("cdx-api") or ""
        _CC_CACHE["ts"], _CC_CACHE["cdx_api"] = now, cdx_api
    if not cdx_api:
        return {"ok": False, "source": "commoncrawl", "error": "No active Common Crawl index returned."}
    try:
        resp = requests.get(
            cdx_api,
            params={"url": host, "matchType": "domain", "output": "json", "limit": 8},
            headers={"User-Agent": USER_AGENT},
            timeout=25,
        )
    except requests.Timeout:
        return {"ok": False, "source": "commoncrawl", "error": "Common Crawl CDX server timed out (heavy index load); retry later."}
    if resp.status_code == 404:
        return {"ok": True, "source": "commoncrawl", "host": host, "count": 0, "items": []}
    resp.raise_for_status()
    items = []
    for line in resp.text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = _json.loads(line)
        except Exception:
            continue
        items.append({
            "title": rec.get("url") or host,
            "snippet": f"HTTP {rec.get('status', '')} · {rec.get('mime', '')} · {str(rec.get('timestamp', ''))[:8]}",
            "url": rec.get("url") or "",
        })
    return {"ok": True, "source": "commoncrawl", "host": host, "count": len(items), "items": items}


def source_brave_search(query: str) -> dict[str, Any]:
    """Optional official Brave Search API (set BRAVE_SEARCH_API_KEY env var)."""
    api_key = os.getenv("BRAVE_SEARCH_API_KEY", "").strip()
    if not api_key:
        return {
            "ok": False,
            "unconfigured": True,
            "source": "brave_search",
            "error": "Set BRAVE_SEARCH_API_KEY to query Brave's independent web index directly inside the app.",
        }
    resp = requests.get(
        "https://api.search.brave.com/res/v1/web/search",
        params={"q": query, "count": 8},
        headers={"Accept": "application/json", "X-Subscription-Token": api_key, "User-Agent": USER_AGENT},
        timeout=TIMEOUT,
    )
    resp.raise_for_status()
    items = [
        {
            "title": r.get("title") or r.get("url") or "",
            "snippet": (r.get("description") or "")[:200],
            "url": r.get("url") or "",
        }
        for r in (((resp.json().get("web") or {}).get("results")) or [])[:8]
    ]
    return {"ok": True, "source": "brave_search", "count": len(items), "items": items}


def source_searxng(query: str) -> dict[str, Any]:
    """Query a self-hosted SearXNG metasearch instance (aggregates Google/Bing/DDG/Brave/etc. via local JSON API)."""
    base = os.getenv("SEARXNG_URL", "").strip().rstrip("/")
    if not base:
        return {
            "ok": False,
            "unconfigured": True,
            "source": "searxng",
            "error": "Set SEARXNG_URL (e.g. http://127.0.0.1:8888 after `docker compose -f docker-compose.searxng.yml up -d`).",
        }
    resp = requests.get(
        f"{base}/search",
        params={"q": query, "format": "json"},
        headers={"User-Agent": USER_AGENT},
        timeout=max(TIMEOUT, 15),
    )
    resp.raise_for_status()
    items = [
        {
            "title": r.get("title") or r.get("url") or "",
            "snippet": f"[{', '.join(r.get('engines') or [r.get('engine', '')])}] {(r.get('content') or '')[:180]}",
            "url": r.get("url") or "",
        }
        for r in (resp.json().get("results") or [])[:12]
        if r.get("url")
    ]
    return {"ok": True, "source": "searxng", "count": len(items), "items": items}


def source_gemini_search(query: str) -> dict[str, Any]:
    """Optional official Gemini API with Google Search grounding (uses GEMINI_API_KEY env var)."""
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        return {
            "ok": False,
            "unconfigured": True,
            "source": "gemini_search",
            "error": "Set GEMINI_API_KEY to enable live Gemini Search Grounding (or use the keyless Gemini link in the AI Search tab).",
        }
    model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
    resp = requests.post(
        f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
        headers={"Content-Type": "application/json", "x-goog-api-key": api_key, "User-Agent": USER_AGENT},
        json={
            "contents": [{"parts": [{"text": f"Provide concise, source-grounded public factual findings for: {query}"}]}],
            "tools": [{"google_search": {}}],
        },
        timeout=max(TIMEOUT, 20),
    )
    resp.raise_for_status()
    data = resp.json()
    cand = (data.get("candidates") or [{}])[0]
    parts = ((cand.get("content") or {}).get("parts") or [])
    answer = "\n".join(str(p.get("text") or "") for p in parts if p.get("text")).strip()
    chunks = ((cand.get("groundingMetadata") or {}).get("groundingChunks") or [])
    items = []
    for ch in chunks:
        web = ch.get("web") or {}
        if web.get("uri"):
            items.append({
                "title": web.get("title") or web.get("uri"),
                "snippet": "Gemini Google Search grounding source",
                "url": web["uri"],
            })
    return {"ok": True, "source": "gemini_search", "model": model, "answer": answer, "count": len(items), "items": items}


# Source Registry
SOURCES_REGISTRY: dict[str, dict[str, Any]] = {
    "query_builder": {"label": "Global Search Link Hub (150+)", "category": "Local", "network": False, "mode": "local", "fn": source_query_builder, "desc": "Generates copyable AI search, global engines, social media links, registries & dorks (no scraping)."},
    "local_hash": {"label": "Hash Inspector", "category": "Local", "network": False, "mode": "local", "fn": source_local_hash, "desc": "Identifies MD5/SHA-1/SHA-256 digests locally."},
    "google_news_rss": {"label": "Google News RSS (Index)", "category": "Web Search", "network": True, "mode": "keyless", "fn": source_google_news_rss, "desc": "Official keyless Google News RSS index search."},
    "bing_news_rss": {"label": "Bing News RSS (Index)", "category": "Web Search", "network": True, "mode": "keyless", "fn": source_bing_news_rss, "desc": "Official keyless Bing News RSS index search."},
    **{
        skey: {
            "label": label,
            "category": "Social Index",
            "network": True,
            "mode": "keyless",
            "fn": _make_social_rss_source(skey, dom),
            "desc": f"Publicly indexed {dom} pages via official Google RSS feed (zero scraping, zero login).",
        }
        for skey, dom, label in _SOCIAL_RSS_PLATFORMS
    },
    "commoncrawl": {"label": "Common Crawl Web Index", "category": "Archive", "network": True, "mode": "keyless", "fn": source_commoncrawl, "desc": "Open global web-crawl CDX index for domains & URLs."},
    "brave_search": {"label": "Brave Web Search API", "category": "Web Search", "network": True, "mode": "api_key", "requires_env": ["BRAVE_SEARCH_API_KEY"], "fn": source_brave_search, "desc": "Official Brave Search independent web index API (optional)."},
    "searxng": {"label": "SearXNG Metasearch (Local)", "category": "Web Search", "network": True, "mode": "api_key", "requires_env": ["SEARXNG_URL"], "fn": source_searxng, "desc": "Self-hosted multi-engine web index JSON API (Google/Bing/DDG/Brave). Start via docker-compose.searxng.yml."},
    "gemini_search": {"label": "Gemini Search Grounding", "category": "AI Search", "network": True, "mode": "api_key", "requires_env": ["GEMINI_API_KEY"], "fn": source_gemini_search, "desc": "Official Gemini API with Google Search grounding (optional; reports unconfigured without GEMINI_API_KEY)."},
    "dns": {"label": "DNS Records (DoH)", "category": "Infrastructure", "network": True, "fn": source_dns, "desc": "Queries A, AAAA, MX, NS, TXT, CNAME via Cloudflare DoH."},
    "rdap": {"label": "RDAP Domain Registration", "category": "Infrastructure", "network": True, "fn": source_rdap, "desc": "Official public domain registration dates, status & nameservers."},
    "ip_rdap": {"label": "RDAP Public IP Info", "category": "Infrastructure", "network": True, "fn": source_ip_rdap, "desc": "Public IP block/ASN allocation metadata (blocks private IPs)."},
    "tls_cert": {"label": "TLS Certificate Inspect", "category": "Infrastructure", "network": True, "fn": source_tls_cert, "desc": "Issuer, validity dates, and SAN hostnames (SSRF-guarded)."},
    "http_headers": {"label": "HTTP Security Headers", "category": "Infrastructure", "network": True, "fn": source_http_headers, "desc": "Audits HSTS, CSP, X-Frame-Options & server posture."},
    "crtsh": {"label": "crt.sh CT Logs", "category": "Infrastructure", "network": True, "fn": source_crtsh, "desc": "Public Certificate Transparency logs & discovered subdomains."},
    "wayback": {"label": "Wayback Machine Archive", "category": "Archive", "network": True, "fn": source_wayback, "desc": "Historical snapshots via Internet Archive CDX API."},
    "wikipedia": {"label": "Wikipedia Search", "category": "Knowledge", "network": True, "fn": source_wikipedia, "desc": "Public encyclopedic context & entity summaries."},
    "nominatim": {"label": "OpenStreetMap Geocoder", "category": "Geospatial", "network": True, "fn": source_nominatim, "desc": "Forward & reverse geocoding to plot results on Leaflet map."},
    "github": {"label": "GitHub Public Repos", "category": "Code", "network": True, "fn": source_github, "desc": "Open-source repositories matching topic/project."},
    "openalex": {"label": "OpenAlex Papers", "category": "Academic", "network": True, "fn": source_openalex, "desc": "Scholarly papers, citations & DOIs."},
    "arxiv": {"label": "arXiv Preprints", "category": "Academic", "network": True, "fn": source_arxiv, "desc": "Open-access scientific preprints."},
    "gdelt": {"label": "GDELT Global News", "category": "News", "network": True, "fn": source_gdelt, "desc": "Recent global news coverage for event verification."},
    "wikidata": {"label": "Wikidata Entities", "category": "Knowledge", "network": True, "fn": source_wikidata, "desc": "Structured open knowledge graph entities & identifiers."},
    "duckduckgo": {"label": "DuckDuckGo Instant Answer", "category": "Search", "network": True, "fn": source_duckduckgo, "desc": "Keyless open topic summaries & related links."},
    "orcid": {"label": "ORCID Researchers", "category": "Academic", "network": True, "fn": source_orcid, "desc": "Public verified academic researcher identifiers."},
    "crossref": {"label": "CrossRef Publications", "category": "Academic", "network": True, "fn": source_crossref, "desc": "Open DOI metadata for published research works."},
    "semantic_scholar": {"label": "Semantic Scholar Papers", "category": "Academic", "network": True, "fn": source_semantic_scholar, "desc": "Scholarly papers and citation counts (no API key)."},
    "archive_org": {"label": "Internet Archive Search", "category": "Archive", "network": True, "fn": source_archive_org, "desc": "Public documents, media, books & archived items."},
    "gitlab": {"label": "GitLab Public Projects", "category": "Code", "network": True, "fn": source_gitlab, "desc": "Public GitLab repositories & organizations."},
    "hn_algolia": {"label": "Hacker News (Algolia)", "category": "News", "network": True, "fn": source_hn_algolia, "desc": "Public technology discussions & mentions."},
    "gleif": {"label": "GLEIF Business Registry", "category": "Companies", "network": True, "fn": source_gleif, "desc": "Official global Legal Entity Identifier (LEI) company lookup."},
    "bluesky_actors": {"label": "Bluesky Public Profiles", "category": "Social", "network": True, "fn": source_bluesky_actors, "desc": "AT Protocol public actor directory (keyless)."},
    "bluesky_posts": {"label": "Bluesky Public Posts", "category": "Social", "network": True, "fn": source_bluesky_posts, "desc": "AT Protocol public post search (keyless)."},
    "stackoverflow": {"label": "Stack Overflow Q&A", "category": "Code", "network": True, "fn": source_stackoverflow, "desc": "Public Stack Exchange questions & answers."},
    "codeberg": {"label": "Codeberg Public Repos", "category": "Code", "network": True, "fn": source_codeberg, "desc": "Open-source repositories on Codeberg (Forgejo)."},
    "npm_packages": {"label": "npm Package Registry", "category": "Code", "network": True, "fn": source_npm_packages, "desc": "Published JavaScript/TypeScript packages & authors."},
    "huggingface": {"label": "Hugging Face Models", "category": "AI / ML", "network": True, "fn": source_huggingface, "desc": "Public ML models & organizations on Hugging Face."},
    "pubmed": {"label": "PubMed Biomedical", "category": "Academic", "network": True, "fn": source_pubmed, "desc": "NCBI PubMed peer-reviewed literature index."},
    "europepmc": {"label": "Europe PMC Literature", "category": "Academic", "network": True, "fn": source_europepmc, "desc": "Open life-sciences & biomedical publications."},
    "dblp": {"label": "DBLP CS Bibliography", "category": "Academic", "network": True, "fn": source_dblp, "desc": "Computer science publications & proceedings."},
    "zenodo": {"label": "Zenodo Open Science", "category": "Academic", "network": True, "fn": source_zenodo, "desc": "CERN open-access datasets, papers & software."},
    "openlibrary": {"label": "Open Library Catalog", "category": "Archive", "network": True, "fn": source_openlibrary, "desc": "Public books, editions & author records."},
    "openlibrary_authors": {"label": "Open Library Authors", "category": "Arts & Media", "network": True, "mode": "keyless", "fn": source_openlibrary_authors, "desc": "Novelists, historians, journalists, teachers & poets."},
    "tvmaze_people": {"label": "TVMaze (Actors & TV/Film)", "category": "Arts & Media", "network": True, "mode": "keyless", "fn": source_tvmaze_people, "desc": "Actors, hosts, directors & TV/film personalities."},
    "musicbrainz_artists": {"label": "MusicBrainz Artists", "category": "Arts & Media", "network": True, "mode": "keyless", "fn": source_musicbrainz_artists, "desc": "Musicians, singers, bands & composers."},
    "itunes_catalog": {"label": "Apple iTunes Catalog", "category": "Arts & Media", "network": True, "mode": "keyless", "fn": source_itunes_catalog, "desc": "Podcasts, music, audiobooks, movies & creators."},
    "thesportsdb_players": {"label": "TheSportsDB Athletes", "category": "Sports", "network": True, "mode": "api_key", "requires_env": ["THESPORTSDB_API_KEY"], "fn": source_thesportsdb_players, "desc": "Athletes & coaches (requires THESPORTSDB_API_KEY after free key '3' retirement)."},
    "sec_edgar": {"label": "SEC EDGAR Filings", "category": "Legal & Gov", "network": True, "mode": "keyless", "fn": source_sec_edgar, "desc": "Official US SEC public filings & corporate disclosures."},
    "clinicaltrials_studies": {"label": "ClinicalTrials.gov", "category": "Medical", "network": True, "mode": "keyless", "fn": source_clinicaltrials_studies, "desc": "Official NIH clinical trials & medical studies."},
    "federalregister_docs": {"label": "Federal Register (Legal)", "category": "Legal & Gov", "network": True, "mode": "keyless", "fn": source_federalregister_docs, "desc": "Official public regulatory, policy & legal documents."},
    "wikimedia_commons": {"label": "Wikimedia Commons", "category": "Media", "network": True, "fn": source_wikimedia_commons, "desc": "Open-license photos, diagrams & media files."},
    "ror_orgs": {"label": "ROR Research Orgs", "category": "Companies", "network": True, "fn": source_ror_orgs, "desc": "Global registry of universities, labs & institutes."},
    "loc_gov": {"label": "Library of Congress", "category": "Archive", "network": True, "fn": source_loc_gov, "desc": "US Library of Congress public digitized collections."},
}

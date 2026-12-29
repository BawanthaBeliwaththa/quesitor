"""Multi-source OSINT research orchestrator with correlation & guardrails."""

from __future__ import annotations

import os
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from app.config import get_data_dir, load_config
from app.guardrails import enforce_no_individual_targeting
from app.research.classifier import classify_query
from app.research.db import save_research_run
from app.research.sources import SOURCES_REGISTRY

DEFAULT_CACHE_TTL_S = 300
_CACHE_LOCK = threading.Lock()
_RESEARCH_CACHE: dict[tuple[str, str], tuple[float, dict[str, Any]]] = {}
_SOURCE_STATS: dict[str, dict[str, Any]] = {}

ITEM_SOURCES = {
    "sec_edgar", "web_reuters", "web_soundcloud", "web_flickr", "web_vimeo",
    "profile_linkedin_in", "web_imdb", "web_goodreads", "web_spotify",
    "web_behance", "web_pinterest", "web_espn", "web_forbes", "web_bbc",
    "web_crunchbase", "web_eventbrite", "web_researchgate",
    "tvmaze_people", "musicbrainz_artists", "itunes_catalog",
    "openlibrary_authors", "thesportsdb_players", "clinicaltrials_studies",
    "federalregister_docs",
    "social_linkedin",
    "social_facebook",
    "social_instagram",
    "social_tiktok",
    "social_youtube",
    "social_x",
    "social_medium",
    "social_substack",
    "social_quora",
    "google_news_rss",
    "bing_news_rss",
    "commoncrawl",
    "brave_search",
    "searxng",
    "gemini_search",
    "wikipedia", "wikidata", "duckduckgo", "orcid", "crossref",
    "semantic_scholar", "archive_org", "github", "gitlab", "openalex",
    "arxiv", "gdelt", "hn_algolia", "gleif", "bluesky_actors",
    "bluesky_posts", "stackoverflow", "codeberg", "npm_packages",
    "huggingface", "pubmed", "europepmc", "dblp", "zenodo",
    "openlibrary", "wikimedia_commons", "ror_orgs", "loc_gov",
}


def source_mode(meta: dict[str, Any]) -> str:
    if meta.get("mode"):
        return str(meta["mode"])
    return "keyless" if meta.get("network") else "local"


def is_source_configured(meta: dict[str, Any]) -> bool:
    req = meta.get("requires_env") or []
    return all(bool(os.getenv(k, "").strip()) for k in req)


def clear_research_cache() -> int:
    with _CACHE_LOCK:
        n = len(_RESEARCH_CACHE)
        _RESEARCH_CACHE.clear()
        return n


def get_providers_status() -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    ready_keyless = 0
    ready_api_key = 0
    unconfigured = 0
    with _CACHE_LOCK:
        cache_entries = len(_RESEARCH_CACHE)
        stats_copy = {k: dict(v) for k, v in _SOURCE_STATS.items()}
    for key, meta in SOURCES_REGISTRY.items():
        mode = source_mode(meta)
        configured = is_source_configured(meta)
        if mode == "keyless":
            ready_keyless += 1
        elif mode == "api_key":
            if configured:
                ready_api_key += 1
            else:
                unconfigured += 1
        st = stats_copy.get(key, {})
        items.append({
            "key": key,
            "label": meta["label"],
            "category": meta["category"],
            "network": bool(meta.get("network")),
            "mode": mode,
            "requires_env": list(meta.get("requires_env") or []),
            "configured": configured,
            "status": "ready" if configured else "unconfigured",
            "cache_ttl_s": int(meta.get("cache_ttl_s", DEFAULT_CACHE_TTL_S if meta.get("network") else 0)),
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


def _invoke_source_cached(sk: str, query: str) -> dict[str, Any]:
    meta = SOURCES_REGISTRY[sk]
    ttl = int(meta.get("cache_ttl_s", DEFAULT_CACHE_TTL_S if meta.get("network") else 0))
    ckey = (sk, query.strip().lower())
    now = time.monotonic()
    if ttl > 0:
        with _CACHE_LOCK:
            hit = _RESEARCH_CACHE.get(ckey)
            if hit and now < hit[0]:
                st = _SOURCE_STATS.setdefault(sk, {"calls": 0, "cache_hits": 0, "errors": 0})
                st["calls"] += 1
                st["cache_hits"] += 1
                st["last_status"] = "cached"
                st["last_latency_ms"] = 0
                payload = dict(hit[1])
                payload["cached"] = True
                payload["latency_ms"] = 0
                return payload

    t0 = time.perf_counter()
    try:
        res = meta["fn"](query)
    except Exception as exc:
        ms = int((time.perf_counter() - t0) * 1000)
        with _CACHE_LOCK:
            st = _SOURCE_STATS.setdefault(sk, {"calls": 0, "cache_hits": 0, "errors": 0})
            st["calls"] += 1
            st["errors"] += 1
            st["last_latency_ms"] = ms
            st["last_status"] = "error"
        return {"ok": False, "source": sk, "error": str(exc), "latency_ms": ms, "cached": False}

    ms = int((time.perf_counter() - t0) * 1000)
    out = dict(res)
    out["latency_ms"] = ms
    out["cached"] = False
    with _CACHE_LOCK:
        st = _SOURCE_STATS.setdefault(sk, {"calls": 0, "cache_hits": 0, "errors": 0})
        st["calls"] += 1
        if not out.get("ok"):
            st["errors"] += 1
        st["last_latency_ms"] = ms
        st["last_status"] = "ok" if out.get("ok") else ("unconfigured" if out.get("unconfigured") else "error")
        if ttl > 0 and out.get("ok"):
            _RESEARCH_CACHE[ckey] = (now + ttl, dict(res))
    return out


def _correlate_summary(info: dict[str, Any], results: dict[str, Any]) -> dict[str, Any]:
    """Build cross-source highlights: map points, timeline dates, subdomains, and source hit counts."""
    map_points: list[dict[str, Any]] = []
    findings_count = 0
    errors: list[str] = []

    for key, res in results.items():
        if not res.get("ok"):
            if res.get("error"):
                errors.append(f"{key}: {res['error']}")
            continue
        if key == "nominatim":
            for p in res.get("places", []):
                map_points.append({"lat": p["lat"], "lon": p["lon"], "label": p.get("name", ""), "source": "nominatim"})
            findings_count += len(res.get("places", []))
        elif key == "crtsh":
            findings_count += len(res.get("subdomains", []))
        elif key == "dns":
            findings_count += sum(len(v) for v in (res.get("records") or {}).values())
        elif key in ITEM_SOURCES:
            findings_count += len(res.get("items", []))
        elif key == "wayback":
            findings_count += len(res.get("snapshots", []))
        elif key == "query_builder":
            findings_count += len(res.get("links", []))
        else:
            findings_count += 1

    timeline: list[dict[str, str]] = []
    if (rdap := results.get("rdap")) and rdap.get("ok"):
        for act, dt in (rdap.get("events") or {}).items():
            timeline.append({"event": f"RDAP: {act}", "date": str(dt)[:10]})
    if (tls := results.get("tls_cert")) and tls.get("ok"):
        if tls.get("not_before"):
            timeline.append({"event": "TLS Issued", "date": str(tls["not_before"])})
        if tls.get("not_after"):
            timeline.append({"event": "TLS Expires", "date": str(tls["not_after"])})
    if (wb := results.get("wayback")) and wb.get("ok") and wb.get("snapshots"):
        snaps = wb["snapshots"]
        timeline.append({"event": "Wayback First Sample", "date": snaps[0]["date"]})
        timeline.append({"event": "Wayback Latest Sample", "date": snaps[-1]["date"]})

    return {
        "query_kind": info["kind"],
        "sources_succeeded": sum(1 for r in results.values() if r.get("ok")),
        "sources_total": len(results),
        "total_findings": findings_count,
        "map_points": map_points,
        "timeline": timeline,
        "errors": errors,
    }


def run_research(
    query: str,
    requested_sources: list[str] | None = None,
    allow_network: bool = False,
    target_individual: str | None = None,
) -> dict[str, Any]:
    enforce_no_individual_targeting(target_individual)
    clean_q = (query or "").strip()
    if not clean_q:
        raise ValueError("Research query cannot be empty.")

    cfg = load_config()
    net_allowed = bool(allow_network) or bool(cfg.get("network", {}).get("enabled", False))
    info = classify_query(clean_q)

    selected = requested_sources if requested_sources else info["suggested_sources"]
    valid_sources = [s for s in selected if s in SOURCES_REGISTRY]
    if not valid_sources:
        valid_sources = ["query_builder"]

    results: dict[str, Any] = {}
    to_run: list[str] = []
    for skey in valid_sources:
        meta = SOURCES_REGISTRY[skey]
        if meta["network"] and not net_allowed:
            results[skey] = {
                "ok": False,
                "source": skey,
                "skipped": True,
                "error": "Skipped (offline mode). Enable 'Allow public-API network lookups' to query live sources.",
            }
        elif meta.get("network") and not is_source_configured(meta):
            req_env = ", ".join(meta.get("requires_env") or [])
            results[skey] = {
                "ok": False,
                "source": skey,
                "unconfigured": True,
                "skipped": True,
                "error": f"Auto-API skipped: missing env var(s) {req_env}.",
            }
        else:
            to_run.append(skey)

    with ThreadPoolExecutor(max_workers=min(5, max(1, len(to_run)))) as pool:
        futs = {pool.submit(_invoke_source_cached, sk, clean_q): sk for sk in to_run}
        for fut in as_completed(futs):
            sk = futs[fut]
            try:
                results[sk] = fut.result()
            except Exception as exc:
                results[sk] = {"ok": False, "source": sk, "error": str(exc)}

    summary = _correlate_summary(info, results)
    run_id = uuid.uuid4().hex[:12]
    return save_research_run(
        run_id=run_id,
        query=clean_q,
        kind=info["kind"],
        network_used=net_allowed and bool(to_run),
        sources=valid_sources,
        results=results,
        summary=summary,
        data_dir=get_data_dir(cfg),
    )


def render_research_markdown(run: dict[str, Any]) -> str:
    lines = [
        f"# OSINT Research Brief — `{run['query']}`",
        "",
        f"- **Run ID**: `{run['run_id']}`",
        f"- **Query Type**: `{run['kind']}`",
        f"- **Created**: {run['created_at']}",
        f"- **Sources Succeeded**: {run['summary'].get('sources_succeeded', 0)} / {run['summary'].get('sources_total', 0)}",
        "",
    ]
    if run["summary"].get("timeline"):
        lines.append("## Timeline")
        for t in run["summary"]["timeline"]:
            lines.append(f"- **{t['event']}**: {t['date']}")
        lines.append("")
    for src, payload in run.get("results", {}).items():
        lines.append(f"## Source: `{src}`")
        if not payload.get("ok"):
            lines.append(f"_Skipped / error: {payload.get('error', 'unavailable')}_")
            lines.append("")
            continue
        if src == "dns":
            for rt, vals in (payload.get("records") or {}).items():
                lines.append(f"- **{rt}**: {', '.join(vals[:8])}")
        elif src == "crtsh":
            lines.append(f"- **Subdomains ({len(payload.get('subdomains', []))})**: {', '.join(payload.get('subdomains', [])[:25])}")
        elif src == "wayback":
            for s in payload.get("snapshots", [])[:10]:
                lines.append(f"- {s['date']} ({s['status']}): {s['archive_url']}")
        elif src == "nominatim":
            for p in payload.get("places", []):
                lines.append(f"- {p['name']} (`{p['lat']:.4f}, {p['lon']:.4f}`)")
        elif src in ITEM_SOURCES:
            if payload.get("answer"):
                lines.append(str(payload["answer"]))
                lines.append("")
            for it in payload.get("items", []):
                title = it.get("title") or it.get("full_name") or ""
                lines.append(f"- [{title}]({it.get('url', '')})")
        elif src == "query_builder":
            for lk in payload.get("links", []):
                lines.append(f"- [{lk['label']}]({lk['url']})")
        else:
            lines.append(f"```\n{payload}\n```")
        lines.append("")
    if run.get("notes"):
        lines.append("## Analyst Notes")
        lines.append(run["notes"])
        lines.append("")
    return "\n".join(lines)


def render_research_html(run: dict[str, Any]) -> str:
    """Render a self-contained printable HTML research brief (XSS-escaped)."""
    import html as _h
    import json as _j

    def e(val: Any) -> str:
        return _h.escape("" if val is None else str(val))

    tags_html = " ".join(f'<span class="tag">{e(t)}</span>' for t in (run.get("tags") or []))
    tl_rows = "".join(
        f"<tr><td>{e(t['event'])}</td><td><strong>{e(t['date'])}</strong></td></tr>"
        for t in (run.get("summary", {}).get("timeline") or [])
    )
    sections = []
    for src, payload in (run.get("results") or {}).items():
        status_cls = "ok" if payload.get("ok") else "off"
        status_lbl = "OK" if payload.get("ok") else ("SKIPPED" if payload.get("skipped") else "ERROR")
        if payload.get("ok"):
            if src == "query_builder":
                inner = "<ul>" + "".join(
                    f'<li><strong>{e(l["category"])}</strong>: <a href="{e(l["url"])}" target="_blank" rel="noopener">{e(l["label"])}</a></li>'
                    for l in payload.get("links", [])
                ) + "</ul>"
            elif src == "dns":
                inner = "<ul>" + "".join(
                    f"<li><strong>{e(rt)}</strong>: {e(', '.join(vals))}</li>"
                    for rt, vals in (payload.get("records") or {}).items()
                ) + "</ul>"
            elif src == "crtsh":
                inner = f"<p>Certificates: {e(payload.get('cert_entries', 0))} | Unique subdomains: {len(payload.get('subdomains', []))}</p><p>{e(', '.join(payload.get('subdomains', [])[:40]))}</p>"
            elif src == "wayback":
                inner = "<ul>" + "".join(
                    f'<li>{e(s["date"])} ({e(s["status"])}) — <a href="{e(s["archive_url"])}" target="_blank" rel="noopener">{e(s["url"])}</a></li>'
                    for s in payload.get("snapshots", [])
                ) + "</ul>"
            elif src in ITEM_SOURCES:
                ans = f"<p style='white-space:pre-wrap'>{e(payload['answer'])}</p>" if payload.get("answer") else ""
                inner = ans + "<ul>" + "".join(
                    f'<li><a href="{e(it.get("url", "#"))}" target="_blank" rel="noopener">{e(it.get("title") or it.get("full_name") or "")}</a></li>'
                    for it in payload.get("items", [])
                ) + "</ul>"
            else:
                inner = f"<pre>{e(_j.dumps(payload, indent=2))}</pre>"
        else:
            inner = f"<p class='muted'>{e(payload.get('error', 'Unavailable'))}</p>"
        sections.append(f'<section class="card"><h2>{e(src)} <span class="badge {status_cls}">{status_lbl}</span></h2>{inner}</section>')

    notes_block = f'<section class="card"><h2>Analyst Notes</h2><p style="white-space:pre-wrap">{e(run.get("notes"))}</p></section>' if run.get("notes") else ""
    tl_block = f'<section class="card"><h2>Correlated Timeline</h2><table>{tl_rows}</table></section>' if tl_rows else ""

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>OSINT Research Brief — {e(run['query'])}</title>
<style>
body{{font-family:-apple-system,Segoe UI,sans-serif;background:#0f172a;color:#f1f5f9;max-width:960px;margin:0 auto;padding:28px 20px;line-height:1.5}}
header{{border-bottom:2px solid #38bdf8;padding-bottom:14px;margin-bottom:20px}}
h1{{margin:0;color:#38bdf8;font-size:22px}} h2{{margin:0 0 10px;font-size:15px;color:#a5b4fc;display:flex;justify-content:space-between}}
.card{{background:#1e293b;border:1px solid rgba(148,163,184,.2);border-radius:10px;padding:15px;margin-bottom:14px}}
.badge{{font-size:11px;padding:2px 8px;border-radius:999px}} .ok{{background:rgba(16,185,129,.2);color:#6ee7b7}} .off{{background:rgba(245,158,11,.2);color:#fcd34d}}
.tag{{display:inline-block;background:#312e81;color:#c7d2fe;padding:2px 8px;border-radius:999px;font-size:11px;margin-right:5px}}
.muted{{color:#94a3b8}} a{{color:#7dd3fc}} pre{{background:#020617;padding:10px;border-radius:6px;overflow:auto;font-size:11.5px}}
table{{width:100%;border-collapse:collapse;font-size:13px}} td{{padding:6px;border-bottom:1px solid rgba(148,163,184,.18)}}
</style></head><body>
<header><h1>OSINT Research Brief: {e(run['query'])}</h1>
<p class="muted">Run ID: {e(run['run_id'])} · Kind: {e(run['kind'])} · Created: {e(run['created_at'])} · Sources OK: {e(run['summary'].get('sources_succeeded',0))}/{e(run['summary'].get('sources_total',0))}</p>
<div>{tags_html}</div></header>
{notes_block}{tl_block}{"".join(sections)}
</body></html>"""

"""Source-grounded AI Search synthesis across retrieved public findings.

Cascade (honest, zero fabrication):
  1. Gemini API (`GEMINI_API_KEY`) — live Google Search grounding + synthesis
  2. Local Ollama (`OLLAMA_BASE_URL`, default http://localhost:11434) — free private LLM synthesis
  3. OpenAI-compatible API (`OPENAI_API_KEY`) — synthesis over retrieved evidence
  4. Local Extractive Synthesizer (always ready, zero API keys, zero external deps) —
     ranks, groups, corroborates, and drafts a cited plain-language research brief.
"""

from __future__ import annotations

import os
import re
from collections import Counter
from typing import Any

import requests

USER_AGENT = "OSINT-Workbench-AISynth/1.0 (+local-first)"


def _collect_evidence(results: dict[str, Any], max_items: int = 40) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    for src, payload in (results or {}).items():
        if not isinstance(payload, dict) or not payload.get("ok"):
            continue
        if src == "query_builder":
            continue
        if payload.get("answer"):
            items.append({
                "source": src,
                "title": f"{src} grounded answer",
                "snippet": str(payload["answer"])[:360],
                "url": "",
            })
        if src == "nominatim":
            for p in (payload.get("places") or [])[:4]:
                items.append({
                    "source": src,
                    "title": str(p.get("name") or ""),
                    "snippet": f"{p.get('lat')}, {p.get('lon')} ({p.get('type') or 'place'})",
                    "url": f"https://www.openstreetmap.org/?mlat={p.get('lat')}&mlon={p.get('lon')}#map=13/{p.get('lat')}/{p.get('lon')}",
                })
        elif src == "dns":
            for rt, vals in (payload.get("records") or {}).items():
                items.append({"source": src, "title": f"DNS {rt}", "snippet": ", ".join(str(v) for v in vals[:6]), "url": ""})
        elif src == "crtsh":
            subs = payload.get("subdomains") or []
            if subs:
                items.append({"source": src, "title": f"{len(subs)} Certificate Subdomains", "snippet": ", ".join(str(s) for s in subs[:10]), "url": f"https://crt.sh/?q={payload.get('host','')}"})
        elif src == "wayback":
            for s in (payload.get("snapshots") or [])[:5]:
                items.append({"source": src, "title": f"Snapshot {s.get('date')}", "snippet": f"HTTP {s.get('status')}", "url": str(s.get("archive_url") or "")})
        elif src == "tls_cert":
            items.append({"source": src, "title": f"TLS Cert: {payload.get('subject','')}", "snippet": f"Issuer: {payload.get('issuer','')} | Valid: {payload.get('not_before','')} -> {payload.get('not_after','')}", "url": ""})
        else:
            for it in (payload.get("items") or [])[:6]:
                if not isinstance(it, dict):
                    continue
                items.append({
                    "source": src,
                    "title": str(it.get("title") or it.get("full_name") or "").strip(),
                    "snippet": str(it.get("snippet") or it.get("description") or it.get("summary") or "")[:240].strip(),
                    "url": str(it.get("url") or it.get("source_url") or "").strip(),
                })
        if len(items) >= max_items:
            break
    return items[:max_items]


def _prompt_for_evidence(query: str, evidence: list[dict[str, str]]) -> str:
    if not evidence:
        return f"Provide a concise, source-cited public factual overview for: {query}"
    ctx = "\n".join(
        f"[{i+1}] ({e['source']}) {e['title']} — {e['snippet']} | URL: {e['url']}"
        for i, e in enumerate(evidence[:25])
    )
    return (
        f"You are an objective OSINT research synthesizer. Answer for query: {query}\n"
        "Use ONLY the cited evidence below (plus Google Search grounding if enabled). "
        "Cite sources inline as [1], [2], etc. Never fabricate facts.\n\n"
        f"Evidence:\n{ctx}"
    )


def _try_gemini(query: str, evidence: list[dict[str, str]], allow_network: bool) -> dict[str, Any] | None:
    key = os.getenv("GEMINI_API_KEY", "").strip()
    if not key or not allow_network:
        return None
    model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
    try:
        resp = requests.post(
            f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
            headers={"Content-Type": "application/json", "x-goog-api-key": key, "User-Agent": USER_AGENT},
            json={
                "contents": [{"parts": [{"text": _prompt_for_evidence(query, evidence)}]}],
                "tools": [{"google_search": {}}],
            },
            timeout=25,
        )
        resp.raise_for_status()
        data = resp.json()
        cand = (data.get("candidates") or [{}])[0]
        parts = ((cand.get("content") or {}).get("parts") or [])
        text = "\n".join(str(p.get("text") or "") for p in parts if p.get("text")).strip()
        if not text:
            return None
        citations = [
            {"title": (ch.get("web") or {}).get("title") or (ch.get("web") or {}).get("uri"), "url": (ch.get("web") or {}).get("uri"), "source": "gemini_grounding"}
            for ch in ((cand.get("groundingMetadata") or {}).get("groundingChunks") or [])
            if (ch.get("web") or {}).get("uri")
        ]
        for e in evidence:
            if e["url"]:
                citations.append({"title": e["title"] or e["source"], "url": e["url"], "source": e["source"]})
        return {"backend": "gemini", "model": model, "summary": text, "citations": citations[:20]}
    except Exception:
        return None


def _try_ollama(query: str, evidence: list[dict[str, str]]) -> dict[str, Any] | None:
    base = (os.getenv("OLLAMA_BASE_URL") or os.getenv("COMMENT_ANALYZER_BASE_URL") or "http://localhost:11434").rstrip("/")
    model = (os.getenv("OLLAMA_MODEL") or os.getenv("COMMENT_ANALYZER_MODEL") or "").strip()
    try:
        tags = requests.get(f"{base}/api/tags", timeout=2)
        if not tags.ok:
            return None
        models = [m.get("name", "") for m in (tags.json().get("models") or []) if m.get("name")]
        if not models:
            return None
        chosen = model if model in models else models[0]
        resp = requests.post(
            f"{base}/api/generate",
            json={"model": chosen, "prompt": _prompt_for_evidence(query, evidence), "stream": False},
            timeout=45,
        )
        resp.raise_for_status()
        text = str(resp.json().get("response") or "").strip()
        if not text:
            return None
        citations = [{"title": e["title"] or e["source"], "url": e["url"], "source": e["source"]} for e in evidence if e["url"]]
        return {"backend": "ollama", "model": chosen, "summary": text, "citations": citations[:20]}
    except Exception:
        return None


def _try_openai(query: str, evidence: list[dict[str, str]], allow_network: bool) -> dict[str, Any] | None:
    key = os.getenv("OPENAI_API_KEY", "").strip()
    if not key or not allow_network:
        return None
    base = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    model = os.getenv("OPENAI_MODEL", "gpt-4o-mini").strip() or "gpt-4o-mini"
    try:
        resp = requests.post(
            f"{base}/chat/completions",
            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
            json={
                "model": model,
                "messages": [{"role": "user", "content": _prompt_for_evidence(query, evidence)}],
                "temperature": 0.1,
            },
            timeout=25,
        )
        resp.raise_for_status()
        text = str(resp.json()["choices"][0]["message"]["content"]).strip()
        citations = [{"title": e["title"] or e["source"], "url": e["url"], "source": e["source"]} for e in evidence if e["url"]]
        return {"backend": "openai", "model": model, "summary": text, "citations": citations[:20]}
    except Exception:
        return None


def _extractive_synthesize(query: str, evidence: list[dict[str, str]]) -> dict[str, Any]:
    """Deterministic local AI-style research synthesizer (zero API keys, zero fabrication)."""
    if not evidence:
        return {
            "backend": "local_extractive",
            "model": "deterministic-ranker-v1",
            "summary": (
                f'No live indexed API findings were collected yet for "{query}". '
                "Enable public-API lookups (or start local SearXNG via docker-compose.searxng.yml), "
                "or launch a Chrome/Firefox Incognito Search Pack to check live web indexes directly."
            ),
            "citations": [],
            "themes": [],
            "prompt_for_ai": f"Search the public web with cited sources and summarize verified facts about: {query}",
        }

    src_counts = Counter(e["source"] for e in evidence)
    stop = {"the", "and", "for", "with", "that", "from", "this", "are", "was", "have", "http", "https", "www", "com", "org"}
    tokens = re.findall(r"[A-Za-z0-9]{4,}", " ".join(f"{e['title']} {e['snippet']}" for e in evidence).lower())
    themes = [w for w, _ in Counter(t for t in tokens if t not in stop and t != query.lower()).most_common(8)]

    lines = [
        f'Synthesized {len(evidence)} verified finding(s) across {len(src_counts)} source(s) for "{query}".',
        f"Top corroborating sources: {', '.join(f'{k} ({v})' for k, v in src_counts.most_common(6))}.",
    ]
    if themes:
        lines.append(f"Recurring terms: {', '.join(themes)}.")
    lines.append("")
    lines.append("Key highlights:")
    citations = []
    for idx, e in enumerate(evidence[:10], start=1):
        snip = f" — {e['snippet'][:140]}" if e["snippet"] else ""
        lines.append(f"[{idx}] ({e['source']}) {e['title']}{snip}")
        if e["url"]:
            citations.append({"title": e["title"] or e["source"], "url": e["url"], "source": e["source"]})

    return {
        "backend": "local_extractive",
        "model": "deterministic-ranker-v1",
        "summary": "\n".join(lines),
        "citations": citations,
        "themes": themes,
        "prompt_for_ai": _prompt_for_evidence(query, evidence),
    }


def _rank_and_dedupe_evidence(query: str, items: list[dict[str, str]], max_items: int = 30) -> list[dict[str, str]]:
    """Deduplicate by canonical URL/title and rank exact-phrase matches highest."""
    qn = re.sub(r"[^a-z0-9\s]", " ", (query or "").lower()).split()
    q_phrase = " ".join(qn)
    seen_keys: set[str] = set()
    scored: list[tuple[int, dict[str, str]]] = []
    for it in items:
        url = (it.get("url") or "").split("?")[0].rstrip("/").lower().replace("www.", "")
        tkey = re.sub(r"[^a-z0-9]", "", (it.get("title") or "").lower())[:60]
        dedup_k = url or tkey
        if dedup_k and dedup_k in seen_keys:
            continue
        if dedup_k:
            seen_keys.add(dedup_k)
        hay = re.sub(r"[^a-z0-9\s]", " ", f"{it.get('title', '')} {it.get('snippet', '')}".lower())
        pts = 0
        if q_phrase and q_phrase in hay:
            pts += 10
        pts += sum(2 for tok in qn if len(tok) >= 2 and tok in hay.split())
        if it.get("url"):
            pts += 1
        scored.append((pts, it))
    scored.sort(key=lambda x: x[0], reverse=True)
    return [x[1] for x in scored[:max_items]]


def synthesize_research(query: str, results: dict[str, Any], allow_network: bool = False) -> dict[str, Any]:
    evidence = _rank_and_dedupe_evidence(query, _collect_evidence(results, max_items=80), max_items=30)
    for fn in (
        lambda: _try_gemini(query, evidence, allow_network),
        lambda: _try_ollama(query, evidence),
        lambda: _try_openai(query, evidence, allow_network),
    ):
        res = fn()
        if res is not None:
            res.setdefault("prompt_for_ai", _prompt_for_evidence(query, evidence))
            res["evidence_count"] = len(evidence)
            return res
    out = _extractive_synthesize(query, evidence)
    out["evidence_count"] = len(evidence)
    return out

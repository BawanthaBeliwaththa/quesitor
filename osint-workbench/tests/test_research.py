"""Tests for the Multi-Source Public OSINT Research Hub."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.database import init_db
from app.main import app
from app.research import sources
from app.research.classifier import build_search_links, classify_query
from app.research.db import init_research_db


@pytest.fixture()
def client(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("OSINT_DATA_DIR", str(tmp_path / "data"))
    init_db(tmp_path / "data")
    init_research_db(tmp_path / "data")
    with TestClient(app) as tc:
        yield tc


def test_classifier_all_query_types():
    assert classify_query("example.org")["kind"] == "domain"
    assert classify_query("https://example.org/page")["kind"] == "url"
    assert classify_query("8.8.8.8")["kind"] == "ip"
    assert classify_query("127.0.0.1")["is_private"] is True
    assert classify_query("a" * 64)["kind"] == "hash"
    assert classify_query("6.9271, 79.8612")["kind"] == "coordinates"
    assert classify_query("Colombo lighthouse")["kind"] == "topic"


def test_dork_builder_zero_network():
    links = build_search_links("example.org")
    cats = {lk["category"] for lk in links}
    assert {"AI Search", "Web Search", "Regional", "Social Media", "Platform Dorks", "Academic", "Code & Dev", "Companies", "Archive", "News", "Maps", "Domain"}.issubset(cats)
    assert len(links) >= 150
    assert any("gemini.google.com" in lk["url"] for lk in links)
    assert any("perplexity.ai" in lk["url"] for lk in links)
    assert any("whatsapp.com/channel" in lk["query"] for lk in links)
    assert any("crt.sh" in lk["url"] for lk in links)
    assert any("web.archive.org" in lk["url"] for lk in links)
    assert any("bsky.app" in lk["url"] for lk in links)


def test_sources_endpoint_and_offline_enforcement(client: TestClient):
    s = client.get("/api/research/sources")
    assert s.status_code == 200
    assert s.json()["count"] >= 77
    prov = client.get("/api/research/providers")
    assert prov.status_code == 200
    pb = prov.json()
    assert pb["ready_keyless"] >= 71
    for sk in ("social_linkedin", "social_facebook", "social_instagram", "social_tiktok", "social_youtube", "social_x", "social_medium", "social_substack", "social_quora"):
        assert any(x["key"] == sk and x["mode"] == "keyless" for x in pb["items"])
    assert any(x["key"] == "gemini_search" and x["mode"] == "api_key" for x in pb["items"])
    assert any(x["key"] == "searxng" and x["mode"] == "api_key" for x in pb["items"])
    assert any(x["key"] == "brave_search" and x["mode"] == "api_key" for x in pb["items"])
    assert any(x["key"] == "google_news_rss" and x["mode"] == "keyless" for x in pb["items"])
    assert any(x["key"] == "bing_news_rss" and x["mode"] == "keyless" for x in pb["items"])
    assert any(x["key"] == "commoncrawl" and x["mode"] == "keyless" for x in pb["items"])
    assert client.post("/api/research/cache/clear").status_code == 200

    ai_r = client.post("/api/research/ai-search", json={"query": "example.org", "sources": ["query_builder"], "allow_network": False})
    assert ai_r.status_code == 201
    assert ai_r.json()["ai_synthesis"]["backend"] == "local_extractive"
    assert "prompt_for_ai" in ai_r.json()["ai_synthesis"]

    # Network disabled by default -> DNS skipped cleanly without outbound call
    r = client.post("/api/research/run", json={"query": "example.org", "sources": ["query_builder", "dns"], "allow_network": False})
    assert r.status_code == 201
    data = r.json()
    assert data["results"]["query_builder"]["ok"] is True
    assert data["results"]["dns"]["skipped"] is True

    # Saved run appears in history and exports Markdown brief
    rid = data["run_id"]
    assert any(x["run_id"] == rid for x in client.get("/api/research/runs").json()["items"])
    md = client.get(f"/api/research/runs/{rid}/report")
    assert md.status_code == 200
    assert "OSINT Research Brief" in md.text

    # Case notes, tags, HTML brief & JSON export
    upd = client.patch(f"/api/research/runs/{rid}", json={"notes": "Verified domain ownership.", "tags": ["case-1", "dns"]})
    assert upd.status_code == 200
    assert upd.json()["notes"] == "Verified domain ownership."
    assert upd.json()["tags"] == ["case-1", "dns"]
    assert any(x["run_id"] == rid for x in client.get("/api/research/runs?tag=case-1").json()["items"])
    html_rep = client.get(f"/api/research/runs/{rid}/report.html")
    assert html_rep.status_code == 200
    assert "Verified domain ownership." in html_rep.text
    assert client.get(f"/api/research/runs/{rid}/report.json").status_code == 200
    assert client.delete(f"/api/research/runs/{rid}").status_code == 200

    # Batch scan & system capabilities diagnostics
    batch = client.post("/api/research/batch", json={"queries": ["example.org", "ietf.org"], "sources": ["query_builder"], "allow_network": False})
    assert batch.status_code == 201
    assert batch.json()["count"] == 2
    caps = client.get("/api/system/capabilities")
    assert caps.status_code == 200
    assert "binaries" in caps.json() and "packages" in caps.json()


def test_target_individual_and_ssrf_guardrails(client: TestClient):
    bad = client.post("/api/research/run", json={"query": "example.org", "target_individual": "Alice"})
    assert bad.status_code == 400
    assert "target specific" in bad.json()["detail"].lower()

    with pytest.raises(ValueError):
        sources._assert_public_host("127.0.0.1")
    with pytest.raises(ValueError):
        sources._assert_public_host("localhost")


def test_mocked_multi_source_correlation(client: TestClient, monkeypatch):
    monkeypatch.setitem(
        sources.SOURCES_REGISTRY["nominatim"],
        "fn",
        lambda _q: {"ok": True, "source": "nominatim", "count": 1, "places": [{"name": "Colombo, Sri Lanka", "lat": 6.9271, "lon": 79.8612, "type": "city"}]},
    )
    monkeypatch.setitem(
        sources.SOURCES_REGISTRY["rdap"],
        "fn",
        lambda _q: {"ok": True, "source": "rdap", "events": {"registration": "2020-01-15T00:00:00Z"}},
    )
    r = client.post(
        "/api/research/run",
        json={"query": "example.org", "sources": ["nominatim", "rdap", "query_builder"], "allow_network": True},
    )
    assert r.status_code == 201
    summary = r.json()["summary"]
    assert summary["sources_succeeded"] == 3
    assert len(summary["map_points"]) == 1
    assert summary["timeline"][0]["date"] == "2020-01-15"

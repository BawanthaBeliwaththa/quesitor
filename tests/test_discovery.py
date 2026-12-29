"""Tests for authorized public discovery, phone normalization, identity matching & audit logs."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.database import create_db_and_tables, reset_engine
from app.main import app
from app.services import discovery_service


@pytest.fixture()
def client(tmp_path: Path):
    reset_engine(f"sqlite:///{(tmp_path / 'disc_test.db').as_posix()}")
    create_db_and_tables()
    with TestClient(app) as tc:
        yield tc


def test_phone_normalization_and_weighted_matching():
    p = discovery_service.normalize_phone("0771234567", default_region="LK")
    assert p["valid"] is True
    assert p["e164"] == "+94771234567"

    exact = discovery_service.score_match("Kamal Perera", "+94771234567", "Kamal Perera", "+94771234567", True)
    assert exact["match_level"] == "verified"
    assert exact["confidence"] >= 0.95

    diff_phone = discovery_service.score_match("Kamal Perera", "+94771234567", "Kamal Perera", "+94719999999", False)
    assert diff_phone["match_level"] != "verified"
    assert any("does not match" in r for r in diff_phone["match_reasons"])

    weak = discovery_service.score_match("Kamal Perera", None, "Nimal Silva", None, False)
    assert weak["match_level"] == "uncertain"


def test_consent_required_for_phone_search(client: TestClient):
    r = client.post("/api/v1/discovery/search", json={"full_name": "Kamal Perera", "phone": "+94771234567", "consent_confirmed": False})
    assert r.status_code == 400
    assert "consent" in r.json()["detail"].lower()


def test_authorized_record_search_audit_hash_and_deletion(client: TestClient):
    rec = client.post(
        "/api/v1/discovery/records",
        json={
            "full_name": "Kamal Perera",
            "phone": "0771234567",
            "organization": "Example Corp",
            "title": "Engineer",
            "location": "Colombo",
            "source_url": "https://example.org/team/kamal",
            "consent_basis": "explicit_consent",
            "verified": True,
        },
    )
    assert rec.status_code == 201
    rid = rec.json()["id"]

    res = client.post(
        "/api/v1/discovery/search",
        json={"full_name": "Kamal Perera", "phone": "+94771234567", "consent_confirmed": True, "allow_public_apis": False},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["total_results"] == 1
    assert data["results"][0]["match_level"] == "verified"
    assert data["results"][0]["source_url"] == "https://example.org/team/kamal"
    assert data["sources"]["wikipedia"]["status"] == "skipped"

    # Audit log hashes phone (never stores raw number)
    audit = client.get("/api/v1/discovery/audit").json()["items"]
    assert len(audit) == 1
    assert audit[0]["has_phone"] is True
    assert audit[0]["phone_hash"] != "+94771234567"
    assert len(audit[0]["phone_hash"]) == 64

    # Right to erasure
    assert client.delete(f"/api/v1/discovery/records/{rid}").status_code == 200
    assert client.get("/api/v1/discovery/records").json()["count"] == 0
    assert client.delete("/api/v1/discovery/audit").status_code == 200


def test_google_cse_reports_unconfigured_honestly(client: TestClient, monkeypatch):
    monkeypatch.delenv("GOOGLE_CSE_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_CSE_CX", raising=False)
    res = discovery_service._search_google_cse("Example Person")
    assert res["status"] == "unconfigured"
    assert res["count"] == 0


def test_gemini_unconfigured_and_auto_api_providers(client: TestClient, monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("SEARXNG_URL", raising=False)
    res = discovery_service._search_gemini_search("Example Topic")
    assert res["status"] == "unconfigured"
    assert res["count"] == 0
    sx = discovery_service._search_searxng("Example Topic")
    assert sx["status"] == "unconfigured"
    assert sx["count"] == 0

    prov = client.get("/api/v1/discovery/providers")
    assert prov.status_code == 200
    body = prov.json()
    assert body["ready_keyless"] == 51
    assert body["total"] == 59
    for sk in (
        "tvmaze_people", "musicbrainz_artists", "itunes_catalog", "openlibrary_authors",
        "clinicaltrials_studies", "federalregister_docs", "sec_edgar",
        "pubmed", "archive_org", "wikimedia_commons", "profile_linkedin_in",
        "web_imdb", "web_goodreads", "web_spotify", "web_espn", "web_forbes", "web_bbc",
        "web_reuters", "web_soundcloud", "web_flickr", "web_vimeo",
    ):
        assert any(p["key"] == sk and p["status"] == "ready" for p in body["items"])
    assert any(p["key"] == "thesportsdb_players" and p["status"] == "unconfigured" for p in body["items"])
    assert any(p["key"] == "gemini_search" and p["status"] == "unconfigured" for p in body["items"])
    assert any(p["key"] == "searxng" and p["status"] == "unconfigured" for p in body["items"])
    assert any(p["key"] == "brave_search" and p["status"] == "unconfigured" for p in body["items"])
    assert any(p["key"] == "google_news_rss" and p["status"] == "ready" for p in body["items"])
    assert any(p["key"] == "bing_news_rss" and p["status"] == "ready" for p in body["items"])
    for sk in ("social_linkedin", "social_facebook", "social_instagram", "social_tiktok", "social_youtube", "social_x", "social_medium", "social_substack", "social_quora"):
        assert any(p["key"] == sk and p["status"] == "ready" for p in body["items"])

    rss_xml = """<rss><channel><item><title>Example\x0b Corp Launches Update</title><link>https://example.org/news</link><pubDate>Mon, 28 Dec 2026 00:00:00 GMT</pubDate><source>Tech Daily</source></item></channel></rss>"""
    parsed = discovery_service._parse_news_rss(rss_xml, "google_news_rss", "Example Corp")
    assert parsed["status"] == "ok" and parsed["count"] == 1
    assert parsed["results"][0]["source_url"] == "https://example.org/news"
    with pytest.raises(ValueError):
        discovery_service._parse_news_rss("<!DOCTYPE foo [<!ENTITY x 'y'>]><rss/>", "google_news_rss", "test")

    ai = client.post(
        "/api/v1/discovery/ai-synthesize",
        json={
            "query": "Example Corp",
            "results": [{"source": "wikipedia", "title": "Example Corp", "match_level": "possible", "confidence": 0.72, "subtitle": "Public company", "source_url": "https://en.wikipedia.org/wiki/Example"}],
            "allow_network": False,
        },
    )
    assert ai.status_code == 200
    assert ai.json()["backend"] == "local_extractive"
    assert "Example Corp" in ai.json()["summary"]

    clr = client.post("/api/v1/discovery/cache/clear")
    assert clr.status_code == 200
    assert "cleared" in clr.json()


def test_precision_scoring_exact_phrase_disambiguation_and_dedupe():
    # Exact phrase leading a long headline must score 'possible' (>=0.50), NOT 0.0!
    hl = discovery_service.score_match(
        "Guido van Rossum",
        None,
        "Guido van Rossum: Python and the Future of Programming | Lex Fridman Podcast - LinkedIn",
        candidate_subtitle="Creator of Python at Microsoft",
        candidate_url="https://www.linkedin.com/posts/gvanrossum_python",
        username_hint="gvanrossum",
        context_org="Microsoft",
        query_mode="exact_phrase",
    )
    assert hl["match_level"] == "possible"
    assert hl["confidence"] >= 0.75
    assert "Exact Phrase" in hl["signals"]
    assert "Starts Title" in hl["signals"]
    assert "Handle Match" in hl["signals"]
    assert "Org Match" in hl["signals"]
    assert hl["low_relevance"] is False

    # Unrelated noisy mention must be flagged low_relevance
    noise = discovery_service.score_match("Guido van Rossum", None, "Best Italian recipes of 2026 - TikTok")
    assert noise["low_relevance"] is True
    assert noise["confidence"] < 0.25

    # RSS title stripping + RFC 2822 date parsing + canonical URL dedupe
    assert discovery_service._clean_rss_title("Guido van Rossum - YouTube") == "Guido van Rossum"
    assert discovery_service._parse_pubdate_iso("Mon, 28 Dec 2026 12:30:00 GMT") == "2026-12-28T12:30:00Z"
    assert discovery_service._canonical_url("https://www.example.org/p/?utm_source=x&a=1") == "https://example.org/p?a=1"

    enriched, dups, acc = discovery_service._enrich_and_rank_results(
        [
            {"source": "social_youtube", "title": "Guido van Rossum - YouTube", "source_url": "https://www.youtube.com/watch?v=123&utm_source=rss", "subtitle": "YouTube"},
            {"source": "google_news_rss", "title": "Guido van Rossum | YouTube", "source_url": "https://youtube.com/watch?v=123", "subtitle": "YouTube"},
            {"source": "social_tiktok", "title": "Unrelated Cooking Clip", "source_url": "https://tiktok.com/@chef/1", "subtitle": "TikTok"},
        ],
        effective_name="Guido van Rossum",
        username="",
        phone_e164=None,
        organization="",
        location="",
    )
    assert acc["duplicate_clusters"] == 1
    assert acc["exact_hits"] == 2
    assert acc["low_relevance_count"] == 1
    assert enriched[0]["cross_source_count"] == 2
    assert enriched[-1]["low_relevance"] is True
    assert len(dups) == 1 and set(dups[0]["cross_sources"]) == {"google_news_rss", "social_youtube"}

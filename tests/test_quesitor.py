"""End-to-end automated test suite for Quesitor Intelligence Platform."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.database import create_db_and_tables, reset_engine
from app.libs.analyzer.engine import CommentAnalyzer
from app.libs.analyzer.presets import BUILTIN_PRESETS
from app.libs.facebook.models import FBComment, FBPage, FBPost
from app.libs.linkedin.cleaner import compute_profile_analytics
from app.libs.linkedin.ranker import rank_profiles, score_profile
from app.main import app
from app.services.facebook_service import seed_builtin_presets


@pytest.fixture()
def client(tmp_path: Path):
    db_file = tmp_path / "test_quesitor.db"
    reset_engine(f"sqlite:///{db_file.as_posix()}")
    create_db_and_tables()
    seed_builtin_presets()
    with TestClient(app) as tc:
        yield tc


def test_health_ready_and_dashboard(client: TestClient):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"

    r2 = client.get("/ready")
    assert r2.status_code == 200
    assert r2.json()["ready"] is True

    home = client.get("/")
    assert home.status_code == 200
    assert "Quesitor" in home.text


def test_no_hardcoded_linkedin_credentials():
    core_src = Path("app/libs/linkedin/core.py").read_text(encoding="utf-8")
    assert not re.search(r"[\w.+-]+@gmail\.com", core_src)
    assert not re.search(r'password\s*=\s*["\'][^"\']{4,}["\']', core_src, re.I)


def test_linkedin_analytics_and_ranker():
    prof = {
        "name": "Asha Wijesinghe",
        "headline": "Senior Data Science Lead | ML & Python",
        "location": "Colombo, Sri Lanka",
        "connections": "500+ connections",
        "followers": "2.4K followers",
        "is_verified": True,
        "profile_picture": "https://example.com/pic.jpg",
        "about": "Building AI systems. Facebook: https://facebook.com/asha.wijesinghe",
        "experience": [
            {"title": "Lead Data Scientist", "company": "Alpha", "duration": "Jan 2022 - Present", "description": "Led ML platform engineering with huge business impact across multiple countries."},
            {"title": "Data Scientist", "company": "Beta", "duration": "Jan 2020 - Dec 2022"},
        ],
        "qualifications": [{"institution": "University of Colombo", "degree": "MSc CS", "dates": "2018 - 2020"}],
        "skills": [{"skill": "Python"}, {"skill": "Machine Learning"}, {"skill": "SQL"}],
        "featured": [{"title": "Talk", "url": "https://example.com/talk"}],
        "projects": [{"title": "NLP Hub"}],
        "activity_posts": [{"text": "Shipping #AI #Python models!", "reactions": "120", "comments": "15"}],
    }
    analytics = compute_profile_analytics(prof)
    assert analytics["total_experience_years"] >= 4.0  # overlapping 2022 merged properly
    assert analytics["followers_count"] == 2400
    assert analytics["detected_social_handles"]["facebook"] == ["https://facebook.com/asha.wijesinghe"]
    assert analytics["activity_summary"]["top_hashtags"][0]["tag"] == "#ai"

    scoring = score_profile(prof)
    assert scoring["is_sri_lankan"] is True
    assert scoring["total_score"] > 60
    assert scoring["breakdown"]["featured"] > 0
    assert scoring["breakdown"]["projects_pubs"] > 0

    ranked = rank_profiles([prof, {"name": "Global User", "location": "London, UK"}], sri_lanka_only=True)
    assert len(ranked) == 1
    ranked_global = rank_profiles([prof, {"name": "Global User", "location": "London, UK"}], sri_lanka_only=False)
    assert len(ranked_global) == 2


def test_analyzer_multilingual_and_churn():
    an = CommentAnalyzer(preset=BUILTIN_PRESETS["telecom"], backend="heuristic")

    urgent = an.analyze("Why is my 4G data dropping in Colombo?! Fix ASAP or I am switching to Dialog!")
    assert urgent["sentiment"] == "negative"
    assert urgent["issue_category"] == "mobile_data"
    assert urgent["urgency"] == "urgent"
    assert urgent["churn_risk"] >= 0.6
    assert urgent["is_priority"] is True

    singlish = an.analyze("Machan speed eka hodai Kandy wala! Thank you team")
    assert singlish["language"] == "mixed"
    assert singlish["sentiment"] == "positive"

    sinhala = an.analyze("සිග්නල් නැහැ අපිට අද දවසම")
    assert sinhala["language"] == "si"

    spam = an.analyze("Earn $500 daily with crypto signals! Join t.me/scam_link")
    assert spam["is_spam"] is True
    assert spam["intent"] == "spam"

    empty = an.analyze("   ")
    assert empty["is_no_message"] is True


def test_facebook_extended_models():
    page = FBPage.model_validate(
        {
            "id": "123",
            "name": "Demo Page",
            "username": "demopage",
            "overall_star_rating": 4.6,
            "rating_count": 320,
            "followers_count": 50000,
        }
    )
    assert page.username == "demopage"
    assert page.overall_star_rating == 4.6

    post = FBPost.model_validate(
        {
            "id": "123_999",
            "created_time": "2026-12-01T10:00:00+0000",
            "message": "Hello world",
            "status_type": "added_photos",
            "shares": {"count": 10},
            "comments": {"summary": {"total_count": 5}},
            "like": {"summary": {"total_count": 40}},
            "love": {"summary": {"total_count": 12}},
        }
    )
    assert post.reaction_total == 52
    assert post.status_type == "added_photos"

    c = FBComment.model_validate(
        {
            "id": "c_1",
            "created_time": "2026-12-01T11:00:00+0000",
            "message": "Test",
            "from": {"id": "u_1", "name": "Alice"},
            "can_reply_privately": True,
        }
    )
    assert c.author and c.author.name == "Alice"
    assert c.can_reply_privately is True


def test_seed_demo_person360_pdf_presets_and_webhooks(client: TestClient, monkeypatch):
    # Enable fixture seeding solely inside this isolated unit test
    monkeypatch.setenv("ALLOW_DEMO_SEED", "true")
    # Seed demo dataset
    res = client.post("/api/v1/intelligence/seed-demo")
    assert res.status_code == 200
    assert res.json()["linkedin_profiles"] == 3

    # Overview reflects both apps
    ov = client.get("/api/v1/overview").json()
    assert ov["linkedin"]["total_profiles"] == 3
    assert ov["facebook"]["posts_count"] == 2
    assert ov["facebook"]["report"]["spam"]["count"] == 1
    assert ov["facebook"]["report"]["no_message"]["count"] == 1
    assert ov["facebook"]["report"]["sla"]["responded_count"] == 1
    assert ov["intelligence"]["confirmed_links"] == 1
    assert ov["intelligence"]["suggested_matches"] >= 2

    # Global search spans LinkedIn & Facebook
    gs = client.get("/api/v1/intelligence/search?q=Kasun").json()
    assert len(gs["linkedin_profiles"]) == 1
    assert len(gs["facebook_comments"]) >= 1

    # Person 360 dossier & PDF export
    li_id = gs["linkedin_profiles"][0]["id"]
    p360 = client.get(f"/api/v1/intelligence/person360/{li_id}")
    assert p360.status_code == 200
    assert p360.json()["facebook_engagement"]["comment_count"] >= 2

    pdf360 = client.get(f"/api/v1/intelligence/person360/{li_id}/pdf")
    assert pdf360.status_code == 200
    assert pdf360.content.startswith(b"%PDF")

    fb_pdf = client.get("/api/v1/facebook/reports/overview/pdf")
    assert fb_pdf.status_code == 200
    assert fb_pdf.content.startswith(b"%PDF")

    li_pdf = client.get(f"/api/v1/linkedin/profiles/{li_id}/export/pdf")
    assert li_pdf.status_code == 200
    assert li_pdf.content.startswith(b"%PDF")

    # CSV exports
    assert client.get("/api/v1/linkedin/export/csv").status_code == 200
    assert client.get("/api/v1/facebook/comments/export/csv").status_code == 200

    # Custom preset CRUD + reanalysis
    pr = client.post(
        "/api/v1/analyzer/presets",
        json={
            "key": "retail_test",
            "name": "Retail Test",
            "description": "Custom retail categories",
            "categories": {"shipping": "Shipping issues", "refund": "Refund issues"},
            "keywords": {"shipping": ["delivery", "courier"], "refund": ["refund", "money back"]},
        },
    )
    assert pr.status_code == 200
    re_res = client.post("/api/v1/analyzer/analyze", json={"text": "My courier delivery is late!", "preset_key": "retail_test", "backend": "heuristic"})
    assert re_res.json()["result"]["issue_category"] == "shipping"
    assert client.delete("/api/v1/analyzer/presets/retail_test").status_code == 200

    # Webhook verification + HMAC signature validation
    from app.core import config
    monkeypatch.setattr(config.settings, "FB_VERIFY_TOKEN", "verify_secret_123")
    monkeypatch.setattr(config.settings, "FB_APP_SECRET", "app_secret_456")

    wh_get = client.get("/api/v1/facebook/webhooks?hub.mode=subscribe&hub.verify_token=verify_secret_123&hub.challenge=CHALLENGE_OK")
    assert wh_get.status_code == 200
    assert wh_get.text == "CHALLENGE_OK"

    payload = json.dumps({"object": "page", "entry": []}).encode("utf-8")
    sig = "sha256=" + hmac.new(b"app_secret_456", payload, hashlib.sha256).hexdigest()
    wh_post = client.post("/api/v1/facebook/webhooks", content=payload, headers={"X-Hub-Signature-256": sig, "Content-Type": "application/json"})
    assert wh_post.status_code == 200
    assert wh_post.json()["signature_valid"] is True

    # Compat alias routes
    assert client.get("/api/admin/db-profiles").status_code == 200
    assert client.get("/api/bucket/status").status_code == 200
    assert client.post("/api/rank", json={"profiles": [{"name": "X", "location": "Colombo"}]}).status_code == 200

    # Analyzer health & CSV uploads & env allow-list check
    ah = client.get("/api/v1/analyzer/health")
    assert ah.status_code == 200
    assert ah.json()["heuristic_ready"] is True

    bad_env = client.post("/api/v1/config/env", json={"updates": {"UNALLOWED_SECRET": "x"}})
    assert bad_env.status_code == 400

    li_csv = b"name,headline,location,skills,profile_url\nCSV Person,Engineer,Colombo,\"Python, SQL\",https://www.linkedin.com/in/csv-person\n"
    r_li = client.post("/api/v1/linkedin/profiles/upload-csv", files={"file": ("li.csv", li_csv, "text/csv")})
    assert r_li.status_code == 200
    assert r_li.json()["imported"] == 1

    fb_csv = b"post_id,comment_id,author_name,message\np_csv,c_csv,Alice,My 4G data is super slow in Colombo!\n"
    r_fb = client.post("/api/v1/facebook/comments/upload-csv", files={"file": ("fb.csv", fb_csv, "text/csv")})
    assert r_fb.status_code == 200
    assert r_fb.json()["imported"] == 1

"""Cross-Platform Person 360 Intelligence, Identity Linking, Global Search & Demo Seeder."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field

from app.core.exceptions import NotFoundException
from app.libs.facebook.models import FBComment, FBPost
from app.services.facebook_service import (
    analyze_and_store_comment,
    upsert_comment_model,
    upsert_post_model,
)
from app.services.intelligence_service import (
    delete_identity_link,
    get_person_360,
    global_search,
    link_identity,
    list_identity_links,
    suggest_identity_matches,
)
from app.services.linkedin_service import save_profile_to_db
from app.services.pdf_generator import generate_person360_pdf

router = APIRouter(prefix="/api/v1/intelligence", tags=["Cross-Platform Intelligence"])


class CreateLinkReq(BaseModel):
    linkedin_profile_id: int
    fb_author_key: str = Field(min_length=1)
    fb_author_name: str = ""
    match_method: str = "manual"
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    status: str = "confirmed"
    notes: str = ""


@router.get("/search", summary="Unified search across LinkedIn profiles, FB posts & comments")
def search(q: str = Query("", min_length=0), limit: int = Query(20, ge=1, le=100)) -> dict[str, Any]:
    return global_search(q, limit=limit)


@router.get("/suggestions", summary="Auto-suggested Facebook commenter <-> LinkedIn profile links")
def suggestions(min_confidence: float = Query(0.72, ge=0.4, le=1.0)) -> dict[str, Any]:
    items = suggest_identity_matches(min_confidence=min_confidence)
    return {"count": len(items), "items": items}


@router.get("/links", summary="List identity links")
def get_links(status: str | None = Query(None)) -> dict[str, Any]:
    items = list_identity_links(status=status)
    return {"count": len(items), "items": items}


@router.post("/links", summary="Create or confirm a cross-platform identity link")
def create_link(body: CreateLinkReq) -> dict[str, Any]:
    lnk = link_identity(
        linkedin_profile_id=body.linkedin_profile_id,
        fb_author_key=body.fb_author_key,
        fb_author_name=body.fb_author_name,
        match_method=body.match_method,
        confidence=body.confidence,
        status=body.status,
        notes=body.notes,
    )
    return {"success": True, "link": lnk}


@router.delete("/links/{link_id}", summary="Delete an identity link")
def remove_link(link_id: int) -> dict[str, Any]:
    if not delete_identity_link(link_id):
        raise NotFoundException(f"Identity link {link_id} not found.")
    return {"success": True, "deleted_id": link_id}


@router.get("/person360/{linkedin_profile_id}", summary="Unified Person 360 dossier (LinkedIn + Facebook)")
def person_360(linkedin_profile_id: int) -> dict[str, Any]:
    return get_person_360(linkedin_profile_id)


@router.get("/person360/{linkedin_profile_id}/pdf", summary="Export Unified Person 360 dossier PDF")
def person_360_pdf(linkedin_profile_id: int) -> Response:
    dossier = get_person_360(linkedin_profile_id)
    pdf_bytes = generate_person360_pdf(dossier)
    name = (dossier["linkedin_profile"].get("name") or "person").replace(" ", "_")[:40]
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={name}_person360.pdf"},
    )


@router.post("/seed-demo", summary="Seed sample data (disabled unless ALLOW_DEMO_SEED=true)")
def seed_demo() -> dict[str, Any]:
    import os
    from fastapi import HTTPException
    if os.getenv("ALLOW_DEMO_SEED", "false").strip().lower() not in ("1", "true", "yes"):
        raise HTTPException(
            status_code=403,
            detail="Demo data seeding is disabled. Use live searches, API sync, or CSV/JSON imports. (Set ALLOW_DEMO_SEED=true for test fixtures only.)",
        )
    now = datetime.now(timezone.utc)
    demo_profiles = [
        {
            "name": "Jane Doe",
            "headline": "BSc (Hons) Data Science Undergrad | Full-Stack Developer & AI Engineer",
            "location": "Kegalle, Sabaragamuwa, Sri Lanka",
            "connections": "500+ connections",
            "followers": "1,420 followers",
            "pronouns": "He/Him",
            "is_verified": True,
            "open_to_work": True,
            "profile_picture": "",
            "about": "Data Science undergraduate building scalable intelligence platforms, ML pipelines, and web applications.",
            "experience": [
                {"title": "Lead Systems Architect", "company": "Quesitor Labs", "duration": "Jan 2025 - Present", "location": "Colombo, Sri Lanka", "employment_type": "Full-time", "workplace_type": "Hybrid", "description": "Architected unified FastAPI, Playwright, and NLP comment analytics systems."},
                {"title": "Software Developer", "company": "SMC Kegalle Devs", "duration": "Mar 2023 - Dec 2024", "location": "Kegalle, Sri Lanka", "description": "Led web engineering projects and mentoring initiatives."},
            ],
            "qualifications": [{"institution": "University of Hertfordshire", "degree": "BSc (Hons) Data Science", "dates": "2024 - 2028", "grade": "First Class Track"}],
            "skills": [{"skill": "Python", "endorsements": "47 endorsements"}, {"skill": "Machine Learning", "endorsements": "31 endorsements"}, {"skill": "FastAPI"}, {"skill": "Playwright"}, {"skill": "SQL"}],
            "certifications": [{"name": "Python for Data Science", "issuer": "Coursera", "date": "Dec 2023"}],
            "featured": [{"title": "LinkedIn Intelligence Platform", "description": "LinkedIn Intelligence & Ranking Architecture", "url": "Quesitor LinkedIn Module"}],
            "projects": [{"title": "Quesitor Unified Intelligence", "dates": "2026 - Present", "description": "Merged LinkedIn & Facebook intelligence engine with Singlish NLP."}],
            "languages": [{"language": "English", "proficiency": "Professional"}, {"language": "Sinhala", "proficiency": "Native"}],
            "activity_posts": [{"text": "Excited to combine #AI #DataScience and social analytics into one open platform!", "date": "2d", "reactions": "84", "comments": "12"}],
            "contact_info": {"email": "jane.doe@example.com", "github": "https://github.com/example"},
            "profile_url": "https://www.linkedin.com/in/jane-doe-example",
        },
        {
            "name": "Kasun Perera",
            "headline": "Senior Network & Telecom Engineer | 5G & Cloud Specialist",
            "location": "Colombo, Western, Sri Lanka",
            "connections": "1,250+ connections",
            "followers": "2,100 followers",
            "is_verified": True,
            "about": "10+ years optimizing LTE/5G telecom coverage and enterprise broadband reliability across Sri Lanka.",
            "experience": [
                {"title": "Senior Telecom Engineer", "company": "LankaConnect Telecom", "duration": "Jun 2020 - Present", "location": "Colombo, Sri Lanka", "description": "Directed nationwide 4G/5G tower optimization and SLA response programs."},
                {"title": "Network Engineer", "company": "Ceylon Net", "duration": "Jan 2016 - May 2020", "location": "Kandy, Sri Lanka", "description": "Managed core fiber routing and broadband uptime."},
            ],
            "qualifications": [{"institution": "University of Moratuwa", "degree": "BSc Engineering (Telecom)", "dates": "2011 - 2015"}],
            "skills": [{"skill": "5G"}, {"skill": "Telecommunications"}, {"skill": "LTE"}, {"skill": "Cloud"}, {"skill": "Python"}],
            "certifications": [{"name": "AWS Solutions Architect", "issuer": "Amazon Web Services"}],
            "publications": [{"title": "Urban 5G Handover Optimization in Colombo", "publisher": "IEEE SL"}],
            "languages": [{"language": "English"}, {"language": "Sinhala"}],
            "profile_url": "https://www.linkedin.com/in/kasun-perera-demo",
        },
        {
            "name": "Nadeesha Fernando",
            "headline": "Head of Digital Marketing & Customer Experience",
            "location": "Kandy, Central, Sri Lanka",
            "connections": "890 connections",
            "followers": "1,850 followers",
            "about": "Scaling brand trust, social care SLAs, and retention analytics for consumer telecom & fintech brands.",
            "experience": [
                {"title": "Head of Digital Marketing", "company": "Taprobane Retail", "duration": "Feb 2022 - Present", "location": "Kandy, Sri Lanka", "description": "Improved social media response SLA by 62% and reduced churn."},
                {"title": "Marketing Manager", "company": "IslandPay", "duration": "Jan 2019 - Jan 2022", "location": "Colombo, Sri Lanka"},
            ],
            "qualifications": [{"institution": "University of Peradeniya", "degree": "BBA Marketing", "dates": "2014 - 2018"}],
            "skills": [{"skill": "Digital Marketing"}, {"skill": "CRM"}, {"skill": "Analytics"}, {"skill": "Social Media"}],
            "honors": [{"title": "CX Leader of the Year", "issuer": "SL Digital Awards"}],
            "languages": [{"language": "English"}, {"language": "Sinhala"}, {"language": "Tamil"}],
            "profile_url": "https://www.linkedin.com/in/nadeesha-fernando-demo",
        },
    ]

    li_rows = []
    for p in demo_profiles:
        r = save_profile_to_db(p, source_name_query="demo")
        if r:
            li_rows.append(r)

    demo_posts = [
        FBPost(
            id="demo_post_101",
            created_time=now - timedelta(days=2),
            message="Introducing our new Unlimited 4G & 5G Home Broadband Package! Enjoy ultra-fast speeds across Sri Lanka.",
            status_type="added_photos",
            shares={"count": 48},
            comments={"summary": {"total_count": 6}},
            like={"summary": {"total_count": 320}},
            love={"summary": {"total_count": 85}},
            angry={"summary": {"total_count": 29}},
            haha={"summary": {"total_count": 12}},
        ),
        FBPost(
            id="demo_post_102",
            created_time=now - timedelta(days=5),
            message="Scheduled maintenance notice: brief OTP/SMS delays may occur between 2AM and 3AM tonight.",
            status_type="mobile_status_update",
            shares={"count": 15},
            comments={"summary": {"total_count": 3}},
            like={"summary": {"total_count": 90}},
            sad={"summary": {"total_count": 18}},
            angry={"summary": {"total_count": 11}},
        ),
    ]
    for post in demo_posts:
        upsert_post_model(post, page_id="demo_page", followers_count=12000)

    demo_comments = [
        ("demo_post_101", FBComment(id="dc_1", created_time=now - timedelta(days=2, hours=-1), message="Why is my 4G data dropping to 3G speeds in Colombo 03 since yesterday?! Fix this ASAP or I am switching to Dialog!", **{"from": {"id": "fb_kasun", "name": "Kasun Perera"}}, like_count=14, comment_count=1)),
        ("demo_post_101", FBComment(id="dc_2", created_time=now - timedelta(days=2, hours=-2), message="We apologize for the inconvenience Kasun, please DM your number so we can investigate immediately.", **{"from": {"id": "demo_page", "name": "Demo Telecom Page"}}, parent={"id": "dc_1"})),
        ("demo_post_101", FBComment(id="dc_3", created_time=now - timedelta(days=1, hours=10), message="Machan speed eka hodai Kandy wala! Thank you team, super consistent this week.", **{"from": {"id": "fb_nadeesha", "name": "Nadeesha Fernando"}}, like_count=8)),
        ("demo_post_101", FBComment(id="dc_4", created_time=now - timedelta(days=1, hours=6), message="My reload of Rs. 500 was deducted from bank card but balance not received yet!", **{"from": {"id": "fb_ruwan", "name": "Ruwan Silva"}}, like_count=5)),
        ("demo_post_101", FBComment(id="dc_5", created_time=now - timedelta(hours=18), message="Earn $500 daily with crypto trading signals! Join t.me/free_profit_scam", **{"from": {"id": "fb_spam1", "name": "Crypto Bot"}})),
        ("demo_post_101", FBComment(id="dc_6", created_time=now - timedelta(hours=10), message="Can I upgrade my postpaid plan via the selfcare app?", **{"from": {"id": "fb_kasun", "name": "Kasun Perera"}}, like_count=2)),
        ("demo_post_102", FBComment(id="dc_7", created_time=now - timedelta(days=4, hours=20), message="Urgent! Not receiving banking OTP SMS for 3 days now. My work is completely disrupted!", **{"from": {"id": "fb_bawantha", "name": "Jane Doe"}}, like_count=19)),
        ("demo_post_102", FBComment(id="dc_8", created_time=now - timedelta(days=4, hours=12), message="සිග්නල් නැහැ අපිට අද දවසම. Please check Kegalle tower outage.", **{"from": {"id": "fb_amal", "name": "Amal Jayasinghe"}}, like_count=6)),
        ("demo_post_102", FBComment(id="dc_9", created_time=now - timedelta(days=3, hours=14), message="", **{"from": {"id": "fb_sticker", "name": "Sticker User"}})),
    ]
    for pid, comm in demo_comments:
        row = upsert_comment_model(comm, post_id=pid, page_id="demo_page")
        if not row.is_page_reply:
            analyze_and_store_comment(row, preset_key="telecom", backend="heuristic")

    # Auto-link one demo identity so Person 360 immediately shows linked intelligence
    if len(li_rows) >= 2 and li_rows[1].id is not None:
        link_identity(
            linkedin_profile_id=li_rows[1].id,
            fb_author_key="fb_kasun",
            fb_author_name="Kasun Perera",
            match_method="exact_name",
            confidence=0.95,
            status="confirmed",
            notes="Auto-linked demo profile",
        )

    return {
        "success": True,
        "linkedin_profiles": len(li_rows),
        "facebook_posts": len(demo_posts),
        "facebook_comments": len(demo_comments),
        "message": "Demo data seeded! Explore Overview, LinkedIn, Facebook, Reports & Cross-Platform 360.",
    }

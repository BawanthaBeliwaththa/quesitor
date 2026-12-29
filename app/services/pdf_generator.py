"""Branded PDF generator for LinkedIn Profiles, FB Comment Reports & Person 360 Dossiers."""

from __future__ import annotations

import re
from typing import Any

from fpdf import FPDF

from app.libs.linkedin.cleaner import clean_profile, skill_name

_UNICODE_MAP = {
    "\u2014": " - ",
    "\u2013": "-",
    "\u201c": '"',
    "\u201d": '"',
    "\u2018": "'",
    "\u2019": "'",
    "\u2022": "*",
    "\xa0": " ",
    "\u2026": "...",
}

_EMOJI_RE = re.compile("[\U00010000-\U0010ffff\u2600-\u27bf\u2000-\u32ff]+", flags=re.UNICODE)


def pdf_safe(text: Any) -> str:
    if text is None:
        return ""
    s = str(text)
    for k, v in _UNICODE_MAP.items():
        s = s.replace(k, v)
    s = _EMOJI_RE.sub("", s)
    return s.encode("latin-1", "replace").decode("latin-1").strip()


class BrandedPDF(FPDF):
    def __init__(self, banner_title: str = "QUESITOR INTELLIGENCE REPORT") -> None:
        super().__init__()
        self.banner_title = banner_title
        self.set_auto_page_break(auto=True, margin=16)

    def header(self) -> None:
        self.set_fill_color(15, 23, 42)
        self.rect(0, 0, 210, 24, "F")
        self.set_fill_color(99, 102, 241)
        self.rect(0, 24, 210, 1.5, "F")
        self.set_xy(12, 6)
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 13)
        self.cell(0, 10, pdf_safe(self.banner_title), align="L")
        self.ln(16)

    def footer(self) -> None:
        self.set_y(-12)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(100, 116, 139)
        self.cell(0, 8, f"Page {self.page_no()} | Quesitor Intelligence Platform", 0, 0, "C")


def _mcell(pdf: FPDF, h: float, text: str, reset_x: bool = True) -> None:
    if reset_x:
        pdf.set_x(pdf.l_margin)
    avail = max(pdf.w - pdf.r_margin - pdf.get_x(), 10.0)
    pdf.multi_cell(avail, h, text)
    pdf.set_x(pdf.l_margin)


def _section(pdf: FPDF, title: str) -> None:
    pdf.set_x(pdf.l_margin)
    pdf.ln(3)
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_text_color(79, 70, 229)
    pdf.cell(pdf.w - pdf.l_margin - pdf.r_margin, 7, pdf_safe(title), 0, 1)
    pdf.set_draw_color(99, 102, 241)
    y = pdf.get_y()
    pdf.line(12, y, 198, y)
    pdf.ln(2)
    pdf.set_x(pdf.l_margin)
    pdf.set_text_color(30, 41, 59)
    pdf.set_font("Helvetica", "", 9.5)


def _kv(pdf: FPDF, label: str, value: Any) -> None:
    val = pdf_safe(value)
    if not val:
        return
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(71, 85, 105)
    pdf.cell(42, 5.5, pdf_safe(label) + ":", 0, 0)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(15, 23, 42)
    _mcell(pdf, 5.5, val, reset_x=False)


def _write_linkedin_profile_body(pdf: BrandedPDF, profile: dict[str, Any], analytics: dict[str, Any] | None = None) -> None:
    p = clean_profile(profile)
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 16)
    pdf.set_text_color(15, 23, 42)
    _mcell(pdf, 8, pdf_safe(p.get("name") or "Unknown Profile"))
    if p.get("headline"):
        pdf.set_font("Helvetica", "", 10.5)
        pdf.set_text_color(71, 85, 105)
        _mcell(pdf, 5.5, pdf_safe(p.get("headline")))

    _section(pdf, "Profile Snapshot")
    _kv(pdf, "Location", p.get("location"))
    _kv(pdf, "Connections", p.get("connections"))
    _kv(pdf, "Followers", p.get("followers"))
    _kv(pdf, "Pronouns", p.get("pronouns"))
    _kv(pdf, "Badges", ", ".join(b for b, flag in (("Verified", p.get("is_verified")), ("Open to Work", p.get("open_to_work")), ("Hiring", p.get("is_hiring"))) if flag))
    _kv(pdf, "Profile URL", p.get("profile_url"))
    if analytics:
        _kv(pdf, "Career Level", analytics.get("career_level"))
        _kv(pdf, "Total Experience", f"{analytics.get('total_experience_years', 0)} yrs")
        _kv(pdf, "Avg Tenure", f"{analytics.get('avg_tenure_months', 0)} months")
        _kv(pdf, "Completeness", f"{analytics.get('completeness_score', 0)}%")

    if p.get("about"):
        _section(pdf, "About")
        _mcell(pdf, 5, pdf_safe(p["about"]))

    if p.get("experience"):
        _section(pdf, f"Experience ({len(p['experience'])})")
        for e in p["experience"][:12]:
            pdf.set_font("Helvetica", "B", 9.5)
            _mcell(pdf, 5, pdf_safe(f"{e.get('title', '')} - {e.get('company', '')}"))
            meta = " | ".join(filter(None, (e.get("duration"), e.get("location"), e.get("employment_type"), e.get("workplace_type"))))
            if meta:
                pdf.set_font("Helvetica", "I", 8.5)
                pdf.set_text_color(100, 116, 139)
                _mcell(pdf, 4.5, pdf_safe(meta))
                pdf.set_text_color(30, 41, 59)
            if e.get("description"):
                pdf.set_font("Helvetica", "", 8.5)
                _mcell(pdf, 4.3, pdf_safe(str(e["description"])[:500]))
            pdf.ln(1.5)

    if p.get("qualifications"):
        _section(pdf, f"Education ({len(p['qualifications'])})")
        for q in p["qualifications"][:8]:
            line = " | ".join(filter(None, (q.get("institution"), q.get("degree"), q.get("dates"), q.get("grade"))))
            _mcell(pdf, 5, pdf_safe(line))

    if p.get("skills"):
        _section(pdf, f"Skills ({len(p['skills'])})")
        _mcell(pdf, 5, pdf_safe(", ".join(filter(None, (skill_name(s) for s in p["skills"][:40])))))

    for label, key in (
        ("Certifications", "certifications"),
        ("Featured", "featured"),
        ("Projects", "projects"),
        ("Publications", "publications"),
        ("Honors & Awards", "honors"),
        ("Volunteer", "volunteer"),
        ("Courses", "courses"),
        ("Organizations", "organizations"),
        ("Patents", "patents"),
        ("Test Scores", "test_scores"),
        ("Languages", "languages"),
        ("Interests", "interests"),
    ):
        items = p.get(key) or []
        if not items:
            continue
        _section(pdf, f"{label} ({len(items)})")
        for it in items[:10]:
            if isinstance(it, dict):
                txt = " | ".join(str(v) for k, v in it.items() if v and k != "url")
            else:
                txt = str(it)
            _mcell(pdf, 4.5, pdf_safe(f"* {txt[:240]}"))

    if p.get("contact_info"):
        _section(pdf, "Contact & Social Info")
        for k, v in p["contact_info"].items():
            _kv(pdf, k.replace("_", " ").title(), v)


def _pdf_bytes(pdf: BrandedPDF) -> bytes:
    # Compatible with both fpdf 1.7.2 and fpdf2 2.x
    try:
        out = pdf.output(dest="S")
    except TypeError:
        out = pdf.output()
    if isinstance(out, (bytes, bytearray)):
        return bytes(out)
    return out.encode("latin-1", "replace")


def generate_linkedin_pdf(profile: dict[str, Any], analytics: dict[str, Any] | None = None) -> bytes:
    pdf = BrandedPDF("QUESITOR - LINKEDIN PROFILE DOSSIER")
    pdf.set_left_margin(12)
    pdf.set_right_margin(12)
    pdf.add_page()
    _write_linkedin_profile_body(pdf, profile, analytics)
    return _pdf_bytes(pdf)


def generate_bulk_linkedin_pdf(profiles: list[dict[str, Any]]) -> bytes:
    pdf = BrandedPDF("QUESITOR - BULK LINKEDIN REPORT")
    pdf.set_left_margin(12)
    pdf.set_right_margin(12)
    for prof in profiles:
        pdf.add_page()
        _write_linkedin_profile_body(pdf, prof)
    return _pdf_bytes(pdf)


def generate_comment_report_pdf(title: str, report: dict[str, Any]) -> bytes:
    pdf = BrandedPDF("QUESITOR - FACEBOOK COMMENT REPORT")
    pdf.set_left_margin(12)
    pdf.set_right_margin(12)
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 14)
    _mcell(pdf, 7, pdf_safe(title))

    _section(pdf, "Executive Summary")
    _kv(pdf, "Total Comments", report.get("total_customer_threads", 0))
    _kv(pdf, "Classified", report.get("classified_customer_threads", 0))
    _kv(pdf, "Actionable", report.get("actionable_count", 0))
    _kv(pdf, "Avg Sentiment Score", report.get("avg_sentiment_score", 0.5))
    _kv(pdf, "Avg Churn Risk", report.get("avg_churn_risk", 0.0))
    _kv(pdf, "Priority Alerts", (report.get("priority") or {}).get("count", 0))
    _kv(pdf, "Spam Filtered", (report.get("spam") or {}).get("count", 0))
    _kv(pdf, "Empty / Sticker", (report.get("no_message") or {}).get("count", 0))
    _kv(pdf, "Peak Hour (UTC)", report.get("peak_hour_utc"))

    for label, key in (
        ("Sentiment Breakdown", "sentiment"),
        ("Urgency Breakdown", "urgency"),
        ("Issue Categories", "issues"),
        ("Languages Detected", "languages"),
        ("Customer Intents", "intents"),
    ):
        data = report.get(key) or {}
        if data:
            _section(pdf, label)
            for k, v in data.items():
                _kv(pdf, str(k).replace("_", " ").title(), v)

    kws = report.get("top_keywords") or []
    if kws:
        _section(pdf, "Top Keywords")
        _mcell(pdf, 5, pdf_safe(", ".join(f"{x['keyword']} ({x['count']})" for x in kws)))

    return _pdf_bytes(pdf)


def generate_person360_pdf(dossier: dict[str, Any]) -> bytes:
    pdf = BrandedPDF("QUESITOR - UNIFIED PERSON 360 DOSSIER")
    pdf.set_left_margin(12)
    pdf.set_right_margin(12)
    pdf.add_page()
    li = dossier.get("linkedin_profile") or {}
    _write_linkedin_profile_body(pdf, li.get("profile") or {}, li.get("analytics"))

    fb = dossier.get("facebook_engagement") or {}
    _section(pdf, "Cross-Platform Facebook Engagement")
    _kv(pdf, "Linked FB Identities", ", ".join(fb.get("author_names") or []))
    _kv(pdf, "Total Comments", fb.get("comment_count", 0))
    _kv(pdf, "Avg Sentiment Score", fb.get("avg_sentiment_score", 0.5))
    _kv(pdf, "Max Churn Risk", fb.get("max_churn_risk", 0.0))
    _kv(pdf, "Priority Comments", fb.get("priority_count", 0))
    _kv(pdf, "Top Issues", ", ".join(f"{k}: {v}" for k, v in (fb.get("issues") or {}).items()))

    comments = fb.get("recent_comments") or []
    if comments:
        _section(pdf, f"Recent Facebook Comments ({len(comments)})")
        for c in comments[:12]:
            head = f"[{c.get('sentiment', 'neutral').upper()} | {c.get('issue_category', 'other')} | {c.get('urgency', 'routine')}]"
            pdf.set_font("Helvetica", "B", 8.5)
            _mcell(pdf, 4.5, pdf_safe(head))
            pdf.set_font("Helvetica", "", 8.5)
            _mcell(pdf, 4.3, pdf_safe((c.get("message") or "")[:320]))
            pdf.ln(1)

    return _pdf_bytes(pdf)

"""Unified SQLModel database schema for Quesitor.

Stores LinkedIn profiles (with extended sections & analytics), scrape tasks/jobs,
Facebook pages/posts/comments/analyses/ratings, webhook events, configurable
analyzer presets, and cross-platform Identity Links.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import CheckConstraint, Column, DateTime, Index, JSON, String, Text, UniqueConstraint
from sqlmodel import Field, SQLModel


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


REACTION_TYPES = ("like", "love", "care", "haha", "wow", "sad", "angry")


# ── LinkedIn / LinkedIn Intelligence ───────────────────────────────────────────────────


class LinkedInProfile(SQLModel, table=True):
    __tablename__ = "linkedin_profiles"

    id: int | None = Field(default=None, primary_key=True)
    profile_url: str = Field(sa_column=Column(String(512), unique=True, nullable=False, index=True))
    name: str = Field(default="", index=True)
    headline: str = Field(default="")
    location: str = Field(default="", index=True)
    connections: str = Field(default="")
    connections_count: int = Field(default=0)
    followers: str = Field(default="")
    followers_count: int = Field(default=0)
    pronouns: str = Field(default="")
    is_verified: bool = Field(default=False)
    open_to_work: bool = Field(default=False)
    is_hiring: bool = Field(default=False)
    is_sri_lankan: bool = Field(default=False, index=True)
    field_category: str = Field(default="General", index=True)
    career_level: str = Field(default="Unknown")
    total_experience_years: float = Field(default=0.0)
    completeness_score: float = Field(default=0.0)
    rank_score: float = Field(default=0.0, index=True)
    profile_strength: float = Field(default=0.0)
    field_follower_score: float = Field(default=0.0)
    tier_label: str = Field(default="Beginner")
    profile_picture: str = Field(default="")
    banner_picture: str = Field(default="")
    about: str = Field(default="", sa_column=Column(Text, default=""))

    # Full structured profile JSON (original + all extended sections + derived analytics)
    data_json: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    analytics_json: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    source_name_query: str = Field(default="", index=True)
    scraped_at: datetime = Field(default_factory=utcnow, sa_column=Column(DateTime(timezone=True), nullable=False))
    updated_at: datetime = Field(default_factory=utcnow, sa_column=Column(DateTime(timezone=True), nullable=False))


class ScrapeTask(SQLModel, table=True):
    __tablename__ = "scrape_tasks"

    id: str = Field(primary_key=True, max_length=64)
    query: str = Field(index=True)
    task_type: str = Field(default="search", index=True)  # search | url | name
    search_params_json: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    status: str = Field(default="pending", index=True)  # pending | in_progress | completed | failed
    bulk_return_code: str | None = Field(default=None, index=True)
    lookup_name: str = Field(default="", index=True)
    result_name: str = Field(default="")
    result_url: str = Field(default="")
    profiles_found: int = Field(default=0)
    error: str | None = Field(default=None, sa_column=Column(Text, nullable=True))
    added_at: datetime = Field(default_factory=utcnow, sa_column=Column(DateTime(timezone=True), nullable=False))
    started_at: datetime | None = Field(default=None, sa_column=Column(DateTime(timezone=True), nullable=True))
    completed_at: datetime | None = Field(default=None, sa_column=Column(DateTime(timezone=True), nullable=True))


class ScrapeJob(SQLModel, table=True):
    __tablename__ = "scrape_jobs"

    return_code: str = Field(primary_key=True, max_length=128)
    query: str = Field(default="")
    is_bulk: bool = Field(default=False)
    status: str = Field(default="pending", index=True)
    profiles_count: int = Field(default=0)
    results_json: list[dict[str, Any]] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    error: str | None = Field(default=None, sa_column=Column(Text, nullable=True))
    created_at: datetime = Field(default_factory=utcnow, sa_column=Column(DateTime(timezone=True), nullable=False))
    updated_at: datetime = Field(default_factory=utcnow, sa_column=Column(DateTime(timezone=True), nullable=False))


class AppSetting(SQLModel, table=True):
    __tablename__ = "app_settings"

    key: str = Field(primary_key=True, max_length=128)
    value_json: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    updated_at: datetime = Field(default_factory=utcnow, sa_column=Column(DateTime(timezone=True), nullable=False))


# ── Facebook / Meta Graph Intelligence ──────────────────────────────────────


class FacebookPage(SQLModel, table=True):
    __tablename__ = "facebook_pages"

    page_id: str = Field(primary_key=True, max_length=64)
    name: str = Field(default="")
    username: str | None = Field(default=None)
    category: str | None = Field(default=None)
    about: str | None = Field(default=None, sa_column=Column(Text, nullable=True))
    description: str | None = Field(default=None, sa_column=Column(Text, nullable=True))
    website: str | None = Field(default=None)
    link: str | None = Field(default=None)
    fan_count: int | None = Field(default=None)
    followers_count: int | None = Field(default=None)
    talking_about_count: int | None = Field(default=None)
    were_here_count: int | None = Field(default=None)
    overall_star_rating: float | None = Field(default=None)
    rating_count: int | None = Field(default=None)
    verification_status: str | None = Field(default=None)
    raw_json: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    insights_json: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    ratings_json: list[dict[str, Any]] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    last_synced_at: datetime = Field(default_factory=utcnow, sa_column=Column(DateTime(timezone=True), nullable=False))


class FacebookPost(SQLModel, table=True):
    __tablename__ = "facebook_posts"
    __table_args__ = (
        *(CheckConstraint(f"reaction_{r} >= 0", name=f"ck_fb_posts_reaction_{r}_nonneg") for r in REACTION_TYPES),
        CheckConstraint("comment_count >= 0", name="ck_fb_posts_comment_count_nonneg"),
        CheckConstraint("share_count >= 0", name="ck_fb_posts_share_count_nonneg"),
    )

    post_id: str = Field(primary_key=True, max_length=128)
    page_id: str = Field(default="", index=True, max_length=64)
    message: str | None = Field(default=None, sa_column=Column(Text, nullable=True))
    story: str | None = Field(default=None, sa_column=Column(Text, nullable=True))
    permalink_url: str | None = Field(default=None, sa_column=Column(Text, nullable=True))
    image_url: str | None = Field(default=None, sa_column=Column(Text, nullable=True))
    media_type: str | None = Field(default=None, max_length=64)
    status_type: str | None = Field(default=None, max_length=64)
    place_name: str | None = Field(default=None)
    admin_creator_name: str | None = Field(default=None)
    created_time: datetime = Field(sa_column=Column(DateTime(timezone=True), nullable=False, index=True))
    updated_time: datetime | None = Field(default=None, sa_column=Column(DateTime(timezone=True), nullable=True))
    is_hidden: bool = Field(default=False)
    is_published: bool | None = Field(default=None)
    comment_count: int = Field(default=0)
    share_count: int = Field(default=0)
    reaction_like: int = Field(default=0)
    reaction_love: int = Field(default=0)
    reaction_care: int = Field(default=0)
    reaction_haha: int = Field(default=0)
    reaction_wow: int = Field(default=0)
    reaction_sad: int = Field(default=0)
    reaction_angry: int = Field(default=0)
    engagement_rate: float = Field(default=0.0)
    insights_json: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    raw_json: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    last_synced_at: datetime = Field(default_factory=utcnow, sa_column=Column(DateTime(timezone=True), nullable=False))

    @property
    def reaction_total(self) -> int:
        return sum(getattr(self, f"reaction_{r}") for r in REACTION_TYPES)

    @property
    def reaction_summary(self) -> dict[str, int]:
        return {r: getattr(self, f"reaction_{r}") for r in REACTION_TYPES}


class FacebookComment(SQLModel, table=True):
    __tablename__ = "facebook_comments"
    __table_args__ = (
        Index("ix_fb_comments_post_created", "post_id", "created_time"),
        Index("ix_fb_comments_author_name", "author_name"),
    )

    comment_id: str = Field(primary_key=True, max_length=128)
    post_id: str = Field(foreign_key="facebook_posts.post_id", index=True, max_length=128)
    parent_id: str | None = Field(default=None, index=True, max_length=128)
    is_reply: bool = Field(default=False)
    is_page_reply: bool = Field(default=False)
    author_id: str | None = Field(default=None, index=True, max_length=128)
    author_name: str | None = Field(default=None, max_length=256)
    message: str = Field(default="", sa_column=Column(Text, nullable=False, default=""))
    created_time: datetime = Field(sa_column=Column(DateTime(timezone=True), nullable=False, index=True))
    permalink_url: str | None = Field(default=None, sa_column=Column(Text, nullable=True))
    like_count: int = Field(default=0)
    reply_count: int = Field(default=0)
    is_hidden: bool = Field(default=False)
    is_private: bool = Field(default=False)
    can_reply_privately: bool | None = Field(default=None)
    user_likes: bool | None = Field(default=None)
    has_attachment: bool = Field(default=False)
    attachment_type: str | None = Field(default=None, max_length=64)
    attachment_url: str | None = Field(default=None, sa_column=Column(Text, nullable=True))
    reactions_json: dict[str, int] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    raw_json: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    last_synced_at: datetime = Field(default_factory=utcnow, sa_column=Column(DateTime(timezone=True), nullable=False))


class CommentAnalysis(SQLModel, table=True):
    __tablename__ = "comment_analyses"

    id: int | None = Field(default=None, primary_key=True)
    comment_id: str = Field(foreign_key="facebook_comments.comment_id", index=True, unique=True, max_length=128)
    preset_key: str = Field(default="telecom", index=True, max_length=64)
    backend_used: str = Field(default="heuristic", max_length=64)
    model_version: str = Field(default="heuristic-1.0", max_length=128)

    language: str = Field(default="en", index=True, max_length=16)
    sentiment: str = Field(default="neutral", index=True, max_length=16)
    sentiment_score: float = Field(default=0.5)  # 0.0 (very negative) -> 1.0 (very positive)
    intent: str = Field(default="other", index=True, max_length=32)
    issue_category: str = Field(default="other", index=True, max_length=64)
    urgency: str = Field(default="routine", index=True, max_length=16)
    churn_risk: float = Field(default=0.0)  # 0.0 -> 1.0
    is_priority: bool = Field(default=False, index=True)
    is_spam: bool = Field(default=False, index=True)
    is_actionable: bool = Field(default=False)
    is_no_message: bool = Field(default=False)

    aspects_json: list[dict[str, Any]] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    keywords_json: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    suggested_reply: str = Field(default="", sa_column=Column(Text, default=""))
    analyzed_at: datetime = Field(default_factory=utcnow, sa_column=Column(DateTime(timezone=True), nullable=False))


class AnalyzerPreset(SQLModel, table=True):
    __tablename__ = "analyzer_presets"

    key: str = Field(primary_key=True, max_length=64)
    name: str
    description: str = Field(default="")
    is_builtin: bool = Field(default=False)
    categories_json: dict[str, str] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    keywords_json: dict[str, list[str]] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    churn_threshold: float = Field(default=0.6)
    updated_at: datetime = Field(default_factory=utcnow, sa_column=Column(DateTime(timezone=True), nullable=False))


class WebhookEvent(SQLModel, table=True):
    __tablename__ = "webhook_events"

    id: int | None = Field(default=None, primary_key=True)
    source: str = Field(default="facebook", max_length=32)
    event_type: str = Field(default="unknown", max_length=64)
    signature_valid: bool = Field(default=False)
    payload_json: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    received_at: datetime = Field(default_factory=utcnow, sa_column=Column(DateTime(timezone=True), nullable=False))


# ── Cross-Platform Identity Intelligence ────────────────────────────────────


class IdentityLink(SQLModel, table=True):
    __tablename__ = "identity_links"
    __table_args__ = (
        UniqueConstraint("linkedin_profile_id", "fb_author_key", name="uq_identity_li_fb"),
    )

    id: int | None = Field(default=None, primary_key=True)
    linkedin_profile_id: int = Field(foreign_key="linkedin_profiles.id", index=True)
    fb_author_key: str = Field(index=True, max_length=256)  # author_id or normalized author_name
    fb_author_name: str = Field(default="", index=True)
    match_method: str = Field(default="manual", max_length=32)  # exact_name | fuzzy_name | social_handle | manual
    confidence: float = Field(default=1.0)
    status: str = Field(default="confirmed", index=True, max_length=24)  # suggested | confirmed | rejected
    notes: str = Field(default="", sa_column=Column(Text, default=""))
    created_at: datetime = Field(default_factory=utcnow, sa_column=Column(DateTime(timezone=True), nullable=False))
    updated_at: datetime = Field(default_factory=utcnow, sa_column=Column(DateTime(timezone=True), nullable=False))


# ── Authorized Public Discovery & Audit Logging ─────────────────────────────


class AuthorizedRecord(SQLModel, table=True):
    """Organization-owned or explicitly consented records searchable internally."""

    __tablename__ = "authorized_records"

    id: int | None = Field(default=None, primary_key=True)
    full_name: str = Field(index=True, max_length=256)
    normalized_name: str = Field(index=True, max_length=256)
    phone_e164: str | None = Field(default=None, index=True, max_length=32)
    organization: str = Field(default="", max_length=256)
    title: str = Field(default="", max_length=256)
    location: str = Field(default="", max_length=256)
    source_name: str = Field(default="authorized_import", max_length=128)
    source_url: str = Field(default="", sa_column=Column(Text, default=""))
    consent_basis: str = Field(default="legitimate_interest", max_length=128)
    verified: bool = Field(default=False)
    metadata_json: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    retrieved_at: datetime = Field(default_factory=utcnow, sa_column=Column(DateTime(timezone=True), nullable=False))


class SearchAuditLog(SQLModel, table=True):
    """Privacy-safe audit trail for discovery queries (phone numbers are SHA-256 hashed)."""

    __tablename__ = "search_audit_logs"

    id: int | None = Field(default=None, primary_key=True)
    actor: str = Field(default="local_user", max_length=128)
    query_name: str = Field(default="", max_length=256)
    phone_hash: str | None = Field(default=None, max_length=64)
    has_phone: bool = Field(default=False)
    consent_confirmed: bool = Field(default=False)
    sources_queried_json: list[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    results_count: int = Field(default=0)
    created_at: datetime = Field(default_factory=utcnow, sa_column=Column(DateTime(timezone=True), nullable=False))


# ── Mobile Security Assessments (Authorized Defensive Auditing) ─────────────


class MobileAssessment(SQLModel, table=True):
    """Persisted static/device security assessment report mapped to OWASP MASVS."""

    __tablename__ = "mobile_assessments"

    id: str = Field(primary_key=True, max_length=64)
    platform: str = Field(index=True, max_length=16)  # android | ios | mobile_web
    target_name: str = Field(max_length=256)
    file_sha256: str = Field(default="", max_length=64)
    scope_note: str = Field(default="", sa_column=Column(Text, default=""))
    scope_confirmed: bool = Field(default=False)
    package_name: str = Field(default="", max_length=256)
    version_name: str = Field(default="", max_length=64)
    risk_score: int = Field(default=0)
    findings_json: list[dict[str, Any]] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    metadata_json: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    created_at: datetime = Field(default_factory=utcnow, sa_column=Column(DateTime(timezone=True), nullable=False))

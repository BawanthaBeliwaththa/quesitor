"""Shared Pydantic schemas for API responses."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    status: str = "ok"
    app: str
    version: str
    database: str
    fb_configured: bool
    scraper_initialized: bool
    scraper_authenticated: bool
    analyzer_backend: str


class MutationResponse(BaseModel):
    success: bool
    id: str | None = None
    message: str | None = None


class ReplyRequest(BaseModel):
    message: str = Field(min_length=1, max_length=8000, description="Reply message text.")


class ErrorDetail(BaseModel):
    code: str
    message: str
    details: dict[str, Any] | None = None


class ErrorEnvelope(BaseModel):
    error: ErrorDetail

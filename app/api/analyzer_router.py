"""Comment Analyzer Playground & Configurable Preset Taxonomy API."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field

from app.core.exceptions import NotFoundException
from app.libs.analyzer.engine import CommentAnalyzer
from app.services.facebook_service import (
    delete_preset,
    list_presets,
    load_preset_definition,
    upsert_preset,
)

router = APIRouter(prefix="/api/v1/analyzer", tags=["Comment Analyzer & Presets"])


class AnalyzeTextReq(BaseModel):
    text: str = Field(min_length=1, max_length=10000)
    post_context: str = ""
    preset_key: str | None = None
    backend: str | None = None


class AnalyzeBatchReq(BaseModel):
    texts: list[str] = Field(min_length=1, max_length=200)
    post_context: str = ""
    preset_key: str | None = None
    backend: str | None = None


class PresetReq(BaseModel):
    key: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=120)
    description: str = ""
    categories: dict[str, str]
    keywords: dict[str, list[str]]
    churn_threshold: float = Field(default=0.6, ge=0.0, le=1.0)


@router.post("/analyze", summary="Analyze a single comment live")
def analyze_one(body: AnalyzeTextReq) -> dict[str, Any]:
    preset = load_preset_definition(body.preset_key)
    analyzer = CommentAnalyzer(preset=preset, backend=body.backend)
    return {"success": True, "result": analyzer.analyze(body.text, post_context=body.post_context)}


@router.post("/analyze-batch", summary="Analyze a batch of comments live")
def analyze_batch(body: AnalyzeBatchReq) -> dict[str, Any]:
    preset = load_preset_definition(body.preset_key)
    analyzer = CommentAnalyzer(preset=preset, backend=body.backend)
    results = [analyzer.analyze(t, post_context=body.post_context) for t in body.texts]
    return {"success": True, "count": len(results), "results": results}


@router.get("/presets", summary="List all analyzer category presets")
def get_presets() -> dict[str, Any]:
    items = list_presets()
    return {"count": len(items), "items": items}


@router.post("/presets", summary="Create or update a custom analyzer preset")
def save_preset(body: PresetReq) -> dict[str, Any]:
    item = upsert_preset(
        key=body.key,
        name=body.name,
        description=body.description,
        categories=body.categories,
        keywords=body.keywords,
        churn_threshold=body.churn_threshold,
    )
    return {"success": True, "preset": item}


@router.delete("/presets/{key}", summary="Delete a custom analyzer preset")
def remove_preset(key: str) -> dict[str, Any]:
    if not delete_preset(key):
        raise NotFoundException(f"Preset '{key}' not found.")
    return {"success": True, "deleted": key}

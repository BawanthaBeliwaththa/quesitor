"""Local-first Image Intelligence, EXIF/GPS & World Match Lookup API."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, File, Form, HTTPException, UploadFile

from app.services.image_intel_service import (
    clear_image_index,
    inspect_image_bytes,
    list_image_index,
)

router = APIRouter(prefix="/api/v1/images", tags=["Image Intelligence"])


@router.post("/inspect", summary="Analyze image locally (hashes, EXIF/GPS, OCR) & match public world indexes")
async def inspect_image(
    file: UploadFile = File(...),
    keyword_clue: str = Form(""),
    allow_public_lookup: bool = Form(True),
    target_individual: bool = Form(False),
) -> dict[str, Any]:
    raw = await file.read()
    try:
        return inspect_image_bytes(
            file.filename or "upload.jpg",
            raw,
            keyword_clue=keyword_clue,
            allow_public_lookup=allow_public_lookup,
            target_individual=target_individual,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Could not parse image: {exc}") from exc


@router.get("/index", summary="List local perceptual-hash image index")
def get_image_index() -> dict[str, Any]:
    return list_image_index()


@router.delete("/index", summary="Clear local perceptual-hash image index")
def reset_image_index() -> dict[str, Any]:
    return clear_image_index()

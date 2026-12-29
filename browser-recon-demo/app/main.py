"""Stateless FastAPI app for demonstrating browser-exposed location, device, and camera APIs.

Guardrails enforced here:
- Zero server-side persistence (no database, no file writes, no logs of user data).
- Zero outbound HTTP calls (no IP geolocation, no analytics, no third-party APIs).
- Zero admin/operator dashboard; captured payloads are echoed strictly back to the caller.
"""

from __future__ import annotations

import base64
import binascii
import io
import re
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from PIL import Image, UnidentifiedImageError
from pydantic import BaseModel, Field

APP_DIR = Path(__file__).resolve().parent
MAX_CAMERA_BYTES = 10 * 1024 * 1024  # 10 MB in-memory safety cap
_DATA_URI_RE = re.compile(r"^data:image/(jpeg|jpg|png|webp);base64,([A-Za-z0-9+/=\s]+)$", re.I)

app = FastAPI(
    title="What your browser reveals about you — interactive demo",
    version="0.1.0",
    description=(
        "Consent-first, stateless security-literacy demo. "
        "Echoes browser-submitted data back to the same user without storing anything."
    ),
)

app.mount("/static", StaticFiles(directory=str(APP_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(APP_DIR / "templates"))


class LocationPayload(BaseModel):
    latitude: float = Field(..., ge=-90.0, le=90.0)
    longitude: float = Field(..., ge=-180.0, le=180.0)
    accuracy: float | None = Field(default=None, ge=0.0)
    altitude: float | None = None
    direction: float | None = None
    speed: float | None = None


class DevicePayload(BaseModel):
    os: str | None = None
    platform: str | None = None
    cores: int | None = Field(default=None, ge=0)
    ram: float | None = Field(default=None, ge=0.0)
    vendor: str | None = None
    render: str | None = None
    wd: int | None = Field(default=None, ge=0)
    ht: int | None = Field(default=None, ge=0)
    browser: str | None = None


class CameraPayload(BaseModel):
    image: str = Field(..., description="Base64 image data URI (e.g. data:image/jpeg;base64,...)")


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def index(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request=request, name="index.html", context={})


@app.post("/api/location", summary="Echo submitted browser geolocation (no storage, no fallback)")
def echo_location(payload: LocationPayload) -> dict[str, Any]:
    return {"persisted": False, "data": payload.model_dump()}


@app.post("/api/device", summary="Echo submitted browser device details (no storage)")
def echo_device(payload: DevicePayload) -> dict[str, Any]:
    return {"persisted": False, "data": payload.model_dump()}


@app.post("/api/camera", summary="Inspect camera snapshot dimensions and byte size in memory (not saved)")
def inspect_camera(payload: CameraPayload) -> dict[str, Any]:
    match = _DATA_URI_RE.match((payload.image or "").strip())
    if not match:
        raise HTTPException(
            status_code=400,
            detail="Expected a valid image data URI (data:image/jpeg|png|webp;base64,...).",
        )
    b64_data = match.group(2)
    try:
        raw_bytes = base64.b64decode(b64_data, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(status_code=400, detail="Invalid base64 image payload.") from exc

    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Image payload is empty.")
    if len(raw_bytes) > MAX_CAMERA_BYTES:
        raise HTTPException(status_code=413, detail="Image exceeds 10 MB in-memory limit.")

    try:
        with Image.open(io.BytesIO(raw_bytes)) as img:
            width, height = img.size
            fmt = (img.format or match.group(1)).upper()
    except (UnidentifiedImageError, OSError) as exc:
        raise HTTPException(status_code=400, detail="Uploaded bytes could not be decoded as an image.") from exc

    return {
        "persisted": False,
        "saved": False,
        "width": width,
        "height": height,
        "format": fmt,
        "byte_size": len(raw_bytes),
    }

"""Tests for local-first Image Intelligence & Reverse-Search Hub."""

from __future__ import annotations

import io
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from app.core.config import settings
from app.main import app


def _make_png(color: tuple[int, int, int] = (20, 120, 220), size: tuple[int, int] = (120, 80)) -> bytes:
    img = Image.new("RGB", size, color)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_image_inspect_hashes_palette_and_local_dedupe(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(settings, "DATA_DIR", tmp_path)
    raw = _make_png((18, 130, 210))
    with TestClient(app) as tc:
        r1 = tc.post(
            "/api/v1/images/inspect",
            files={"file": ("landmark_photo.png", raw, "image/png")},
            data={"keyword_clue": "", "allow_public_lookup": "false"},
        )
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["width"] == 120 and d1["height"] == 80
        assert len(d1["hashes"]["sha256"]) == 64
        assert len(d1["hashes"]["dhash"]) == 16
        assert len(d1["hashes"]["ahash"]) == 16
        assert len(d1["palette"]) >= 1
        assert len(d1["reverse_search_engines"]) >= 7
        assert d1["local_matches"] == []

        # Re-upload resized copy -> matches via exact or perceptual dHash locally!
        r2 = tc.post(
            "/api/v1/images/inspect",
            files={"file": ("landmark_resized.png", _make_png((18, 130, 210), (60, 40)), "image/png")},
            data={"allow_public_lookup": "false"},
        )
        assert r2.status_code == 200
        assert len(r2.json()["local_matches"]) == 1

        # Guardrail refuses individual targeting / facial recognition
        bad = tc.post(
            "/api/v1/images/inspect",
            files={"file": ("x.png", raw, "image/png")},
            data={"target_individual": "true"},
        )
        assert bad.status_code == 400
        assert "facial recognition" in bad.json()["detail"].lower()

        # Index list & clear
        assert tc.get("/api/v1/images/index").json()["count"] == 2
        assert tc.delete("/api/v1/images/index").json()["cleared"] == 2

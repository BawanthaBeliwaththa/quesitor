"""Tests verifying stateless echo behavior, camera inspection, validation, and zero file writes."""

from __future__ import annotations

import base64
import io
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image

from app.main import app

client = TestClient(app)


def _snapshot_tree(root: Path) -> set[str]:
    return {
        str(p.relative_to(root))
        for p in root.rglob("*")
        if p.is_file() and "__pycache__" not in p.parts and ".pytest_cache" not in p.parts
    }


def _make_jpeg_data_uri(width: int = 64, height: int = 48) -> tuple[str, int]:
    img = Image.new("RGB", (width, height), (30, 120, 200))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=85)
    raw = buf.getvalue()
    encoded = base64.b64encode(raw).decode("ascii")
    return f"data:image/jpeg;base64,{encoded}", len(raw)


def test_index_is_transparent_and_has_no_decoy_or_admin():
    resp = client.get("/")
    assert resp.status_code == 200
    body = resp.text
    assert "What your browser reveals about you" in body
    assert "Nothing is stored or sent anywhere" in body
    assert "Request location" in body
    assert "Show device info" in body
    assert "Open camera" in body
    assert "NearYou" not in body
    assert "/api/ip-location" not in body
    assert client.get("/admin").status_code == 404
    assert client.get("/api/ip-location").status_code == 404


def test_location_echoes_and_writes_no_files(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    before = _snapshot_tree(tmp_path)
    app_root = Path(__file__).resolve().parent.parent
    before_app = _snapshot_tree(app_root)

    payload = {
        "latitude": 6.9271,
        "longitude": 79.8612,
        "accuracy": 12.5,
        "altitude": 8.0,
        "direction": 90.0,
        "speed": 0.5,
    }
    resp = client.post("/api/location", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["persisted"] is False
    assert data["data"] == payload

    assert _snapshot_tree(tmp_path) == before
    assert _snapshot_tree(app_root) == before_app


def test_location_validation_rejects_out_of_range():
    resp = client.post("/api/location", json={"latitude": 120.0, "longitude": 0.0})
    assert resp.status_code == 422


def test_device_echoes_and_writes_no_files(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    before = _snapshot_tree(tmp_path)
    app_root = Path(__file__).resolve().parent.parent
    before_app = _snapshot_tree(app_root)

    payload = {
        "os": "Win32",
        "platform": "Windows",
        "cores": 8,
        "ram": 16.0,
        "vendor": "Google Inc.",
        "render": "ANGLE (Example GPU)",
        "wd": 1920,
        "ht": 1080,
        "browser": "Mozilla/5.0 Test",
    }
    resp = client.post("/api/device", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["persisted"] is False
    assert data["data"] == payload

    assert _snapshot_tree(tmp_path) == before
    assert _snapshot_tree(app_root) == before_app


def test_camera_returns_dimensions_and_size_without_saving(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    before = _snapshot_tree(tmp_path)
    app_root = Path(__file__).resolve().parent.parent
    before_app = _snapshot_tree(app_root)

    data_uri, expected_size = _make_jpeg_data_uri(64, 48)
    resp = client.post("/api/camera", json={"image": data_uri})
    assert resp.status_code == 200
    result = resp.json()
    assert result["persisted"] is False
    assert result["saved"] is False
    assert result["width"] == 64
    assert result["height"] == 48
    assert result["format"] == "JPEG"
    assert result["byte_size"] == expected_size

    assert _snapshot_tree(tmp_path) == before
    assert _snapshot_tree(app_root) == before_app


def test_camera_rejects_invalid_data_uri():
    resp = client.post("/api/camera", json={"image": "not-a-data-uri"})
    assert resp.status_code == 400

    resp2 = client.post("/api/camera", json={"image": "data:image/jpeg;base64,!!!invalid!!!"})
    assert resp2.status_code == 400

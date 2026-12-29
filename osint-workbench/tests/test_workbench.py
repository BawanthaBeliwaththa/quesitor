"""Automated pytest suite for osint-workbench (all 8 extractors, guardrails, API, report, CLI)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import load_config
from app.database import init_db
from app.extractors import adsb, bioacoustics, enf, exif, geo_prior, ocr, reverse_search, speech
from app.guardrails import GuardrailViolation, ensure_within_data_dir
from app.main import app
from app.reasoning.rank import rank_candidates
from cli.osint_cli import main as cli_main

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture()
def client(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("OSINT_DATA_DIR", str(tmp_path / "data"))
    init_db(tmp_path / "data")
    with TestClient(app) as tc:
        yield tc


def test_exif_extractor_reads_gps_from_fixture():
    res = exif.extract(FIXTURES / "sample_gps.jpg")
    assert res["available"] is True
    assert res["make"] == "TestCam"
    assert res["model"] == "Model-X"
    assert res["gps"] is not None
    assert abs(res["gps"]["lat"] - 43.7696) < 0.01
    assert abs(res["gps"]["lon"] - 11.2558) < 0.01


def test_ocr_extractor_graceful_and_mocked(monkeypatch):
    # Without tesseract installed, returns clean unavailable payload
    res = ocr.extract(FIXTURES / "sample_gps.jpg")
    assert "available" in res
    assert "boxes" in res


def test_reverse_search_disabled_by_default():
    cfg = load_config()
    assert cfg["reverse_search"]["enabled"] is False
    assert cfg["network"]["enabled"] is False
    res = reverse_search.extract(FIXTURES / "sample_gps.jpg", cfg)
    assert res["enabled"] is False
    assert res["skipped"] is True


def test_geo_prior_graceful_offline():
    cfg = load_config()
    res = geo_prior.extract(FIXTURES / "sample_gps.jpg", cfg)
    assert "clusters" in res
    assert "available" in res


def test_enf_extractor_classifies_50hz_and_60hz():
    r50 = enf.extract(FIXTURES / "sample_50hz.wav")
    assert r50["available"] is True
    assert r50["grid"] == "50Hz"
    assert r50["confidence"] > 0.5

    r60 = enf.extract(FIXTURES / "sample_60hz.wav")
    assert r60["available"] is True
    assert r60["grid"] == "60Hz"
    assert r60["confidence"] > 0.5


def test_adsb_doppler_detector():
    cfg = load_config()
    res = adsb.extract(FIXTURES / "sample_doppler.wav", cfg)
    assert res["available"] is True
    assert res["sweeps_detected"] >= 1
    assert res["lookup_enabled"] is False
    assert res["sweeps"][0]["doppler_shift_hz"] >= 10.0


def test_speech_text_clues_and_bioacoustics():
    cfg = load_config()
    sp = speech.extract(FIXTURES / "sample_50hz.wav", cfg, extra_text="Cafe Vergnano Firenze EUR 4.50 ciao")
    assert sp["text_clues"]["currencies"][0]["code"] == "EUR"
    assert any(p["match"] == "firenze" for p in sp["text_clues"]["places"])
    assert any(s["dialect"] == "italy" for s in sp["text_clues"]["regional_slang"])

    bio = bioacoustics.extract(FIXTURES / "sample_50hz.wav", cfg)
    assert "species" in bio
    assert "available" in bio


def test_reasoning_ranker_combines_evidence_and_enf_consistency():
    cands_match = rank_candidates(
        {
            "exif": {"gps": {"lat": 43.7696, "lon": 11.2558}, "make": "TestCam", "model": "Model-X"},
            "ocr": {"text": "Cafe Vergnano Firenze"},
            "geo_prior": {"clusters": [{"lat": 43.77, "lon": 11.26, "probability": 0.31}]},
            "enf": {"grid": "50Hz", "confidence": 0.9},
            "speech": {"text_clues": speech.extract_text_clues("Cafe Vergnano Firenze EUR 5")},
            "adsb": {"sweeps_detected": 1, "nearby_aircraft": []},
            "bioacoustics": {},
        }
    )
    assert len(cands_match) >= 1
    top = cands_match[0]
    ev_text = " ".join(top["evidence"])
    assert "EXIF GPS" in ev_text
    assert "GeoCLIP prior cluster" in ev_text
    assert "50Hz mains hum" in ev_text
    assert "consistent" in ev_text

    cands_conflict = rank_candidates(
        {
            "exif": {"gps": {"lat": 43.7696, "lon": 11.2558}},
            "enf": {"grid": "60Hz", "confidence": 0.9},
        }
    )
    assert "conflicts" in " ".join(cands_conflict[0]["evidence"])


def test_guardrails_path_and_target_individual(client: TestClient, tmp_path: Path):
    with pytest.raises(GuardrailViolation):
        ensure_within_data_dir(tmp_path / "outside.txt", tmp_path / "data")

    # Multipart target_individual refused
    with open(FIXTURES / "sample_gps.jpg", "rb") as fh:
        resp = client.post(
            "/api/session",
            files={"file": ("sample_gps.jpg", fh, "image/jpeg")},
            data={"target_individual": "John Doe"},
        )
    assert resp.status_code == 400
    assert "target specific" in resp.json()["detail"].lower()

    # Remote URL disabled by default
    r_url = client.post("/api/session", json={"url": "https://example.com/test.jpg"})
    assert r_url.status_code == 403


def test_api_ingest_image_and_audio_report(client: TestClient):
    assert client.get("/health").json()["network_enabled"] is False
    assert client.get("/").status_code == 200

    # 1. Image with EXIF GPS
    with open(FIXTURES / "sample_gps.jpg", "rb") as fh:
        r_img = client.post("/api/session", files={"file": ("sample_gps.jpg", fh, "image/jpeg")})
    assert r_img.status_code == 201
    sid_img = r_img.json()["session_id"]
    sess_img = client.get(f"/api/session/{sid_img}").json()
    assert len(sess_img["candidates"]) >= 1
    assert abs(sess_img["candidates"][0]["lat"] - 43.7696) < 0.01

    rep_img = client.get(f"/api/session/{sid_img}/report")
    assert rep_img.status_code == 200
    assert "data:image/jpeg;base64," in rep_img.text

    # 2. Audio with 50 Hz hum -> spectrogram + ENF report
    with open(FIXTURES / "sample_50hz.wav", "rb") as fh:
        r_aud = client.post("/api/session", files={"file": ("sample_50hz.wav", fh, "audio/wav")})
    assert r_aud.status_code == 201
    sid_aud = r_aud.json()["session_id"]
    sess_aud = client.get(f"/api/session/{sid_aud}").json()
    assert sess_aud["extractors"]["enf"]["grid"] == "50Hz"
    assert sess_aud["spectrogram_b64"] is not None

    rep_aud = client.get(f"/api/session/{sid_aud}/report")
    assert rep_aud.status_code == 200
    assert "data:image/png;base64," in rep_aud.text
    assert "50Hz" in rep_aud.text


def test_cli_scan_outputs(tmp_path: Path):
    out_base = tmp_path / "out"
    rc = cli_main(["scan", str(FIXTURES / "sample_gps.jpg"), "--out", str(out_base)])
    assert rc == 0
    folder = out_base / "sample_gps"
    assert (folder / "results.json").exists()
    assert (folder / "summary.md").exists()
    assert (folder / "map.html").exists()
    data = json.loads((folder / "results.json").read_text(encoding="utf-8"))
    assert data["kind"] == "image"
    assert len(data["candidates"]) >= 1

    # CLI refuses --target-individual
    rc_bad = cli_main(["scan", str(FIXTURES / "sample_gps.jpg"), "--out", str(out_base), "--target-individual", "Jane"])
    assert rc_bad == 2

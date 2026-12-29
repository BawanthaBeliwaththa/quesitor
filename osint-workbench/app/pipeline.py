"""End-to-end local-first OSINT media analysis pipeline."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from app.config import load_config
from app.extractors import (
    adsb,
    bioacoustics,
    enf,
    exif,
    geo_prior,
    ocr,
    reverse_search,
    speech,
)
from app.media import (
    detect_media_kind,
    extract_audio_wav,
    extract_video_frames,
    render_spectrogram_b64,
)
from app.reasoning.rank import rank_candidates


def run_pipeline(
    media_path: Path,
    session_dir: Path,
    cfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run all applicable extractors on a local media file and return structured results."""
    config = cfg or load_config()
    kind = detect_media_kind(media_path)
    frames_dir = session_dir / "frames"
    frames: list[Path] = []
    audio_path: Path | None = None
    spec_b64: str | None = None

    primary_image: Path | None = None
    if kind == "image":
        primary_image = media_path
    elif kind == "video":
        frames = extract_video_frames(media_path, frames_dir)
        primary_image = frames[0] if frames else None
        audio_path = extract_audio_wav(media_path, session_dir / "audio.wav")
    elif kind == "audio":
        audio_path = extract_audio_wav(media_path, session_dir / "audio.wav")

    if audio_path and audio_path.exists():
        spec_b64 = render_spectrogram_b64(audio_path)

    # Run extractors (each handles missing optional tools/models gracefully)
    exif_res = exif.extract(media_path)
    ocr_res = ocr.extract(primary_image) if primary_image else {"available": False, "text": "", "boxes": [], "reason": "No image/frame available."}
    geo_res = geo_prior.extract(primary_image, config) if primary_image else {"available": False, "clusters": [], "reason": "No image/frame available."}
    rev_res = reverse_search.extract(primary_image, config) if primary_image else {"enabled": False, "skipped": True, "reason": "No image/frame available."}

    enf_res = enf.extract(audio_path, enf_logs_dir=session_dir.parent.parent / "enf_logs") if audio_path else {"available": False, "grid": "unknown", "confidence": 0.0, "ts_match": None, "reason": "No audio track available."}
    speech_res = speech.extract(audio_path, config, extra_text=ocr_res.get("text", "")) if audio_path else {
        "available": False,
        "transcript": "",
        "language": None,
        "text_clues": speech.extract_text_clues(ocr_res.get("text", "")),
        "reason": "No audio track available.",
    }
    bio_res = bioacoustics.extract(audio_path, config) if audio_path else {"available": False, "species": [], "gbif_occurrences": [], "reason": "No audio track available."}

    # Seed candidate coordinates from EXIF / GeoCLIP before ADS-B cross-reference
    seed_coords: list[tuple[float, float]] = []
    if exif_res.get("gps") and exif_res["gps"].get("lat") is not None:
        seed_coords.append((float(exif_res["gps"]["lat"]), float(exif_res["gps"]["lon"])))
    for cl in geo_res.get("clusters") or []:
        if cl.get("lat") is not None and cl.get("lon") is not None:
            seed_coords.append((float(cl["lat"]), float(cl["lon"])))

    adsb_res = adsb.extract(audio_path, config, candidate_coords=seed_coords) if audio_path else {"available": False, "sweeps_detected": 0, "sweeps": [], "nearby_aircraft": [], "reason": "No audio track available."}

    extractors_out: dict[str, Any] = {
        "exif": exif_res,
        "ocr": ocr_res,
        "reverse_search": rev_res,
        "geo_prior": geo_res,
        "enf": enf_res,
        "adsb": adsb_res,
        "speech": speech_res,
        "bioacoustics": bio_res,
    }
    candidates = rank_candidates(extractors_out)
    return {
        "kind": kind,
        "frames": [str(f) for f in frames],
        "audio_path": str(audio_path) if audio_path else None,
        "spectrogram_b64": spec_b64,
        "extractors": extractors_out,
        "candidates": candidates,
    }

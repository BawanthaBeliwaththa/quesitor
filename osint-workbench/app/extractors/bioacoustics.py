"""Bioacoustics bird species identification (optional birdnetlib) + opt-in GBIF lookup."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import requests


def _lookup_gbif(scientific_name: str) -> list[dict[str, Any]]:
    try:
        resp = requests.get(
            "https://api.gbif.org/v1/occurrence/search",
            params={"scientificName": scientific_name, "hasCoordinate": "true", "limit": 10},
            timeout=10,
        )
        if not resp.ok:
            return []
        return [
            {
                "country": row.get("country"),
                "lat": row.get("decimalLatitude"),
                "lon": row.get("decimalLongitude"),
                "year": row.get("year"),
            }
            for row in resp.json().get("results", [])
            if row.get("decimalLatitude") is not None
        ]
    except Exception:
        return []


def extract(audio_path: Path | None, cfg: dict[str, Any]) -> dict[str, Any]:
    if not audio_path or not audio_path.exists():
        return {"available": False, "species": [], "gbif_occurrences": [], "reason": "No audio provided."}

    try:
        from birdnetlib import Recording  # type: ignore
        from birdnetlib.analyzer import Analyzer  # type: ignore
    except ImportError:
        return {
            "available": False,
            "species": [],
            "gbif_occurrences": [],
            "reason": "birdnetlib is not installed (install optional extra .[bio]).",
        }

    try:
        analyzer = Analyzer()
        rec = Recording(analyzer, str(audio_path), min_conf=0.35)
        rec.analyze()
        species = [
            {
                "common_name": d.get("common_name"),
                "scientific_name": d.get("scientific_name"),
                "confidence": round(float(d.get("confidence", 0.0)), 3),
                "start_s": d.get("start_time"),
                "end_s": d.get("end_time"),
            }
            for d in (rec.detections or [])[:20]
        ]

        gbif_ok = bool((cfg.get("network") or {}).get("enabled", False)) and bool(
            (cfg.get("bioacoustics") or {}).get("gbif_lookup_enabled", False)
        )
        occurrences: list[dict[str, Any]] = []
        if gbif_ok and species:
            top_sci = species[0].get("scientific_name")
            if top_sci:
                occurrences = _lookup_gbif(top_sci)

        return {
            "available": True,
            "species": species,
            "gbif_lookup_enabled": gbif_ok,
            "gbif_occurrences": occurrences,
        }
    except Exception as exc:
        return {"available": False, "species": [], "gbif_occurrences": [], "reason": str(exc)}

"""Combine structured extractor outputs into ranked candidate locations with plain-language evidence."""

from __future__ import annotations

import math
from typing import Any


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = math.radians(lat2 - lat1), math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))


def _enf_matches_lon(grid: str, lat: float, lon: float) -> bool:
    """Rough physical grid sanity check (50 Hz: Europe/Asia/Africa/AU; 60 Hz: Americas)."""
    if grid == "60Hz":
        return -170.0 <= lon <= -30.0 or (124.0 <= lon <= 146.0 and 30.0 <= lat <= 46.0)
    if grid == "50Hz":
        return -25.0 <= lon <= 180.0
    return False


def _fmt_coord(lat: float, lon: float) -> str:
    ns = "N" if lat >= 0 else "S"
    ew = "E" if lon >= 0 else "W"
    return f"{abs(lat):.2f}{ns},{abs(lon):.2f}{ew}"


def rank_candidates(extractors: dict[str, Any]) -> list[dict[str, Any]]:
    """Return ranked candidate locations: [{lat, lon, confidence, evidence: [...], label}]."""
    exif = extractors.get("exif") or {}
    ocr = extractors.get("ocr") or {}
    geo = extractors.get("geo_prior") or {}
    enf = extractors.get("enf") or {}
    adsb = extractors.get("adsb") or {}
    speech = extractors.get("speech") or {}
    bio = extractors.get("bioacoustics") or {}

    candidates: list[dict[str, Any]] = []

    def _add_or_merge(lat: float, lon: float, score_delta: float, evidence_line: str, label: str = "") -> None:
        for c in candidates:
            if _haversine_km(c["lat"], c["lon"], lat, lon) <= 35.0:
                c["score"] = min(1.0, c["score"] + score_delta)
                if evidence_line not in c["evidence"]:
                    c["evidence"].append(evidence_line)
                if label and not c.get("label"):
                    c["label"] = label
                return
        candidates.append(
            {
                "lat": round(float(lat), 5),
                "lon": round(float(lon), 5),
                "label": label or _fmt_coord(lat, lon),
                "score": min(1.0, max(0.05, score_delta)),
                "evidence": [evidence_line],
            }
        )

    # 1. EXIF GPS (highest-precision direct metadata evidence)
    gps = exif.get("gps")
    if isinstance(gps, dict) and gps.get("lat") is not None and gps.get("lon") is not None:
        cam = " ".join(filter(None, [exif.get("make"), exif.get("model")])).strip()
        ts = exif.get("timestamp")
        parts = [f"EXIF GPS coordinates {_fmt_coord(gps['lat'], gps['lon'])} embedded in file"]
        if cam:
            parts.append(f"camera {cam}")
        if ts:
            parts.append(f"timestamp {ts}")
        _add_or_merge(gps["lat"], gps["lon"], 0.90, " — ".join(parts), label="EXIF GPS Fix")

    # 2. GeoCLIP / CLIP visual prior clusters
    for cl in geo.get("clusters") or []:
        lat, lon = cl.get("lat"), cl.get("lon")
        prob = float(cl.get("probability", 0.0))
        if lat is None or lon is None:
            continue
        _add_or_merge(
            lat,
            lon,
            max(0.12, min(0.75, prob * 1.4)),
            f"GeoCLIP prior cluster {_fmt_coord(lat, lon)} (p={prob:.2f})",
            label=cl.get("label") or "",
        )

    # 3. OCR / Speech gazetteer place mentions
    ocr_text = (ocr.get("text") or "").strip()
    clues = speech.get("text_clues") or {}
    for pl in clues.get("places") or []:
        src = "OCR text" if (ocr_text and pl["match"] in ocr_text.lower()) else "Speech/text clue"
        _add_or_merge(
            pl["lat"],
            pl["lon"],
            0.38,
            f"{src} mentions '{pl['match']}' ({pl['label']})",
            label=pl["label"],
        )

    # 4. GBIF bioacoustics occurrences (centroid if available)
    occ = bio.get("gbif_occurrences") or []
    if occ and bio.get("species"):
        avg_lat = sum(o["lat"] for o in occ) / len(occ)
        avg_lon = sum(o["lon"] for o in occ) / len(occ)
        sp_name = bio["species"][0].get("common_name") or bio["species"][0].get("scientific_name")
        _add_or_merge(avg_lat, avg_lon, 0.25, f"BirdNET detected '{sp_name}' with {len(occ)} GBIF occurrence(s) near {_fmt_coord(avg_lat, avg_lon)}", label=f"Habitat: {sp_name}")

    # 5. Cross-check supporting non-coordinate signals across all candidates
    grid = enf.get("grid", "unknown")
    enf_conf = float(enf.get("confidence", 0.0))
    for c in candidates:
        if grid in ("50Hz", "60Hz") and enf_conf >= 0.4:
            if _enf_matches_lon(grid, c["lat"], c["lon"]):
                c["score"] = min(1.0, c["score"] + 0.08 * enf_conf)
                c["evidence"].append(f"{grid} mains hum (confidence={enf_conf:.2f}) is consistent with this region's electrical grid")
            else:
                c["score"] = max(0.05, c["score"] - 0.12 * enf_conf)
                c["evidence"].append(f"Note: detected {grid} mains hum conflicts with typical grid standard at {_fmt_coord(c['lat'], c['lon'])}")

        if ocr_text and len(ocr_text) >= 3:
            snippet = ocr_text[:60].replace("\n", " ")
            msg = f"OCR text observed: '{snippet}'"
            if not any("OCR text" in e for e in c["evidence"]):
                c["evidence"].append(msg)

        for cur in clues.get("currencies") or []:
            c["evidence"].append(f"Currency marker '{cur['code']}' suggests {cur['region_hint']}")

        for sl in clues.get("regional_slang") or []:
            c["evidence"].append(f"Regional language/slang ({', '.join(sl['terms'][:3])}) points to {sl['region_hint']}")

        if adsb.get("sweeps_detected", 0) > 0:
            note = f"Acoustic Doppler sweep detected ({adsb['sweeps_detected']} aircraft passby candidate(s))"
            if adsb.get("nearby_aircraft"):
                note += f"; {len(adsb['nearby_aircraft'])} nearby ADS-B track(s) found"
            c["evidence"].append(note)

    # Sort descending & normalize output schema
    candidates.sort(key=lambda x: x["score"], reverse=True)
    return [
        {
            "rank": idx,
            "lat": c["lat"],
            "lon": c["lon"],
            "label": c["label"],
            "confidence": round(float(c["score"]), 3),
            "evidence": c["evidence"],
        }
        for idx, c in enumerate(candidates, 1)
    ]

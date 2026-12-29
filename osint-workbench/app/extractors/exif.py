"""EXIF & media metadata extractor (exiftool primary, Pillow EXIF/GPS fallback)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any


def _ratio_to_float(val: Any) -> float:
    try:
        if hasattr(val, "numerator") and hasattr(val, "denominator"):
            return float(val.numerator) / float(val.denominator) if val.denominator else 0.0
        if isinstance(val, tuple) and len(val) == 2:
            return float(val[0]) / float(val[1]) if val[1] else 0.0
        return float(val)
    except Exception:
        return 0.0


def _dms_to_decimal(dms: Any, ref: Any) -> float | None:
    try:
        deg, mins, secs = (_ratio_to_float(dms[0]), _ratio_to_float(dms[1]), _ratio_to_float(dms[2]))
        dec = deg + mins / 60.0 + secs / 3600.0
        r = str(ref or "").strip().upper()
        if r in ("S", "W"):
            dec = -dec
        return round(dec, 6)
    except Exception:
        return None


def _extract_with_exiftool(media_path: Path) -> dict[str, Any] | None:
    if not shutil.which("exiftool"):
        return None
    try:
        proc = subprocess.run(
            ["exiftool", "-j", "-n", str(media_path)],
            capture_output=True,
            text=True,
            timeout=20,
            check=True,
        )
        rows = json.loads(proc.stdout)
        if not rows:
            return None
        d = rows[0]
        lat = d.get("GPSLatitude")
        lon = d.get("GPSLongitude")
        gps = {"lat": round(float(lat), 6), "lon": round(float(lon), 6), "alt": d.get("GPSAltitude")} if lat is not None and lon is not None else None
        return {
            "available": True,
            "engine": "exiftool",
            "make": d.get("Make"),
            "model": d.get("Model"),
            "timestamp": d.get("DateTimeOriginal") or d.get("CreateDate") or d.get("MediaCreateDate"),
            "software": d.get("Software"),
            "gps": gps,
            "width": d.get("ImageWidth"),
            "height": d.get("ImageHeight"),
            "raw_count": len(d),
        }
    except Exception:
        return None


def _extract_with_pillow(media_path: Path) -> dict[str, Any] | None:
    try:
        from PIL import ExifTags, Image

        with Image.open(media_path) as im:
            exif_raw = im.getexif()
            if not exif_raw:
                return {
                    "available": True,
                    "engine": "pillow",
                    "make": None,
                    "model": None,
                    "timestamp": None,
                    "software": None,
                    "gps": None,
                    "width": im.width,
                    "height": im.height,
                    "raw_count": 0,
                }
            tags = {ExifTags.TAGS.get(k, str(k)): v for k, v in exif_raw.items()}
            gps_info = None
            try:
                gps_ifd = exif_raw.get_ifd(0x8825)
                if gps_ifd:
                    gps_tags = {ExifTags.GPSTAGS.get(k, str(k)): v for k, v in gps_ifd.items()}
                    lat = _dms_to_decimal(gps_tags.get("GPSLatitude"), gps_tags.get("GPSLatitudeRef"))
                    lon = _dms_to_decimal(gps_tags.get("GPSLongitude"), gps_tags.get("GPSLongitudeRef"))
                    alt = _ratio_to_float(gps_tags["GPSAltitude"]) if "GPSAltitude" in gps_tags else None
                    if lat is not None and lon is not None:
                        gps_info = {"lat": lat, "lon": lon, "alt": round(alt, 2) if alt is not None else None}
            except Exception:
                gps_info = None

            # Check ExifIFD for DateTimeOriginal
            ts = tags.get("DateTimeOriginal") or tags.get("DateTime")
            try:
                exif_ifd = exif_raw.get_ifd(0x8769)
                if exif_ifd and 36867 in exif_ifd:
                    ts = exif_ifd[36867]
            except Exception:
                pass

            return {
                "available": True,
                "engine": "pillow",
                "make": str(tags.get("Make")).strip() if tags.get("Make") else None,
                "model": str(tags.get("Model")).strip() if tags.get("Model") else None,
                "timestamp": str(ts).strip() if ts else None,
                "software": str(tags.get("Software")).strip() if tags.get("Software") else None,
                "gps": gps_info,
                "width": im.width,
                "height": im.height,
                "raw_count": len(tags),
            }
    except Exception:
        return None


def extract(media_path: Path) -> dict[str, Any]:
    """Extract camera make/model, timestamp, dimensions, and GPS lat/lon if present."""
    if not media_path or not media_path.exists():
        return {"available": False, "gps": None, "reason": "Media file not found."}
    res = _extract_with_exiftool(media_path)
    if res is not None:
        return res
    res = _extract_with_pillow(media_path)
    if res is not None:
        return res
    return {
        "available": False,
        "engine": None,
        "make": None,
        "model": None,
        "timestamp": None,
        "gps": None,
        "reason": "exiftool not installed and file is not a Pillow-readable image.",
    }

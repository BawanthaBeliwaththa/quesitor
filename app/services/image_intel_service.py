"""Local-first Image Provenance, Perceptual Hashing & World Match Lookup Service.

Privacy & safety guardrails:
- Computes SHA-256, MD5, perceptual dHash/aHash, palette, EXIF/GPS & OCR locally.
- NEVER performs facial recognition or private-individual targeting.
- NEVER uploads private images to third parties automatically; global reverse-image
  search links require explicit user action in the browser.
- When opt-in public lookup is enabled, queries only keyless Wikimedia Commons &
  Wikipedia Geosearch/keyword APIs (no image bytes leave localhost).
"""

from __future__ import annotations

import hashlib
import io
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus

import requests
from PIL import ExifTags, Image

from app.core.config import settings

USER_AGENT = "Quesitor-ImageIntel/1.0 (+local-first-open-source)"
TIMEOUT = 15


def _index_path() -> Path:
    settings.DATA_DIR.mkdir(parents=True, exist_ok=True)
    return settings.DATA_DIR / "image_index.json"


def _load_index() -> list[dict[str, Any]]:
    p = _index_path()
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _save_index(items: list[dict[str, Any]]) -> None:
    _index_path().write_text(json.dumps(items[-250:], indent=2), encoding="utf-8")


def _dhash_hex(img: Image.Image) -> str:
    small = img.convert("L").resize((9, 8), Image.Resampling.LANCZOS)
    px = list(small.getdata())
    bits = 0
    for row in range(8):
        off = row * 9
        for col in range(8):
            bits = (bits << 1) | (1 if px[off + col] > px[off + col + 1] else 0)
    return f"{bits:016x}"


def _ahash_hex(img: Image.Image) -> str:
    small = img.convert("L").resize((8, 8), Image.Resampling.LANCZOS)
    px = list(small.getdata())
    avg = sum(px) / len(px)
    bits = 0
    for v in px:
        bits = (bits << 1) | (1 if v >= avg else 0)
    return f"{bits:016x}"


def _hamming_hex(a: str, b: str) -> int:
    try:
        return (int(a, 16) ^ int(b, 16)).bit_count()
    except Exception:
        return 64


def _dominant_palette(img: Image.Image, n: int = 5) -> list[str]:
    try:
        thumb = img.convert("RGB").resize((64, 64))
        pal = thumb.quantize(colors=n)
        raw = pal.getpalette() or []
        counts = sorted(pal.getcolors() or [], reverse=True)[:n]
        out = []
        for _cnt, idx in counts:
            r, g, b = raw[idx * 3 : idx * 3 + 3]
            out.append(f"#{r:02x}{g:02x}{b:02x}")
        return out
    except Exception:
        return []


def _dms_to_decimal(dms: Any, ref: str) -> float | None:
    try:
        d, m, s = [float(x) for x in dms]
        val = d + m / 60.0 + s / 3600.0
        if str(ref).upper() in ("S", "W"):
            val = -val
        return round(val, 6)
    except Exception:
        return None


def _extract_exif(img: Image.Image) -> dict[str, Any]:
    out: dict[str, Any] = {"present": False, "gps": None}
    try:
        exif = img.getexif()
        if not exif:
            return out
        tag_map = {ExifTags.TAGS.get(k, str(k)): v for k, v in exif.items()}
        for k, key in (("Make", "make"), ("Model", "model"), ("Software", "software"), ("DateTime", "timestamp"), ("DateTimeOriginal", "timestamp_original")):
            if tag_map.get(k):
                out[key] = str(tag_map[k]).strip()
                out["present"] = True
        gps_ifd = None
        if hasattr(exif, "get_ifd"):
            try:
                gps_ifd = exif.get_ifd(0x8825)
            except Exception:
                gps_ifd = None
        if gps_ifd:
            gps_tags = {ExifTags.GPSTAGS.get(k, str(k)): v for k, v in gps_ifd.items()}
            lat = _dms_to_decimal(gps_tags.get("GPSLatitude"), gps_tags.get("GPSLatitudeRef", "N"))
            lon = _dms_to_decimal(gps_tags.get("GPSLongitude"), gps_tags.get("GPSLongitudeRef", "E"))
            if lat is not None and lon is not None:
                out["gps"] = {"lat": lat, "lon": lon}
                out["present"] = True
    except Exception:
        return out
    return out


def _try_ocr(img: Image.Image) -> dict[str, Any]:
    try:
        import pytesseract  # type: ignore

        text = pytesseract.image_to_string(img).strip()
        return {"available": True, "text": text[:1000]}
    except Exception:
        return {"available": False, "text": "", "reason": "pytesseract/Tesseract not installed locally."}


def _keyword_matches(query: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    if not query.strip():
        return hits
    try:
        r = requests.get(
            "https://commons.wikimedia.org/w/api.php",
            params={"action": "query", "list": "search", "srnamespace": 6, "srsearch": query, "srlimit": 6, "format": "json"},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        if r.ok:
            for s in ((r.json().get("query") or {}).get("search") or [])[:6]:
                raw_t = s.get("title") or ""
                hits.append({
                    "source": "wikimedia_commons",
                    "title": raw_t.removeprefix("File:"),
                    "subtitle": "Public Wikimedia Commons media match",
                    "url": f"https://commons.wikimedia.org/wiki/{raw_t.replace(' ', '_')}",
                })
    except Exception:
        pass
    try:
        r = requests.get(
            "https://en.wikipedia.org/w/api.php",
            params={"action": "query", "list": "search", "srsearch": query, "srlimit": 5, "format": "json"},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        if r.ok:
            for s in ((r.json().get("query") or {}).get("search") or [])[:5]:
                t = s.get("title") or ""
                snip = re.sub(r"<[^>]+>", "", str(s.get("snippet") or ""))
                hits.append({
                    "source": "wikipedia",
                    "title": t,
                    "subtitle": snip[:160],
                    "url": f"https://en.wikipedia.org/wiki/{t.replace(' ', '_')}",
                })
    except Exception:
        pass
    return hits


def _geo_matches(lat: float, lon: float) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    try:
        r = requests.get(
            "https://nominatim.openstreetmap.org/reverse",
            params={"lat": lat, "lon": lon, "format": "jsonv2"},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        if r.ok and r.json().get("display_name"):
            hits.append({
                "source": "openstreetmap",
                "title": r.json()["display_name"],
                "subtitle": f"EXIF GPS {lat}, {lon}",
                "url": f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=16/{lat}/{lon}",
            })
    except Exception:
        pass
    try:
        r = requests.get(
            "https://en.wikipedia.org/w/api.php",
            params={"action": "query", "list": "geosearch", "gscoord": f"{lat}|{lon}", "gsradius": 1500, "gslimit": 6, "format": "json"},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        if r.ok:
            for g in ((r.json().get("query") or {}).get("geosearch") or [])[:6]:
                t = g.get("title") or ""
                hits.append({
                    "source": "wikipedia_geo",
                    "title": t,
                    "subtitle": f"Nearby landmark (~{g.get('dist', '?')} m from EXIF GPS)",
                    "url": f"https://en.wikipedia.org/wiki/{t.replace(' ', '_')}",
                })
    except Exception:
        pass
    try:
        r = requests.get(
            "https://commons.wikimedia.org/w/api.php",
            params={"action": "query", "generator": "geosearch", "ggsnamespace": 6, "ggscoord": f"{lat}|{lon}", "ggsradius": 1000, "ggslimit": 6, "format": "json"},
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
        )
        if r.ok:
            for pg in (((r.json().get("query") or {}).get("pages")) or {}).values():
                raw_t = pg.get("title") or ""
                hits.append({
                    "source": "wikimedia_geo",
                    "title": raw_t.removeprefix("File:"),
                    "subtitle": "Nearby public photo on Wikimedia Commons",
                    "url": f"https://commons.wikimedia.org/wiki/{raw_t.replace(' ', '_')}",
                })
    except Exception:
        pass
    return hits


def _reverse_search_engines(filename: str, gps: dict[str, float] | None, clue: str) -> list[dict[str, str]]:
    clean_q = clue.strip() or Path(filename).stem.replace("_", " ").replace("-", " ")
    enc = quote_plus(clean_q)
    links = [
        {"label": "Google Lens (Upload Image)", "mode": "manual_upload", "url": "https://lens.google.com/"},
        {"label": "Yandex Images (Visual Match)", "mode": "manual_upload", "url": "https://yandex.com/images/"},
        {"label": "Bing Visual Search", "mode": "manual_upload", "url": "https://www.bing.com/visualsearch"},
        {"label": "TinEye (Exact Copy Finder)", "mode": "manual_upload", "url": "https://tineye.com/"},
        {"label": "Baidu Images", "mode": "manual_upload", "url": "https://graph.baidu.com/pcpage/index?tpl_from=pc"},
        {"label": "SauceNAO (Artwork / Media)", "mode": "manual_upload", "url": "https://saucenao.com/"},
        {"label": "Wikimedia Commons Search", "mode": "keyword", "url": f"https://commons.wikimedia.org/w/index.php?search={enc}"},
        {"label": "Google Images Keyword", "mode": "keyword", "url": f"https://www.google.com/search?tbm=isch&q={enc}"},
    ]
    if gps:
        lat, lon = gps["lat"], gps["lon"]
        links.insert(0, {"label": "OpenStreetMap EXIF Pin", "mode": "gps", "url": f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=16/{lat}/{lon}"})
        links.insert(1, {"label": "Google Maps EXIF Pin", "mode": "gps", "url": f"https://www.google.com/maps?q={lat},{lon}"})
    return links


def inspect_image_bytes(
    filename: str,
    raw: bytes,
    *,
    keyword_clue: str = "",
    allow_public_lookup: bool = True,
    save_to_index: bool = True,
    target_individual: bool = False,
) -> dict[str, Any]:
    if target_individual:
        raise ValueError("Refused: Quesitor does not target specific private individuals or run facial recognition.")
    if not raw:
        raise ValueError("Uploaded image is empty.")
    if len(raw) > 25 * 1024 * 1024:
        raise ValueError("Image exceeds 25 MB limit.")

    img = Image.open(io.BytesIO(raw))
    img.load()
    sha256 = hashlib.sha256(raw).hexdigest()
    md5 = hashlib.md5(raw).hexdigest()  # noqa: S324 — integrity fingerprint only, not password hashing
    dhash = _dhash_hex(img)
    ahash = _ahash_hex(img)
    exif = _extract_exif(img)
    ocr = _try_ocr(img)
    palette = _dominant_palette(img)

    # Check local perceptual-hash index for exact/near duplicate images
    idx = _load_index()
    local_matches = []
    for entry in idx:
        dist = _hamming_hex(dhash, str(entry.get("dhash") or ""))
        if entry.get("sha256") == sha256 or dist <= 10:
            local_matches.append({
                "filename": entry.get("filename"),
                "match_type": "exact_sha256" if entry.get("sha256") == sha256 else "near_perceptual_dhash",
                "hamming_distance": dist,
                "indexed_at": entry.get("indexed_at"),
            })

    now_iso = datetime.now(timezone.utc).isoformat()
    if save_to_index and not any(e.get("sha256") == sha256 for e in idx):
        idx.append({"filename": filename, "sha256": sha256, "dhash": dhash, "ahash": ahash, "size": f"{img.width}x{img.height}", "indexed_at": now_iso})
        _save_index(idx)

    # Public non-biometric world lookup (no image bytes leave localhost!)
    world_matches: list[dict[str, Any]] = []
    search_term = keyword_clue.strip()
    if not search_term and ocr.get("text"):
        search_term = " ".join(ocr["text"].split()[:6])
    if allow_public_lookup:
        if exif.get("gps"):
            world_matches.extend(_geo_matches(exif["gps"]["lat"], exif["gps"]["lon"]))
        if search_term:
            world_matches.extend(_keyword_matches(search_term))

    return {
        "filename": filename,
        "format": img.format or "unknown",
        "mode": img.mode,
        "width": img.width,
        "height": img.height,
        "byte_size": len(raw),
        "hashes": {"sha256": sha256, "md5": md5, "dhash": dhash, "ahash": ahash},
        "palette": palette,
        "exif": exif,
        "ocr": ocr,
        "keyword_used": search_term,
        "local_matches": local_matches,
        "world_matches": world_matches,
        "reverse_search_engines": _reverse_search_engines(filename, exif.get("gps"), search_term),
        "privacy_note": "Image bytes stayed strictly on localhost. External reverse-search links open manually in your browser only when you choose to upload.",
        "analyzed_at": now_iso,
    }


def list_image_index() -> dict[str, Any]:
    items = _load_index()
    return {"count": len(items), "items": list(reversed(items))}


def clear_image_index() -> dict[str, Any]:
    p = _index_path()
    n = len(_load_index())
    if p.exists():
        p.unlink()
    return {"cleared": n}

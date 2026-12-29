"""Speech transcription (optional local Whisper) & heuristic place/currency/slang clues."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

# Known heuristic currency & regional clue lexicons
_CURRENCIES: list[tuple[str, re.Pattern[str], str]] = [
    ("EUR", re.compile(r"(€|\beur\b|\beuros?\b)", re.I), "Eurozone / Europe"),
    ("GBP", re.compile(r"(£|\bgbp\b|\bpounds?\b|\bquid\b)", re.I), "United Kingdom"),
    ("USD", re.compile(r"(\$\s?\d|\busd\b|\bdollars?\b|\bbucks\b)", re.I), "United States / USD region"),
    ("LKR", re.compile(r"(\blkr\b|\brs\.?\s?\d|\brupees?\b)", re.I), "Sri Lanka / South Asia"),
    ("JPY", re.compile(r"(¥|\bjpy\b|\byen\b)", re.I), "Japan"),
    ("INR", re.compile(r"(₹|\binr\b)", re.I), "India"),
]

_REGIONAL_SLANG: dict[str, tuple[list[str], str]] = {
    "uk": (["mate", "innit", "bloody", "cheers", "quid", "lorry", "queueing", "bloke"], "United Kingdom"),
    "australia": (["arvo", "brekkie", "servo", "crikey", "g'day", "strewth"], "Australia"),
    "sri_lanka": (["machan", "mchn", "aiyo", "ane", "lanka", "colombo", "kandy", "kottu", "tuk-tuk"], "Sri Lanka"),
    "us": (["y'all", "sidewalk", "freeway", "apartment", "bucks", "dollars"], "United States"),
    "italy": (["ciao", "grazie", "espresso", "vergnano", "roma", "milano", "firenze", "piazza", "via "], "Italy"),
    "france": (["bonjour", "merci", "rue ", "boulangerie", "metro", "arrondissement"], "France"),
}

_KNOWN_PLACES: dict[str, tuple[float, float, str]] = {
    "colombo": (6.9271, 79.8612, "Colombo, Sri Lanka"),
    "kandy": (7.2906, 80.6337, "Kandy, Sri Lanka"),
    "galle": (6.0535, 80.2210, "Galle, Sri Lanka"),
    "kegalle": (7.2513, 80.3464, "Kegalle, Sri Lanka"),
    "london": (51.5072, -0.1276, "London, United Kingdom"),
    "paris": (48.8566, 2.3522, "Paris, France"),
    "rome": (41.9028, 12.4964, "Rome, Italy"),
    "roma": (41.9028, 12.4964, "Rome, Italy"),
    "florence": (43.7696, 11.2558, "Florence, Italy"),
    "firenze": (43.7696, 11.2558, "Florence, Italy"),
    "milan": (45.4642, 9.1900, "Milan, Italy"),
    "vergnano": (45.0677, 7.6825, "Turin / Italy (Cafe Vergnano brand)"),
    "tokyo": (35.6762, 139.6503, "Tokyo, Japan"),
    "new york": (40.7128, -74.0060, "New York, USA"),
    "san francisco": (37.7749, -122.4194, "San Francisco, USA"),
    "singapore": (1.3521, 103.8198, "Singapore"),
    "sydney": (-33.8688, 151.2093, "Sydney, Australia"),
}


def extract_text_clues(text: str) -> dict[str, Any]:
    """Extract currencies, regional slang, and known place gazetteer matches from OCR/transcript text."""
    clean = (text or "").strip()
    if not clean:
        return {"places": [], "currencies": [], "regional_slang": []}
    lower = clean.lower()

    currencies = [
        {"code": code, "region_hint": hint}
        for code, pat, hint in _CURRENCIES
        if pat.search(clean)
    ]
    slang = []
    for key, (terms, region) in _REGIONAL_SLANG.items():
        matched = [t.strip() for t in terms if t in lower]
        if matched:
            slang.append({"dialect": key, "region_hint": region, "terms": matched})

    places = []
    for token, (lat, lon, label) in _KNOWN_PLACES.items():
        if token in lower:
            places.append({"match": token, "label": label, "lat": lat, "lon": lon})

    return {"places": places, "currencies": currencies, "regional_slang": slang}


def extract(audio_path: Path | None, cfg: dict[str, Any], extra_text: str = "") -> dict[str, Any]:
    model_name = str((cfg.get("speech") or {}).get("model", "base"))
    if not audio_path or not audio_path.exists():
        return {
            "available": False,
            "engine": None,
            "language": None,
            "transcript": "",
            "text_clues": extract_text_clues(extra_text),
            "reason": "No audio provided.",
        }

    try:
        import whisper  # type: ignore
    except ImportError:
        return {
            "available": False,
            "engine": None,
            "language": None,
            "transcript": "",
            "text_clues": extract_text_clues(extra_text),
            "reason": "openai-whisper is not installed (install optional extra .[speech]).",
        }

    try:
        model = whisper.load_model(model_name)
        result = model.transcribe(str(audio_path))
        transcript = str(result.get("text") or "").strip()
        lang = result.get("language")
        clues = extract_text_clues(f"{transcript} {extra_text}")
        return {
            "available": True,
            "engine": f"whisper:{model_name}",
            "language": lang,
            "transcript": transcript,
            "text_clues": clues,
        }
    except Exception as exc:
        return {
            "available": False,
            "engine": f"whisper:{model_name}",
            "language": None,
            "transcript": "",
            "text_clues": extract_text_clues(extra_text),
            "reason": str(exc),
        }

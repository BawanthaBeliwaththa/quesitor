"""OCR text and bounding-box extractor using pytesseract (graceful fallback if unavailable)."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any


def extract(image_path: Path | None) -> dict[str, Any]:
    if not image_path or not image_path.exists():
        return {"available": False, "engine": None, "text": "", "boxes": [], "reason": "No image provided."}

    try:
        import pytesseract  # type: ignore
        from PIL import Image
    except ImportError:
        return {
            "available": False,
            "engine": None,
            "text": "",
            "boxes": [],
            "reason": "pytesseract is not installed (install with optional extra .[ocr]).",
        }

    if not shutil.which("tesseract"):
        return {
            "available": False,
            "engine": "pytesseract",
            "text": "",
            "boxes": [],
            "reason": "tesseract binary not found on PATH.",
        }

    try:
        with Image.open(image_path) as im:
            data = pytesseract.image_to_data(im, output_type=pytesseract.Output.DICT)
        words: list[str] = []
        boxes: list[dict[str, Any]] = []
        n = len(data.get("text", []))
        for i in range(n):
            txt = (data["text"][i] or "").strip()
            try:
                conf = float(data["conf"][i])
            except Exception:
                conf = -1.0
            if not txt or conf < 20:
                continue
            words.append(txt)
            boxes.append(
                {
                    "text": txt,
                    "confidence": round(conf, 1),
                    "left": int(data["left"][i]),
                    "top": int(data["top"][i]),
                    "width": int(data["width"][i]),
                    "height": int(data["height"][i]),
                }
            )
        return {
            "available": True,
            "engine": "pytesseract",
            "text": " ".join(words),
            "boxes": boxes,
            "word_count": len(words),
        }
    except Exception as exc:
        return {"available": False, "engine": "pytesseract", "text": "", "boxes": [], "reason": str(exc)}

"""FastAPI entry point for the local-first OSINT Media Analysis Workbench."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.config import get_data_dir, load_config
from app.database import init_db
from app.research.db import init_research_db
from app.routers import reports, research, sessions

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
_jinja = Environment(
    loader=FileSystemLoader(str(TEMPLATES_DIR)),
    autoescape=select_autoescape(["html", "xml"]),
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    cfg = load_config()
    data_dir = get_data_dir(cfg)
    init_db(data_dir)
    init_research_db(data_dir)
    yield


app = FastAPI(
    title="OSINT Workbench (Local-First)",
    version="0.1.0",
    description=(
        "Educational & research tool for journalists, OSINT investigators, and CTF geolocation "
        "challenge players. Analyzes user-possessed media strictly on localhost."
    ),
    lifespan=lifespan,
)

app.include_router(sessions.router)
app.include_router(reports.router)
app.include_router(research.router)


@app.get("/health", tags=["system"])
def health() -> dict:
    cfg = load_config()
    return {
        "status": "ok",
        "network_enabled": bool(cfg.get("network", {}).get("enabled", False)),
        "reverse_search_enabled": bool(cfg.get("reverse_search", {}).get("enabled", False)),
        "allow_remote_urls": bool(cfg.get("server", {}).get("allow_remote_urls", False)),
    }


@app.get("/api/system/capabilities", tags=["system"], summary="Inspect installed local OSINT binaries & ML packages")
def capabilities() -> dict:
    import shutil

    def _has_mod(name: str) -> bool:
        try:
            __import__(name)
            return True
        except Exception:
            return False

    cfg = load_config()
    return {
        "binaries": {
            "ffmpeg": shutil.which("ffmpeg") is not None,
            "ffprobe": shutil.which("ffprobe") is not None,
            "exiftool": shutil.which("exiftool") is not None,
            "tesseract": shutil.which("tesseract") is not None,
        },
        "packages": {
            "pillow": _has_mod("PIL"),
            "numpy": _has_mod("numpy"),
            "scipy": _has_mod("scipy"),
            "matplotlib": _has_mod("matplotlib"),
            "pytesseract": _has_mod("pytesseract"),
            "torch": _has_mod("torch"),
            "transformers": _has_mod("transformers"),
            "geoclip": _has_mod("geoclip"),
            "whisper": _has_mod("whisper"),
            "birdnetlib": _has_mod("birdnetlib"),
        },
        "config": {
            "network_enabled": bool(cfg.get("network", {}).get("enabled", False)),
            "reverse_search_enabled": bool(cfg.get("reverse_search", {}).get("enabled", False)),
            "allow_remote_urls": bool(cfg.get("server", {}).get("allow_remote_urls", False)),
            "adsb_lookup_enabled": bool(cfg.get("adsb", {}).get("lookup_enabled", False)),
            "gbif_lookup_enabled": bool(cfg.get("bioacoustics", {}).get("gbif_lookup_enabled", False)),
        },
    }


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def console_index() -> HTMLResponse:
    cfg = load_config()
    tpl = _jinja.get_template("index.html")
    return HTMLResponse(tpl.render(config=cfg))

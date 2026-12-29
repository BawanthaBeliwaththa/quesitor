"""Self-contained HTML report generation endpoint."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse
from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.config import get_data_dir
from app.database import get_session_record
from app.media import image_to_thumbnail_b64

router = APIRouter(prefix="/api", tags=["reports"])

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
_jinja = Environment(
    loader=FileSystemLoader(str(TEMPLATES_DIR)),
    autoescape=select_autoescape(["html", "xml"]),
)


def render_report_html(session: dict) -> str:
    """Render a self-contained HTML report with embedded base64 thumbnails & spectrogram."""
    thumbs: list[dict[str, str]] = []
    media_path = Path(session["media_path"])
    if session.get("kind") == "image" and media_path.exists():
        b64 = image_to_thumbnail_b64(media_path)
        if b64:
            thumbs.append({"label": media_path.name, "b64": b64})
    for fp in (session.get("frames") or [])[:8]:
        p = Path(fp)
        if p.exists():
            b64 = image_to_thumbnail_b64(p, max_size=(360, 240))
            if b64:
                thumbs.append({"label": p.name, "b64": b64})

    tpl = _jinja.get_template("report.html")
    return tpl.render(session=session, thumbnails=thumbs)


@router.get("/session/{session_id}/report", response_class=HTMLResponse, summary="Download self-contained HTML report")
def get_session_report(session_id: str) -> HTMLResponse:
    rec = get_session_record(session_id, data_dir=get_data_dir())
    if not rec:
        raise HTTPException(status_code=404, detail="Session not found.")
    html = render_report_html(rec)
    return HTMLResponse(
        content=html,
        headers={"Content-Disposition": f'inline; filename="osint_report_{session_id}.html"'},
    )

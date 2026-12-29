"""Headless CLI: `osint-cli scan <file>` -> ./out/{filename}/{results.json,summary.md,map.html}."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from app.config import load_config
from app.guardrails import GuardrailViolation, enforce_no_individual_targeting
from app.pipeline import run_pipeline


def _build_map_html(title: str, candidates: list[dict]) -> str:
    data_json = json.dumps(candidates)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>OSINT Map — {title}</title>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">
<style>html,body,#map{{height:100%;margin:0;padding:0;background:#0f172a}}</style>
</head>
<body>
<div id="map"></div>
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<script>
const cands = {data_json};
const map = L.map('map').setView(cands.length ? [cands[0].lat, cands[0].lon] : [20, 0], cands.length ? 8 : 2);
L.tileLayer('https://{{s}}.tile.openstreetmap.org/{{z}}/{{x}}/{{y}}.png', {{maxZoom:19}}).addTo(map);
const bounds = [];
for (const c of cands) {{
  L.circleMarker([c.lat, c.lon], {{radius: 8 + c.confidence * 18, color:'#38bdf8', fillColor:'#6366f1', fillOpacity:0.55}})
    .bindPopup(`<strong>#${{c.rank}} ${{c.label}}</strong><br>Conf: ${{(c.confidence*100).toFixed(0)}}%<br>${{(c.evidence||[]).join('<br>')}}`)
    .addTo(map);
  bounds.push([c.lat, c.lon]);
}}
if (bounds.length > 1) map.fitBounds(bounds, {{padding:[32,32]}});
</script>
</body>
</html>
"""


def _build_summary_md(filename: str, result: dict) -> str:
    lines = [
        f"# OSINT Workbench Summary — `{filename}`",
        "",
        f"- **Media Kind**: `{result['kind']}`",
        f"- **Extracted Frames**: {len(result['frames'])}",
        f"- **ENF Grid**: `{result['extractors']['enf'].get('grid', 'unknown')}` (conf={result['extractors']['enf'].get('confidence', 0.0)})",
        f"- **Reverse Search**: `{'enabled' if result['extractors']['reverse_search'].get('enabled') else 'disabled'}`",
        "",
        "## Ranked Candidate Locations",
        "",
    ]
    cands = result.get("candidates") or []
    if not cands:
        lines.append("_No coordinate candidates identified._")
    else:
        for c in cands:
            lines.append(f"### #{c['rank']} {c['label']} (`{c['lat']:.4f}, {c['lon']:.4f}`, confidence `{c['confidence']:.2f}`)")
            for ev in c.get("evidence") or []:
                lines.append(f"- {ev}")
            lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="osint-cli", description="Local-first OSINT media analysis CLI.")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Analyze a local image, video, or audio file.")
    scan.add_argument("file", help="Path to local media file you already possess.")
    scan.add_argument("--out", default="./out", help="Base output directory (default: ./out).")
    scan.add_argument("--target-individual", default=None, help="Guardrail test flag (refused by policy).")

    args = parser.parse_args(argv)
    if args.command == "scan":
        try:
            enforce_no_individual_targeting(args.target_individual)
        except GuardrailViolation as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

        media_path = Path(args.file).expanduser().resolve()
        if not media_path.exists():
            print(f"ERROR: File not found: {media_path}", file=sys.stderr)
            return 1

        cfg = load_config()
        out_dir = Path(args.out).resolve() / media_path.stem
        out_dir.mkdir(parents=True, exist_ok=True)
        work_dir = out_dir / "_work"
        work_dir.mkdir(parents=True, exist_ok=True)

        result = run_pipeline(media_path, work_dir, cfg)
        serializable = {k: v for k, v in result.items() if k != "spectrogram_b64"}
        (out_dir / "results.json").write_text(json.dumps(serializable, indent=2), encoding="utf-8")
        (out_dir / "summary.md").write_text(_build_summary_md(media_path.name, result), encoding="utf-8")
        (out_dir / "map.html").write_text(_build_map_html(media_path.name, result.get("candidates", [])), encoding="utf-8")
        print(f"Done. Wrote results.json, summary.md, map.html to {out_dir}")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

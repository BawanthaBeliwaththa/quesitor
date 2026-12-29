# OSINT Workbench (Local-First Media Analysis)

## Purpose
This is an educational and research tool for journalists, OSINT investigators, and CTF geolocation challenge players. It analyzes media the user already possesses (images, video, audio) and surfaces geolocation clues with plain-language evidence. It runs entirely on localhost. Nothing is uploaded to third parties unless the user explicitly enables it in `config.yaml`.

## Out of Scope
Do **not** implement or use anything in this project to track individuals without consent. This tool is strictly for verifying the provenance of media and for CTF / OSINT training only.

## Guardrails (Enforced in Code)
- **No targeting of specific named/identifiable private individuals**: requests carrying a `target_individual` flag (API multipart/JSON or CLI `--target-individual`) are refused and logged as a warning.
- **No scraping of private or social media accounts.**
- **Reverse image search disabled by default**: `reverse_search.enabled: false` prevents uploading user media to Yandex/Baidu.
- **All state stays under `./data/`**: session paths and filenames are validated to prevent directory traversal.
- **Master offline switch**: `network.enabled: false` disables all outbound HTTP calls (remote URL ingest, reverse search, ADS-B lookups, GBIF species lookups, and online model downloads).
- **SSRF protection**: even when `allow_remote_urls: true`, loopback and private/internal IP ranges are blocked.

## How to Disable All Network Calls (Default)
In `config.yaml`, keep:
```yaml
server:
  allow_remote_urls: false
network:
  enabled: false
reverse_search:
  enabled: false
adsb:
  lookup_enabled: false
bioacoustics:
  gbif_lookup_enabled: false
```
Verify offline state via `GET http://127.0.0.1:8787/health` (`"network_enabled": false`).

## Quick Start

### Option A — Docker Compose (`http://localhost:8787`)
```bash
docker compose up --build
```
Open http://localhost:8787

### Option B — Local with `uv` (Python 3.12+)
```bash
uv venv
uv pip install -e ".[ocr,dev]"
# Optional extras: .[ml] (GeoCLIP/CLIP), .[speech] (Whisper), .[bio] (birdnetlib)
uv run uvicorn app.main:app --host 127.0.0.1 --port 8787
```

### Headless CLI
```bash
osint-cli scan path/to/photo.jpg
# Writes ./out/photo/results.json, summary.md, and map.html
```

## Notes on Grid Frequency (ENF)
- **50 Hz**: Europe (including Italy, UK, France, Germany), South Asia (Sri Lanka, India), Australia, most of Africa.
- **60 Hz**: North America, parts of Japan, Brazil, Saudi Arabia, South Korea.

Place local reference CSV logs (`timestamp,freq_hz`) under `data/enf_logs/` for offline ENF timestamp correlation.

## Multi-Source Public Research Hub
The workbench now includes **15 legal, open-API research adapters** under `app/research/` (no API keys required, zero private-account scraping, zero breach/doxxing databases):
- **Local / Offline**: `query_builder` (copyable open-source search & dork links), `local_hash` (MD5/SHA-1/SHA-256 digest identification)
- **Domain & Infrastructure (opt-in network, SSRF-guarded)**: `dns` (Cloudflare DoH), `rdap`, `ip_rdap`, `tls_cert`, `http_headers`, `crtsh` (CT logs & subdomains)
- **Archive & Verification (opt-in network)**: `wayback` (Internet Archive CDX snapshots)
- **Knowledge, Maps, Code, Academic & News (opt-in network)**: `wikipedia`, `nominatim` (OSM geocoding plotted on Leaflet map), `github`, `openalex`, `arxiv`, `gdelt`

Research runs remain offline by default (`allow_network: false`); enable the per-query checkbox in the UI or `network.enabled: true` in `config.yaml` only when you want live public-API lookups. All runs persist under `./data/` with one-click Markdown brief export.

## Running Tests
```bash
pytest -v
```

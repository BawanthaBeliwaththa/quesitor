# Changelog

All notable changes to **Quesitor** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-29

### Added
- **Unified Multi-Process Suite (`gateway.py` + `run_suite.py`)**: Serves Core API (`:8001`), OSINT Workbench (`:8787`), and Browser Privacy Auditor (`:8080`) behind a single localhost gateway (`http://127.0.0.1:8000/`) with non-buffering SSE streaming and `/suite/health`.
- **Universal Public Discovery (`59` providers, `51` keyless)**:
  - **Precision Accuracy Engine v2**: exact-phrase-first RSS querying, multi-signal weighted scoring (exact phrase, token recall, handle/org/location disambiguation), canonical URL + fuzzy title deduplication, ISO UTC date sorting, low-relevance noise hiding, and cross-source corroboration tags.
  - **All-industry coverage**: Wikipedia, Wikidata, DuckDuckGo, Google/Bing News RSS, Archive.org, Wikimedia Commons, LinkedIn/LinkedIn `/in`/Facebook/Instagram/TikTok/YouTube/X/Medium/Substack/Quora public RSS, IMDb, Goodreads, Spotify, Behance, Pinterest, SoundCloud, Flickr, Vimeo, ESPN, Forbes, BBC, Reuters, Crunchbase, Eventbrite, ResearchGate, TVMaze, MusicBrainz, Apple iTunes, Open Library Authors, PubMed, ClinicalTrials.gov, Federal Register, SEC EDGAR, GLEIF, ROR, GitHub, GitLab, Stack Overflow, Hacker News, Bluesky, Keybase, OpenAlex, and ORCID.
  - **Optional connectors**: SearXNG (`docker-compose.searxng.yml`), Gemini Search Grounding, Brave Search API, Google Custom Search, and TheSportsDB.
  - **Privacy & exports**: SHA-256 hashed phone audit logging, explicit consent gate for phone searches, duplicate clusters, and JSON/CSV dossier export.
- **Image Intelligence & Reverse-Search Hub (`/api/v1/images`)**: Local-first SHA-256, MD5, perceptual `dHash`/`aHash`, dominant palette, EXIF/GPS extraction, optional OCR, local duplicate matching (`Hamming <= 10`), keyless Wikimedia/Wikipedia/OSM geosearch, and manual visual reverse-search launchers (Google Lens, Yandex, Bing Visual, TinEye, Baidu, SauceNAO).
- **Defensive Security Audit Kit (`/api/v1/mobile`)**: Scope-gated read-only ADB device inspection, pure-Python Android APK & iOS IPA static analysis mapped to **OWASP MASVS v2.0 / MASTG**, passive **Web/TLS posture auditor** (Grade `A+` to `F`, SSRF-guarded, `certifi`-backed), **config/source secret & hygiene scanner** (auto-redacts matched secrets), optional MobSF client, interactive MASVS checklist, and HTML/JSON reports.
- **OSINT Workbench (`/osint/`, `77` providers, `71` keyless)**: Auto-classifier, parallel DoH DNS, RDAP, TLS, HTTP headers, `crt.sh`, Wayback, Common Crawl, **150+** categorized search/dork links, Chrome/Firefox Incognito pack launcher, **AI Search Synthesis** cascade (`Gemini → Ollama → OpenAI → local_extractive`), batch scans, case notes/tags, and local media forensics (EXIF, ENF 50/60 Hz, Doppler, spectrograms).
- **Authorized Social Analytics & Browser Privacy Auditor**: Optional Meta Graph API v27.0 connector, CSV/JSON imports, multilingual EN/SI/TA/Singlish comment NLP & SLA reporting, optional hierarchical RBAC (`viewer < analyst < admin`), and stateless consent-first Browser Privacy Auditor.
- **Packaging & Release Automation**: `pyproject.toml` (`quesitor` / `quesitor-suite` entry points), `Dockerfile`, GitHub Actions CI & tag-triggered Release/GHCR package workflow, MIT `LICENSE`, `CONTRIBUTING.md`, and `SECURITY.md`.

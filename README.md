# Quesitor

**Quesitor** *(Latin: "inquirer / seeker / investigator")* is an open-source, localhost-first **Public OSINT Discovery, Media Provenance, Social Analytics, and Defensive Security Audit Suite**.

Everything runs unified on **http://127.0.0.1:8000/** with zero Node build step, automatic API orchestration, TTL caching, and honest readiness reporting across every provider.

---

## Core Modules

1. **All-in-One Command Overview** — Universal search bar, drag-and-drop image lookup, live KPI metrics, module launcher cards, sentiment & issue analytics, SLA health, and live SSE event stream.
2. **Universal Public Discovery (`59` providers, `51` keyless)** — Searches tech and non-tech public figures, companies, doctors, athletes, authors, artists, musicians, and legal/gov records in parallel:
   - **Knowledge & Web:** Wikipedia, Wikidata, DuckDuckGo Instant Answer, Google News RSS, Bing News RSS, Internet Archive, Wikimedia Commons
   - **Social & Media Public Indexes (exact-phrase-first RSS):** LinkedIn, LinkedIn `/in` Profiles, Facebook, Instagram, TikTok, YouTube, X, Medium, Substack, Quora, IMDb, Goodreads, Spotify, Behance, Pinterest, SoundCloud, Flickr, Vimeo, ESPN, Forbes, BBC, Reuters, Crunchbase, Eventbrite, ResearchGate
   - **Arts, Books, Sports, Medical & Legal:** TVMaze, MusicBrainz, Apple iTunes Catalog, Open Library Authors, PubMed, ClinicalTrials.gov, Federal Register, SEC EDGAR, GLEIF LEI, ROR Organizations
   - **Developer & Science:** GitHub, GitLab, Stack Overflow, Hacker News, Bluesky, Keybase, OpenAlex, ORCID
   - **Optional API/Service Connectors:** Self-hosted **SearXNG** (`docker-compose.searxng.yml`), **Gemini Search Grounding** (`GEMINI_API_KEY`), **Brave Search API** (`BRAVE_SEARCH_API_KEY`), **Google Custom Search** (`GOOGLE_CSE_API_KEY` + `GOOGLE_CSE_CX`), **TheSportsDB** (`THESPORTSDB_API_KEY`)
   - **Precision Accuracy Engine:** Exact-phrase-first querying, multi-signal match scoring (exact phrase, token recall, handle/org/location corroboration), canonical URL & fuzzy title deduplication, ISO date sorting, low-relevance noise hiding, SHA-256 hashed phone audit logging, and JSON/CSV dossier exports.
3. **Image Intelligence & Reverse-Search Hub (`/api/v1/images`)** — Local-first image provenance:
   - Computes SHA-256, MD5, perceptual **dHash / aHash**, dominant color palette, EXIF metadata, GPS coordinates, and optional OCR locally — **no private images are auto-uploaded to third parties**.
   - Checks a local perceptual-hash duplicate index (`data/image_index.json`).
   - Queries keyless **OpenStreetMap Nominatim**, **Wikipedia Geosearch**, and **Wikimedia Commons** (when GPS or keyword clue is present) to find real nearby landmarks and public matching media inline.
   - Provides explicit one-click browser launchers for Google Lens, Yandex Images, Bing Visual Search, TinEye, Baidu Images, and SauceNAO.
4. **OSINT Workbench (`/osint/`, `77` providers, `71` keyless)** — Multi-source domain/URL/IP/hash/topic research (DNS DoH, RDAP, TLS cert, HTTP headers, crt.sh, Wayback, Common Crawl, CrossRef, arXiv, Europe PMC, Zenodo, npm, Hugging Face, etc.), AI Search Synthesis (`Gemini → Ollama → OpenAI → local_extractive`), plus local media analysis (EXIF, ENF 50/60 Hz mains hum, Doppler sweep, spectrograms, HTML reports).
5. **Defensive Security Audit Kit (`/api/v1/mobile`)** — Strictly authorized, passive assessment tools with **scope confirmation** and HTML/JSON reporting:
   - Connected Android device inspection (read-only ADB)
   - Static Android APK & iOS IPA analysis mapped to **OWASP MASVS v2.0 / MASTG**
   - Passive **Web / TLS Posture Auditor** (read-only GET, SSRF-guarded, Grade A+ to F)
   - Local **Config / Source Secret & Hygiene Scanner** (redacts matched secrets before storing reports)
   - Interactive OWASP MASVS v2.0 checklist
6. **Authorized LinkedIn & Meta Graph Intelligence** — Optional Meta Graph API v27.0 connector for Pages you manage, CSV imports, multilingual EN/SI/TA/Singlish comment sentiment/churn/urgency analyzer (local heuristic built in; optional Ollama/Gemini/OpenAI), and cross-platform profile linking.
7. **Browser Privacy Auditor (`/browser-demo/`)** — Stateless, consent-first, client-side educational demo showing what browser APIs expose (zero server storage, zero fallbacks).

---

## Quick Start

```bash
# 1. Create virtual environment & install dependencies
python -m venv .venv
.venv\Scripts\activate      # Windows  (or: source .venv/bin/activate)
pip install -r requirements.txt

# 2. (Optional) Copy environment template and configure any optional keys
copy .env.example .env

# 3. Start the unified Quesitor suite on http://127.0.0.1:8000/
python run_suite.py
```

On Windows, you can also double-click **`start_all.bat`**.

### Optional Local Metasearch (SearXNG)
With Docker Desktop running:
```bash
docker compose -f docker-compose.searxng.yml up -d
```
Then set `SEARXNG_URL=http://127.0.0.1:8888` in `.env` (or **Settings → Live Connector Setup**).

### Optional PostgreSQL
```bash
docker compose -f docker-compose.postgres.yml up -d
```
Set `DATABASE_URL` in `.env`.

---

## Running Tests

```bash
pytest -q tests/
pytest -q osint-workbench/tests/
pytest -q browser-recon-demo/tests/
```

---

## Architecture

| Service | Local Port | Gateway Path | Purpose |
| :--- | :---: | :---: | :--- |
| **Quesitor Gateway** | `8000` | `/` | Unified dashboard proxy & health |
| **Quesitor Core API** | `8001` | `/api/v1/*` | Discovery, Image Intel, Security Audits, LinkedIn/Meta |
| **OSINT Workbench** | `8787` | `/osint/` | 77-provider research, AI synthesis, media forensics |
| **Browser Privacy Auditor** | `8080` | `/browser-demo/` | Stateless, consent-first privacy transparency demo |

---

## Scope, Privacy & Ethics

**Quesitor** is strictly designed for:
- Open-source public-information research, journalism, and CTF/provenance verification
- Authorized security auditing of systems, apps, and devices you own or have written permission to assess
- Consent-based contact searches (phone numbers require explicit confirmation and are SHA-256 hashed in audit logs)

**Intentionally excluded:** offensive exploitation tools, payloads, malware, credential harvesting, unauthorized scanning/bypass, CAPTCHA bypass, private/login-gated account scraping, breach databases, data-broker enrichment, covert tracking, and facial recognition.

---

## License

Released under the [MIT License](LICENSE).

<div align="center">

```text
   ██████╗ ██╗   ██╗███████╗███████╗██╗████████╗ ██████╗ ██████╗
  ██╔═══██╗██║   ██║██╔════╝██╔════╝██║╚══██╔══╝██╔═══██╗██╔══██╗
  ██║   ██║██║   ██║█████╗  ███████╗██║   ██║   ██║   ██║██████╔╝
  ██║▄▄ ██║██║   ██║██╔══╝  ╚════██║██║   ██║   ██║   ██║██╔══██╗
  ╚██████╔╝╚██████╔╝███████╗███████║██║   ██║   ╚██████╔╝██║  ██║
   ╚══▀▀═╝  ╚═════╝ ╚══════╝╚══════╝╚═╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝
            [ INQUIRE  ·  VERIFY  ·  AUDIT ]
```

**Modular OSINT Reconnaissance, Media Provenance & Authorized Defensive Security Suite**

[![Release](https://img.shields.io/badge/Version-1.0.0-0ea5e9?style=for-the-badge)](.)
[![License](https://img.shields.io/badge/License-MIT-10b981?style=for-the-badge)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3b82f6?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Microservices-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![OWASP MASVS](https://img.shields.io/badge/OWASP-MASVS%20v2.0%20%7C%20ASVS-f59e0b?style=for-the-badge)](https://mas.owasp.org/MASVS/)
[![Tests](https://img.shields.io/badge/Pytest-40%20Passing-10b981?style=for-the-badge)](#verification)

[Architecture](#-system-architecture) · [Capabilities](#-module-specifications) · [Quick Start](#-deployment) · [API Console](#-api-examples) · [Security Model](#-security-controls--threat-model) · [Layout](#-repository-structure)

</div>

---

## Overview

**Quesitor** *(Latin: inquirer / investigator / seeker)* is a multi-process, localhost-first **security auditing and open-source intelligence (OSINT) platform**. Built with Python/FastAPI and zero Node build tooling, it isolates core services behind a single reverse-proxy gateway (`127.0.0.1:8000`) with **SSE telemetry**, **parallel Auto-API orchestration**, **TTL caching**, **optional hierarchical RBAC**, and **self-contained HTML/JSON/Markdown/PDF reporting**.

> **Design Philosophy:** *Signal over noise. Evidence over speculation. Local execution over third-party leakage.*  
> Every external connector reports live readiness (`ready` / `unconfigured` / `unavailable` / `cached`), every identity match emits transparent scoring signals without auto-merging namesakes, and every security scan requires explicit scope authorization.

---

## ⚡ Terminal Quick-Run

```text
$ python run_suite.py
[quesitor:8001]  Uvicorn running on http://127.0.0.1:8001  [OK]
[osint:8787]     Uvicorn running on http://127.0.0.1:8787  [OK]
[privacy:8080]   Uvicorn running on http://127.0.0.1:8080  [OK]
[gateway:8000]   Uvicorn running on http://127.0.0.1:8000  [OK]

$ curl -s http://127.0.0.1:8000/suite/health | jq .
{
  "gateway": "ok",
  "services": {
    "quesitor": { "ok": true, "status": 200 },
    "osint_workbench": { "ok": true, "status": 200 },
    "browser_privacy_demo": { "ok": true, "status": 200 }
  }
}
```

---

## 🏗 System Architecture

Quesitor runs **three isolated backend processes** unified behind a non-buffering HTTP/SSE gateway on port `8000`. Isolating processes guarantees that stateless privacy demos cannot touch databases, ML extractors cannot block API routes, and failures stay contained.

```mermaid
flowchart TB
    CLIENT["Operator Console / CLI / cURL<br/>http://127.0.0.1:8000"] --> GW["Gateway Reverse Proxy (:8000)<br/>SSE Pass-Through · /suite/health"]

    subgraph CORE_PROC["Core Engine (:8001) — /api/v1/*"]
        DISC["Universal Discovery<br/>59 Providers · Precision Engine v2"]
        IMG["Image Intel Hub<br/>SHA/MD5 · dHash/aHash · EXIF/GPS"]
        AUDIT["Defensive Audit Kit<br/>ADB · APK/IPA · Web/TLS · Config"]
        SOC["Authorized Social Intel<br/>Meta Graph v27.0 · LinkedIn · NLP"]
        RBAC["RBAC & Audit Middleware<br/>viewer < analyst < admin · SHA-256 Phone Hash"]
    end

    subgraph OSINT_PROC["OSINT Workbench (:8787) — /osint/*"]
        RES["Multi-Source Orchestrator<br/>77 Providers · 300s TTL Cache"]
        AI["AI Synthesis Cascade<br/>Gemini → Ollama → OpenAI → Extractive"]
        FOR["Media Forensics<br/>EXIF · ENF 50/60Hz · Doppler · Spectrogram"]
    end

    subgraph PRIV_PROC["Privacy Auditor (:8080) — /browser-demo/*"]
        DEMO["Stateless Client-Side Audit<br/>Zero Disk · Zero DB · Zero Fallbacks"]
    end

    GW --> CORE_PROC
    GW --> OSINT_PROC
    GW --> PRIV_PROC

    CORE_PROC --> DB[("SQLite (default)<br/>or PostgreSQL")]
    CORE_PROC --> IMGIDX[("data/image_index.json")]
    OSINT_PROC --> ODB[("data/osint.db")]
    CORE_PROC -. "optional" .-> SX["Local SearXNG (:8888)"]
    OSINT_PROC -. "optional" .-> SX
    AUDIT -. "optional" .-> MOBSF["MobSF REST API / ADB"]
```

---

## 🔧 Module Specifications

### 1. Defensive Security Audit Kit (`/api/v1/mobile/*`)
Strictly authorized, passive, remediation-oriented assessment tooling mapped to **OWASP MASVS v2.0**, **MASTG**, **ASVS v4.0**, and **CWE**:

| Scanner | Engine / Method | Checks Performed | Output |
| :--- | :--- | :--- | :--- |
| **Android APK Static** | Pure-Python `zipfile` + manifest/NSC/DEX regex engine | `debuggable`, `allowBackup`, `usesCleartextTraffic`, exported components, dangerous permissions, Network Security Config (cleartext + user CA trust), JAR v1 cert presence, hardcoded key patterns, HTTP URLs | Risk `0–100`, MASVS/MASTG IDs, HTML/JSON |
| **iOS IPA Static** | Pure-Python `zipfile` + `plistlib` | `NSAllowsArbitraryLoads` (ATS), `UIFileSharingEnabled`, custom URL schemes, background/always location keys, embedded secret patterns | Risk `0–100`, MASVS/MASTG IDs, HTML/JSON |
| **ADB Device Probe** | Read-only `adb devices -l` / `getprop` / `pm list packages -3` | Authorized device model, OS release, security patch level, user-installed packages | Structured JSON |
| **Web / TLS Posture** | Single read-only `GET` (`certifi` TLS socket) | Protocol version (`< TLS 1.2` alert), cert issuer & expiry countdown, HSTS, CSP, X-Frame-Options, XCTO, Referrer-Policy, Permissions-Policy, cookie flags (`Secure`/`HttpOnly`/`SameSite`), CORS wildcards, version-banner disclosure | **Grade `A+` → `F`**, ASVS/CWE mapping, HTML/JSON |
| **Config / Secret Hygiene** | In-memory parser (`.env`, `.json`, `.yaml`, `.xml`, `.toml`, `.py`, `.js`, `.zip`, ≤25 MB) | AWS `AKIA`, Google `AIza`, GitHub `ghp_`/`github_pat_`, Stripe `sk_live_`, Slack `xox*`, PEM private keys, Bearer tokens, `DEBUG=true`, `verify=False`, wildcard `ALLOWED_HOSTS`/CORS, `md5`/`sha1`/`ECB`/`DES`/`RC4`, cleartext `http://` | **Matched secrets redacted**, Risk `0–100`, HTML/JSON |
| **Optional MobSF** | REST API v1 client | Uploads/scans binaries via your self-hosted MobSF instance (`MOBSF_URL`, `MOBSF_API_KEY`) | Raw + status JSON |

---

### 2. Universal Public Discovery (`59` Providers · `51` Keyless)
Parallel, cached, exact-phrase-first reconnaissance across **both tech and non-tech domains**:

- **Precision Accuracy Engine v2**
  - **Multi-signal scoring (`0.0–1.0`):** exact normalized name (`+0.55`), word-boundary exact phrase (`+0.52`, `+0.05` headline lead), bio phrase (`+0.42`), connector-aware meaningful token recall, order bonus, handle match (`+0.20`), optional organization (`+0.12`) & location (`+0.10`) disambiguation, authorized E.164 phone match (`+0.40`).
  - **Anti-false-verification cap:** uncorroborated public web mentions cap at `0.80` (`possible`) so namesakes are never falsely marked `verified`.
  - **Deduplication & Corroboration:** canonical URL normalization (strips `utm_*`, `fbclid`, `gclid`, `ref`, `www.`) + fuzzy headline clustering (`SequenceMatcher >= 0.88`) with `Cross-Source ×N` tagging.
  - **Noise Control:** auto-tags weak non-exact hits as `low_relevance` (hidden by default), parses RFC 2822 `pubDate` → ISO UTC `YYYY-MM-DD`, exports full **JSON/CSV dossiers**.
- **Industry Presets:** `all` · `general` · `arts_media` · `business_legal` · `medical_academic` · `sports` · `tech`
- **Source Coverage:**
  - *Knowledge & Archives:* Wikipedia, Wikidata, DuckDuckGo IA, Internet Archive, Wikimedia Commons, Open Library Authors
  - *Public Social & Web Indexes (warm keep-alive RSS, exact-phrase-first):* LinkedIn, LinkedIn `/in`, Facebook, Instagram, TikTok, YouTube, X, Medium, Substack, Quora, Google News RSS, Bing News RSS, IMDb, Goodreads, Spotify, Behance, Pinterest, SoundCloud, Flickr, Vimeo, ESPN, Forbes, BBC, Reuters, Crunchbase, Eventbrite, ResearchGate
  - *Registries & Sector APIs:* TVMaze, MusicBrainz, Apple iTunes, PubMed, ClinicalTrials.gov, Federal Register, SEC EDGAR, GLEIF LEI, ROR Organizations, OpenAlex, ORCID, GitHub, GitLab, Stack Overflow, Hacker News, Bluesky, Keybase
  - *Optional Key/Service Connectors:* **SearXNG**, **Gemini Search Grounding**, **Brave Search API**, **Google CSE**, **TheSportsDB**

---

### 3. Image Intelligence & Provenance Hub (`/api/v1/images/*`)
- Computes **SHA-256**, **MD5**, **64-bit perceptual `dHash` / `aHash`**, **5-color dominant palette**, **EXIF camera/software/timestamp**, **DMS→Decimal GPS**, and optional **Tesseract OCR** locally in memory.
- Performs exact SHA-256 and perceptual **Hamming-distance (`<= 10`)** lookup against `data/image_index.json`.
- When GPS or a keyword clue is present, queries keyless **OSM Nominatim**, **Wikipedia Geosearch**, and **Wikimedia Commons** inline.
- Exposes explicit browser-only launchers for **Google Lens**, **Yandex Images**, **Bing Visual Search**, **TinEye**, **Baidu Images**, and **SauceNAO** — **no image bytes leave localhost automatically**.

---

### 4. OSINT Workbench (`/osint/`, `77` Providers · `71` Keyless)
- Auto-classifies `domain`, `url`, `ip`, `hash` (`MD5/SHA-1/SHA-256`), `coordinates`, and `topic`.
- **Infrastructure & Threat-Intel:** Cloudflare DoH DNS (parallel 6-type queries), RDAP (domain & public IP), `certifi`-backed TLS inspection, defensive HTTP headers, `crt.sh` CT logs (with retry), Wayback CDX, Common Crawl CDX (24h cached `collinfo.json`), plus **150+** categorized search & `site:` dork links and copyable **Chrome `--incognito` / Firefox `-private-window`** pack commands.
- **AI Synthesis Cascade (`POST /osint/api/research/ai-search`):** `Gemini` → `Ollama` → `OpenAI` → **`local_extractive`** (deduplicated, exact-phrase-ranked cited brief with zero API keys).
- **Local Media Forensics:** EXIF, OCR, **50/60 Hz ENF mains-hum classification**, **30–500 Hz Doppler sweep detection**, **matplotlib base64 spectrograms**, Leaflet candidate maps, and self-contained HTML reports + headless CLI (`osint-workbench/cli/osint_cli.py`).

---

### 5. Additional Suite Modules
- **Authorized LinkedIn & Meta Graph v27.0 Intel** — CSV/JSON imports, optional Page sync & HMAC-verified webhooks, multilingual **EN / SI / TA / Singlish** sentiment/intent/urgency/churn-risk/SLA analyzer (built-in heuristic + optional Ollama/Gemini/OpenAI), cross-platform 360 profile links, PDF reports.
- **Browser Privacy Auditor (`/browser-demo/`)** — strictly stateless, consent-first transparency demo (zero persistence, zero admin panel, zero IP fallback).

---

## 💻 API Examples

### Passive Web & TLS Posture Audit
```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/mobile/audit/web \
  -H "Content-Type: application/json" \
  -d '{"url":"https://example.org","scope_confirmed":true,"scope_note":"Authorized audit"}' | jq '{grade:.metadata.grade, risk_score, tls:.metadata.tls, findings:(.findings|length)}'
```

### Universal Public Discovery (Exact-Phrase-First + Disambiguation)
```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/discovery/search \
  -H "Content-Type: application/json" \
  -d '{"full_name":"Ada Lovelace","profile":"all","allow_public_apis":true}' | jq '{total_results, accuracy_summary}'
```

### Local Config Secret & Hygiene Scan
```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/mobile/audit/config \
  -F "file=@./.env.example" -F "scope_confirmed=true" -F "scope_note=Pre-release check" | jq '{risk_score, grade:.metadata.grade, findings}'
```

### Local Image Forensics & Perceptual Hashing
```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/images/inspect \
  -F "file=@./photo.jpg" -F "allow_public_lookup=true" | jq '{format, width, height, hashes, exif, world_matches:(.world_matches|length)}'
```

### Optional RBAC Authentication
When `VIEWER_API_KEY`, `ANALYST_API_KEY`, or `ADMIN_API_KEY` is configured in `.env`, pass:
```bash
-H "X-API-Key: <your-key>"   # or: -H "Authorization: Bearer <your-key>"
```

---

## 🚀 Deployment

### Standard Local Install
```bash
git clone https://github.com/BawanthaBeliwaththa/quesitor.git
cd quesitor

python -m venv .venv
.venv\Scripts\activate          # Windows (macOS/Linux: source .venv/bin/activate)
pip install -r requirements.txt

cp .env.example .env            # Optional — works out of the box with zero keys
python run_suite.py             # Windows shortcut: start_all.bat
```

Console: **`http://127.0.0.1:8000/`** · OpenAPI: **`/docs`** · ReDoc: **`/redoc`**

### Optional Docker Services
```bash
# Self-hosted multi-engine SearXNG JSON metasearch (127.0.0.1:8888)
docker compose -f docker-compose.searxng.yml up -d   # Windows: start_searxng.bat

# PostgreSQL backend (set DATABASE_URL in .env)
docker compose -f docker-compose.postgres.yml up -d
```

### Environment Keys (All Optional)
| Variable | Purpose | Default / Behavior if Unset |
| :--- | :--- | :--- |
| `SEARXNG_URL` | Local SearXNG metasearch JSON endpoint | `unconfigured` (auto-skipped) |
| `GEMINI_API_KEY` / `GEMINI_MODEL` | Gemini Search Grounding, AI Synthesis & analyzer | Falls back to Ollama / OpenAI / `local_extractive` |
| `BRAVE_SEARCH_API_KEY` | Brave independent web search API | `unconfigured` |
| `GOOGLE_CSE_API_KEY` + `GOOGLE_CSE_CX` | Google Programmable Search API | `unconfigured` |
| `THESPORTSDB_API_KEY` | TheSportsDB player lookup | `unconfigured` (ESPN RSS remains active) |
| `GITHUB_TOKEN` / `GITLAB_TOKEN` / `SEMANTIC_SCHOLAR_API_KEY` | Higher rate limits & GitLab `/users` lookup | Uses keyless public limits |
| `MOBSF_URL` + `MOBSF_API_KEY` | Self-hosted MobSF mobile scans | Pure-Python static analyzer only |
| `VIEWER_API_KEY` / `ANALYST_API_KEY` / `ADMIN_API_KEY` | Hierarchical RBAC (`admin > analyst > viewer`) | Open localhost-only mode |
| `FB_PAGE_ID` + `FB_PAGE_ACCESS_TOKEN` | Authorized Meta Graph API v27.0 Page sync | CSV import & playground mode |
| `DATABASE_URL` | PostgreSQL DSN | `sqlite:///data/quesitor.db` |

---

## 🛡 Security Controls & Threat Model

| Control | Implementation |
| :--- | :--- |
| **Authorization Gate** | `scope_confirmed=true` enforced server-side on ADB, APK, IPA, Web/TLS, and Config audits |
| **SSRF Guard** | Resolves hostnames via `getaddrinfo()` and blocks loopback, RFC1918, link-local, reserved & multicast IPs unless `allow_localhost=true` is explicitly set |
| **Secret Redaction** | Config/source scanner replaces matched credentials with redacted notices prior to DB persistence |
| **XXE & XML Hardening** | Rejects `<!DOCTYPE` / `<!ENTITY` and strips illegal XML 1.0 control bytes prior to `ElementTree.fromstring()` |
| **PII Minimization** | Phone-number queries require explicit consent and store only **SHA-256** digests in audit logs |
| **Path Traversal Protection** | Enforced via `Path.is_relative_to()` under `./data/` in OSINT Workbench |
| **No Auto-Exfiltration** | Image bytes stay strictly on localhost; external visual search links require explicit click |
| **Header Hygiene** | API keys passed via HTTP headers (`x-goog-api-key`, `X-Subscription-Token`, `Authorization`), never query strings |

### Deliberate Out-of-Scope
**Quesitor** intentionally excludes offensive exploitation payloads, malware, credential harvesting, brute-forcing, unauthorized port/vulnerability scanning, access-control/CAPTCHA bypass, private/login-gated account scraping, breach databases, data brokers, covert tracking, and facial recognition.

See [SECURITY.md](SECURITY.md) for responsible disclosure.

---

## ✅ Verification

```bash
pytest -q tests/                      # 18 passed — Core, Discovery, Images, Audits, RBAC
pytest -q osint-workbench/tests/      # 16 passed — Research, Auto-API, AI Synth, Forensics
pytest -q browser-recon-demo/tests/   #  6 passed — Stateless Privacy Auditor
```

---

## 📂 Repository Structure

```text
quesitor/
├── gateway.py                        # Unified reverse-proxy gateway (:8000) & SSE streamer
├── run_suite.py                      # Multi-process suite orchestrator
├── main.py                           # Core FastAPI entrypoint (:8001)
├── app/
│   ├── api/                          # REST routers (discovery, images, mobile/audit, meta, linkedin, system)
│   ├── core/                         # Config, SQLModel DB engine, hierarchical RBAC, async bridge
│   ├── db/                           # Relational models (records, hashed audit logs, assessments)
│   ├── libs/                         # LinkedIn analytics/ranker, Meta Graph client, multilingual NLP
│   └── services/                     # Precision discovery, image intel, defensive auditor, PDF generator
├── osint-workbench/                  # Isolated OSINT Workbench (:8787) — 77 providers, AI synth, forensics
├── browser-recon-demo/               # Isolated stateless Browser Privacy Auditor (:8080)
├── static/index.html                 # Unified Quesitor command console (vanilla HTML/CSS/JS)
├── searxng/settings.yml              # Self-hosted SearXNG JSON configuration
├── docker-compose.searxng.yml        # Optional local metasearch stack
├── docker-compose.postgres.yml       # Optional PostgreSQL stack
├── tests/                            # Automated pytest suites
├── CONTRIBUTING.md
├── SECURITY.md
└── LICENSE                           # MIT
```

---

## Contributing & License

Contributions focused on legal public-API providers, defensive checks, detection accuracy, and tests are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).  
Licensed under the **[MIT License](LICENSE)**.

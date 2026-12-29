# What your browser reveals about you — interactive demo

## Purpose
This is a **security-literacy demo**. It shows a user exactly what a web page can learn about them (GPS coordinates, camera snapshot metadata, screen size, CPU cores, approximate RAM, user agent, GPU renderer, etc.) **only after they explicitly opt in to each capture**, and it displays the captured data back to that same user on the same page.

Nothing is stored for an operator, nothing is sent to third parties, and there is no hidden or fallback collection.

## Out of Scope
This project does **not** collect, store, or transmit data to any operator. It has no admin dashboard, no IP-geolocation fallback, and no covert collection path. Those features are intentionally excluded because they turn a teaching demo into a surveillance tool.

## Guardrails Enforced in Code
- **Explicit user click required**: no auto-triggered collection runs on page load.
- **No silent fallback**: if you deny the browser geolocation prompt, the page displays `"Location permission denied"` and stops.
- **No server-side persistence**: there is no database and no endpoint writes files to disk. `/api/camera` decodes images strictly in memory to report dimensions and byte size, then discards the bytes.
- **No third-party calls**: zero IP-geolocation lookups, zero analytics, zero telemetry, zero external JS/CSS libraries.
- **No admin/operator view**: the only viewer is the user's own browser.

## What Browser APIs Expose (and Why Prompts Differ)

| Data Exposed | Browser API | Permission Prompt? | Why |
|---|---|---|---|
| Latitude, longitude, accuracy, altitude, heading, speed | `navigator.geolocation.getCurrentPosition()` | **Yes** (sensitive, physical location) | Precise location can reveal home/work addresses and real-time movement. Requires HTTPS or `localhost`. |
| Live video / camera frame | `navigator.mediaDevices.getUserMedia({ video: true })` | **Yes** (sensitive hardware) | Camera access can reveal a user's face and surroundings. Requires HTTPS or `localhost`. |
| Screen width/height | `window.screen.width` / `height` | No | Historically exposed for responsive layout; also contributes to browser fingerprinting. |
| CPU cores / approx. RAM | `navigator.hardwareConcurrency`, `navigator.deviceMemory` | No (rounded/capped in modern browsers) | Intended for adaptive performance tuning; increasingly coarsened to reduce fingerprinting entropy. |
| OS / platform / user agent | `navigator.platform`, `navigator.userAgentData?.platform`, `navigator.userAgent` | No (User-Agent Client Hints reduce precision) | Used for compatibility checks; modern browsers freeze/reduce UA strings for privacy. |
| GPU vendor & renderer | WebGL `WEBGL_debug_renderer_info` | No | Exposed for graphics troubleshooting; some privacy browsers mask or spoof these strings. |

## How Users Can Audit What a Site Sees
1. **Browser site permissions**: Click the padlock / tune icon in the address bar to view and revoke Location or Camera permissions at any time.
2. **DevTools Network tab**: Inspect outbound `POST`/`GET` requests to confirm whether data leaves the browser and where it is sent.
3. **Privacy controls**: Use browsers/extensions with strict anti-fingerprinting (e.g., Firefox Resist Fingerprinting or Safari privacy protections) to observe how `cores`, `ram`, and WebGL strings are masked or rounded.
4. **System OS settings**: Disable location or camera access globally per browser in Windows/macOS/Android/iOS privacy settings.

## Running Locally

With `uv` (recommended):
```bash
cd browser-recon-demo
uv venv
uv pip install -e ".[dev]"
uv run uvicorn app.main:app --host 0.0.0.0 --port 8080
```

Or with Python/Uvicorn directly:
```bash
cd browser-recon-demo
uvicorn app.main:app --host 0.0.0.0 --port 8080
```

Open http://localhost:8080 in your browser. (`localhost` is treated as a secure context by modern browsers, so Geolocation and Camera prompts work without HTTPS.)

## Running Tests
```bash
pytest -v
```

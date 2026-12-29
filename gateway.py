"""Unified localhost gateway serving all three legitimate apps on http://127.0.0.1:8000.

Routes:
  /osint/*         -> OSINT Workbench    (http://127.0.0.1:8787)
  /browser-demo/*  -> Browser Privacy Demo (http://127.0.0.1:8080)
  /*               -> Quesitor       (http://127.0.0.1:8001)

Each sub-app runs in its own isolated Python process so its storage, packages,
and privacy guardrails remain strictly separate.
"""

from __future__ import annotations

import os

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import RedirectResponse, StreamingResponse

PERSONA_URL = os.getenv("SUITE_PERSONA_URL", "http://127.0.0.1:8001").rstrip("/")
OSINT_URL = os.getenv("SUITE_OSINT_URL", "http://127.0.0.1:8787").rstrip("/")
BROWSER_DEMO_URL = os.getenv("SUITE_BROWSER_DEMO_URL", "http://127.0.0.1:8080").rstrip("/")

HOP_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "host", "content-length",
}

app = FastAPI(title="Quesitor Unified Suite Gateway", version="1.0.0", docs_url=None, redoc_url=None)


def _filter_headers(headers: dict[str, str] | httpx.Headers) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in HOP_HEADERS}


async def _proxy(request: Request, target_base: str, forward_path: str) -> Response:
    url = f"{target_base}{forward_path}"
    if request.url.query:
        url = f"{url}?{request.url.query}"
    req_headers = _filter_headers(request.headers)
    body = await request.body()

    # Stream SSE endpoints directly without buffering
    if forward_path.endswith("/events") or "text/event-stream" in request.headers.get("accept", ""):
        async def sse_iter():
            async with httpx.AsyncClient(timeout=None, trust_env=False) as client:
                async with client.stream(request.method, url, headers=req_headers, content=body) as resp:
                    async for chunk in resp.aiter_raw():
                        yield chunk

        return StreamingResponse(
            sse_iter(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    async with httpx.AsyncClient(timeout=120.0, trust_env=False, follow_redirects=False) as client:
        upstream = await client.request(
            method=request.method,
            url=url,
            headers=req_headers,
            content=body,
        )
    resp_headers = _filter_headers(upstream.headers)
    return Response(content=upstream.content, status_code=upstream.status_code, headers=resp_headers)


@app.get("/osint", include_in_schema=False)
def redirect_osint():
    return RedirectResponse(url="/osint/", status_code=307)


@app.api_route("/osint/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"], include_in_schema=False)
async def proxy_osint(request: Request, path: str):
    return await _proxy(request, OSINT_URL, f"/{path}")


@app.get("/browser-demo", include_in_schema=False)
def redirect_browser_demo():
    return RedirectResponse(url="/browser-demo/", status_code=307)


@app.api_route("/browser-demo/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"], include_in_schema=False)
async def proxy_browser_demo(request: Request, path: str):
    return await _proxy(request, BROWSER_DEMO_URL, f"/{path}")


@app.get("/suite/health", tags=["suite"])
async def suite_health() -> dict:
    statuses: dict[str, dict] = {}
    async with httpx.AsyncClient(timeout=3.0, trust_env=False) as client:
        for name, url in (
            ("quesitor", f"{PERSONA_URL}/health"),
            ("osint_workbench", f"{OSINT_URL}/health"),
            ("browser_privacy_demo", f"{BROWSER_DEMO_URL}/"),
        ):
            try:
                r = await client.get(url)
                statuses[name] = {"ok": r.status_code < 400, "status": r.status_code}
            except Exception as exc:
                statuses[name] = {"ok": False, "error": str(exc)}
    return {"gateway": "ok", "services": statuses}


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"], include_in_schema=False)
async def proxy_persona(request: Request, path: str):
    return await _proxy(request, PERSONA_URL, f"/{path}")

"""FastAPI application factory for Quesitor Intelligence Platform."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles

from app.api.router import api_router
from app.core.async_bridge import shutdown_scraper_loop
from app.core.config import settings
from app.core.database import create_db_and_tables
from app.core.exception_handlers import register_exception_handlers
from app.services.facebook_service import seed_builtin_presets
from app.services.linkedin_service import reset_stale_tasks
from app.services.linkedin_worker import ensure_worker_running, shutdown_worker


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings.ensure_dirs()
    create_db_and_tables()
    seed_builtin_presets()
    reset_stale_tasks()
    ensure_worker_running()
    yield
    await shutdown_worker()
    shutdown_scraper_loop()


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description=(
            "Unified LinkedIn Profile Intelligence + Facebook Comment Analyzer "
            "+ Cross-Platform Person 360 Intelligence API & Dashboard."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS if settings.CORS_ORIGINS != ["*"] else ["*"],
        allow_credentials=settings.CORS_ORIGINS != ["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    register_exception_handlers(app)
    app.include_router(api_router)

    if settings.STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(settings.STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    def serve_dashboard():
        index_file = settings.STATIC_DIR / "index.html"
        if index_file.exists():
            return FileResponse(index_file)
        return HTMLResponse("<h1>Quesitor API is running.</h1><p>Visit <a href='/docs'>/docs</a>.</p>")

    @app.get("/admin", include_in_schema=False)
    def serve_admin_alias():
        index_file = settings.STATIC_DIR / "index.html"
        if index_file.exists():
            return FileResponse(index_file)
        return HTMLResponse("<a href='/docs'>/docs</a>")

    return app


app = create_app()

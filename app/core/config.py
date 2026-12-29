"""Environment-driven application configuration."""

from __future__ import annotations

import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parents[2]
load_dotenv(BASE_DIR / ".env")


def _as_bool(val: str | None, default: bool = False) -> bool:
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


class Settings:
    """Centralized settings loaded from environment variables."""

    APP_NAME: str = os.getenv("APP_NAME", "Quesitor Intelligence Platform")
    APP_VERSION: str = os.getenv("APP_VERSION", "1.0.0")
    HOST: str = os.getenv("HOST", "127.0.0.1")
    PORT: int = int(os.getenv("PORT", "8000"))
    DEBUG: bool = _as_bool(os.getenv("DEBUG"), True)
    API_V1_PREFIX: str = "/api/v1"

    CORS_ORIGINS: list[str] = [
        o.strip() for o in os.getenv("CORS_ORIGINS", "*").split(",") if o.strip()
    ]

    # Paths
    BASE_DIR: Path = BASE_DIR
    DATA_DIR: Path = BASE_DIR / "data"
    EXPORTS_DIR: Path = BASE_DIR / "exports"
    API_SCRAPES_DIR: Path = EXPORTS_DIR / "api_scrapes"
    STATIC_DIR: Path = BASE_DIR / "static"
    BROWSER_DATA_DIR: Path = Path(os.getenv("BROWSER_DATA_DIR", str(BASE_DIR / "browser_data")))

    # Database (SQLite default; PostgreSQL-ready via DATABASE_URL)
    _RAW_DB_URL: str = os.getenv("DATABASE_URL", "").strip()

    @property
    def database_url(self) -> str:
        if self._RAW_DB_URL:
            return self._RAW_DB_URL
        self.DATA_DIR.mkdir(parents=True, exist_ok=True)
        return f"sqlite:///{(self.DATA_DIR / 'quesitor.db').as_posix()}"

    # LinkedIn / LinkedIn Intelligence Scraper
    LINKEDIN_HEADLESS: bool = _as_bool(os.getenv("LINKEDIN_HEADLESS"), True)
    LINKEDIN_SESSION_NAME: str = os.getenv("LINKEDIN_SESSION_NAME", "default")
    LINKEDIN_EMAIL: str = os.getenv("LINKEDIN_EMAIL", "")
    LINKEDIN_PASSWORD: str = os.getenv("LINKEDIN_PASSWORD", "")
    LINKEDIN_LI_AT: str = os.getenv("LINKEDIN_LI_AT", "") or os.getenv("LI_AT", "")
    SCRAPER_REST_SECONDS: int = int(os.getenv("SCRAPER_REST_SECONDS", "30"))
    SCRAPER_EXTENDED_SECTIONS: bool = _as_bool(os.getenv("SCRAPER_EXTENDED_SECTIONS"), True)
    SCRAPER_MAX_POSTS: int = int(os.getenv("SCRAPER_MAX_POSTS", "10"))

    # Facebook / Meta Graph API
    FB_PAGE_ID: str = os.getenv("FB_PAGE_ID", "")
    FB_PAGE_ACCESS_TOKEN: str = os.getenv("FB_PAGE_ACCESS_TOKEN", "")
    FB_GRAPH_API_VERSION: str = os.getenv("FB_GRAPH_API_VERSION", "v27.0")
    FB_PAGINATION_SIZE: int = int(os.getenv("FB_PAGINATION_SIZE", "50"))
    FB_VERIFY_TOKEN: str = os.getenv("FB_VERIFY_TOKEN", "")
    FB_APP_SECRET: str = os.getenv("FB_APP_SECRET", "")
    FB_HASH_AUTHOR_IDS: bool = _as_bool(os.getenv("FB_HASH_AUTHOR_IDS"), False)

    @property
    def fb_configured(self) -> bool:
        return bool(self.FB_PAGE_ID and self.FB_PAGE_ACCESS_TOKEN)

    @property
    def fb_graph_base_url(self) -> str:
        return f"https://graph.facebook.com/{self.FB_GRAPH_API_VERSION}"

    # Comment Analyzer
    ANALYZER_BACKEND: str = os.getenv("ANALYZER_BACKEND", "auto").strip().lower()
    ANALYZER_DEFAULT_PRESET: str = os.getenv("ANALYZER_DEFAULT_PRESET", "telecom").strip().lower()
    ANALYZER_CHURN_THRESHOLD: float = float(os.getenv("ANALYZER_CHURN_THRESHOLD", "0.6"))
    COMMENT_ANALYZER_MODEL: str = os.getenv("COMMENT_ANALYZER_MODEL", "tev1:0.8b")
    COMMENT_ANALYZER_BASE_URL: str = os.getenv("COMMENT_ANALYZER_BASE_URL", "http://localhost:11434")
    COMMENT_ANALYZER_API_KEY: str = os.getenv("COMMENT_ANALYZER_API_KEY", "ollama")
    COMMENT_ANALYZER_TIMEOUT: float = float(os.getenv("COMMENT_ANALYZER_TIMEOUT", "60"))

    # Optional OpenAI-compatible LLM & Search Providers
    OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
    OPENAI_BASE_URL: str = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")
    OPENAI_MODEL: str = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
    SEARXNG_URL: str = os.getenv("SEARXNG_URL", "")
    BRAVE_SEARCH_API_KEY: str = os.getenv("BRAVE_SEARCH_API_KEY", "")
    GOOGLE_CSE_API_KEY: str = os.getenv("GOOGLE_CSE_API_KEY", "")
    GOOGLE_CSE_CX: str = os.getenv("GOOGLE_CSE_CX", "")

    def ensure_dirs(self) -> None:
        self.DATA_DIR.mkdir(parents=True, exist_ok=True)
        self.EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
        self.API_SCRAPES_DIR.mkdir(parents=True, exist_ok=True)
        self.BROWSER_DATA_DIR.mkdir(parents=True, exist_ok=True)


settings = Settings()
settings.ensure_dirs()

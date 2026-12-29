"""Single entry point for Quesitor Intelligence Platform."""

import asyncio
import sys

if sys.platform == "win32":
    try:
        asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())
    except Exception:
        pass

import uvicorn

from app.core.config import settings


def main() -> None:
    print("=" * 64)
    print(f"  {settings.APP_NAME} v{settings.APP_VERSION}")
    print(f"  Dashboard UI : http://{settings.HOST}:{settings.PORT}/")
    print(f"  Swagger Docs : http://{settings.HOST}:{settings.PORT}/docs")
    print(f"  ReDoc        : http://{settings.HOST}:{settings.PORT}/redoc")
    print(f"  Database     : {settings.database_url}")
    print("=" * 64)
    uvicorn.run(
        "app.main:app",
        host=settings.HOST,
        port=settings.PORT,
        reload=settings.DEBUG,
    )


if __name__ == "__main__":
    main()

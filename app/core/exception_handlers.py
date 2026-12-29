"""Global FastAPI exception handlers with unified error envelope."""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.core.exceptions import AppException
from app.libs.facebook.exceptions import (
    ConfigurationError,
    FacebookAPIError,
    GraphClientError,
    NetworkError,
)


def register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppException)
    async def app_exception_handler(_request: Request, exc: AppException) -> JSONResponse:
        body = {"error": {"code": exc.code, "message": exc.message, **exc.extra}}
        return JSONResponse(status_code=exc.status_code, content=body)

    @app.exception_handler(FacebookAPIError)
    async def facebook_api_error_handler(_request: Request, exc: FacebookAPIError) -> JSONResponse:
        return JSONResponse(
            status_code=502,
            content={
                "error": {
                    "code": "META_API_ERROR",
                    "message": exc.error.message,
                    "meta_code": exc.error.code,
                    "meta_subcode": exc.error.error_subcode,
                    "fbtrace_id": exc.error.fbtrace_id,
                }
            },
        )

    @app.exception_handler(ConfigurationError)
    async def fb_config_error_handler(_request: Request, exc: ConfigurationError) -> JSONResponse:
        return JSONResponse(
            status_code=503,
            content={"error": {"code": "FB_NOT_CONFIGURED", "message": str(exc)}},
        )

    @app.exception_handler(NetworkError)
    async def fb_network_error_handler(_request: Request, exc: NetworkError) -> JSONResponse:
        return JSONResponse(
            status_code=504,
            content={"error": {"code": "META_NETWORK_ERROR", "message": str(exc)}},
        )

    @app.exception_handler(GraphClientError)
    async def fb_generic_error_handler(_request: Request, exc: GraphClientError) -> JSONResponse:
        return JSONResponse(
            status_code=502,
            content={"error": {"code": "META_CLIENT_ERROR", "message": str(exc)}},
        )

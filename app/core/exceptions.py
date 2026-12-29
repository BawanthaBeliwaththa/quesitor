"""Unified application exception hierarchy."""

from __future__ import annotations

from typing import Any


class AppException(Exception):
    def __init__(
        self,
        message: str,
        status_code: int = 500,
        code: str = "APP_ERROR",
        extra: dict[str, Any] | None = None,
    ) -> None:
        self.message = message
        self.status_code = status_code
        self.code = code
        self.extra = extra or {}
        super().__init__(message)


class NotFoundException(AppException):
    def __init__(self, message: str = "Resource not found", code: str = "NOT_FOUND") -> None:
        super().__init__(message, status_code=404, code=code)


class BadRequestException(AppException):
    def __init__(self, message: str = "Bad request", code: str = "BAD_REQUEST") -> None:
        super().__init__(message, status_code=400, code=code)


class ServiceUnavailableException(AppException):
    def __init__(
        self, message: str = "Service unavailable", code: str = "SERVICE_UNAVAILABLE"
    ) -> None:
        super().__init__(message, status_code=503, code=code)

"""Meta Graph API client exception hierarchy."""

from __future__ import annotations

from app.libs.facebook.models import GraphError


class GraphClientError(Exception):
    """Base class for every Meta Graph client error."""


class ConfigurationError(GraphClientError):
    """Missing or invalid client credentials/configuration."""


class InvalidPageIDError(ConfigurationError):
    """Token does not match configured Page ID."""


class NetworkError(GraphClientError):
    """Transport failure (timeout, DNS, connection refused)."""


class InvalidResponse(GraphClientError):
    """Unexpected non-JSON or malformed Graph API response."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        self.status_code = status_code
        super().__init__(message)


class FacebookAPIError(GraphClientError):
    """Structured error body returned by the Meta Graph API."""

    def __init__(self, error: GraphError, status_code: int) -> None:
        self.error = error
        self.status_code = status_code
        super().__init__(f"[{error.code}] {error.message}")


class InvalidAccessToken(FacebookAPIError):
    pass


class ExpiredAccessToken(InvalidAccessToken):
    pass


class PermissionDeniedError(FacebookAPIError):
    pass


class RateLimitError(FacebookAPIError):
    pass


class InvalidRequestError(FacebookAPIError):
    pass

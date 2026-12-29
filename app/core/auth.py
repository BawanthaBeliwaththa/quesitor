"""Optional env-driven API-key Authentication & Role-Based Access Control (RBAC).

Roles (hierarchical): admin > analyst > viewer.
When NO API keys are configured in environment, requests run as local 'admin'
so localhost development works immediately. As soon as any key is configured
(ADMIN_API_KEY / ANALYST_API_KEY / VIEWER_API_KEY), endpoints protected with
`require_role(...)` strictly enforce HTTP 401/403 via `X-API-Key` or Bearer token.
"""

from __future__ import annotations

import hmac
import os
from typing import Callable

from fastapi import Depends, HTTPException, Request

ROLE_RANK = {"viewer": 1, "analyst": 2, "admin": 3}


def _configured_keys() -> dict[str, str]:
    """Return mapping of api_key -> role loaded dynamically from environment."""
    mapping: dict[str, str] = {}
    for env_name, role in (
        ("VIEWER_API_KEY", "viewer"),
        ("ANALYST_API_KEY", "analyst"),
        ("ADMIN_API_KEY", "admin"),
    ):
        val = os.getenv(env_name, "").strip()
        if val:
            mapping[val] = role
    return mapping


def auth_enabled() -> bool:
    return bool(_configured_keys())


def resolve_principal(request: Request) -> dict[str, str]:
    keys = _configured_keys()
    if not keys:
        return {"actor": "local_admin", "role": "admin", "auth_enforced": "false"}

    presented = (request.headers.get("X-API-Key") or "").strip()
    if not presented:
        auth_hdr = (request.headers.get("Authorization") or "").strip()
        if auth_hdr.lower().startswith("bearer "):
            presented = auth_hdr[7:].strip()

    if not presented:
        raise HTTPException(status_code=401, detail="API key required (provide X-API-Key or Bearer token).")

    for key_val, role in keys.items():
        if hmac.compare_digest(presented.encode("utf-8"), key_val.encode("utf-8")):
            return {"actor": f"{role}_key", "role": role, "auth_enforced": "true"}

    raise HTTPException(status_code=401, detail="Invalid API key.")


def require_role(min_role: str) -> Callable:
    needed = ROLE_RANK.get(min_role, 3)

    def _dep(principal: dict[str, str] = Depends(resolve_principal)) -> dict[str, str]:
        actual = ROLE_RANK.get(principal["role"], 0)
        if actual < needed:
            raise HTTPException(
                status_code=403,
                detail=f"Insufficient role '{principal['role']}'. Required: '{min_role}'.",
            )
        return principal

    return _dep

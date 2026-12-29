"""Optional reverse image search (Yandex / Baidu) — STRICTLY DISABLED by default."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import requests

logger = logging.getLogger("osint_workbench.reverse_search")


def extract(image_path: Path | None, cfg: dict[str, Any]) -> dict[str, Any]:
    rs_cfg = cfg.get("reverse_search") or {}
    net_enabled = bool((cfg.get("network") or {}).get("enabled", False))
    rs_enabled = bool(rs_cfg.get("enabled", False))

    if not net_enabled or not rs_enabled:
        return {
            "enabled": False,
            "skipped": True,
            "providers": rs_cfg.get("providers", ["yandex", "baidu"]),
            "results": [],
            "reason": "Disabled by config to prevent uploading media to third parties.",
        }

    if not image_path or not image_path.exists():
        return {"enabled": True, "skipped": True, "results": [], "reason": "No image available."}

    providers = [str(p).lower() for p in rs_cfg.get("providers", ["yandex", "baidu"])]
    logger.warning(
        "Reverse image search enabled by user config; submitting %s to providers=%s",
        image_path.name,
        providers,
    )
    results: list[dict[str, Any]] = []
    for provider in providers:
        if provider == "yandex":
            try:
                with open(image_path, "rb") as fh:
                    resp = requests.post(
                        "https://yandex.com/images/search",
                        params={"rpt": "imageview", "format": "json"},
                        files={"upfile": (image_path.name, fh, "application/octet-stream")},
                        timeout=20,
                    )
                results.append({"provider": "yandex", "status_code": resp.status_code, "url": resp.url})
            except Exception as exc:
                results.append({"provider": "yandex", "error": str(exc)})
        elif provider == "baidu":
            try:
                with open(image_path, "rb") as fh:
                    resp = requests.post(
                        "https://graph.baidu.com/upload",
                        files={"image": (image_path.name, fh, "application/octet-stream")},
                        timeout=20,
                    )
                results.append({"provider": "baidu", "status_code": resp.status_code, "url": resp.url})
            except Exception as exc:
                results.append({"provider": "baidu", "error": str(exc)})

    return {"enabled": True, "skipped": False, "providers": providers, "results": results}

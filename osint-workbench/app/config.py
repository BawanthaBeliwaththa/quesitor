"""Configuration loader for osint-workbench (local-first defaults)."""

from __future__ import annotations

import copy
import os
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
CONFIG_PATH = ROOT_DIR / "config.yaml"

DEFAULT_CONFIG: dict[str, Any] = {
    "server": {
        "host": "127.0.0.1",
        "port": 8787,
        "allow_remote_urls": False,
    },
    "network": {
        "enabled": False,
    },
    "reverse_search": {
        "enabled": False,
        "providers": ["yandex", "baidu"],
    },
    "geo_prior": {
        "model": "geoclip",
        "top_k": 8,
    },
    "adsb": {
        "lookup_enabled": False,
        "providers": ["airplanes_live", "opensky"],
        "search_radius_nm": 25,
    },
    "bioacoustics": {
        "gbif_lookup_enabled": False,
    },
    "speech": {
        "model": "base",
    },
    "uploads_allowed": True,
    "max_upload_mb": 200,
    "data_dir": "./data",
}


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def _parse_yaml_or_fallback(text: str) -> dict[str, Any]:
    try:
        import yaml  # type: ignore
        data = yaml.safe_load(text)
        return data if isinstance(data, dict) else {}
    except ImportError:
        # Minimal dependency-free subset parser for flat/1-level nested YAML
        result: dict[str, Any] = {}
        current_section: str | None = None
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].rstrip()
            if not line.strip():
                continue
            indent = len(line) - len(line.lstrip())
            if ":" not in line:
                continue
            key, val_s = line.strip().split(":", 1)
            key, val_s = key.strip(), val_s.strip()
            if not val_s:
                current_section = key
                result.setdefault(key, {})
                continue
            parsed_val: Any
            if val_s.lower() in ("true", "false"):
                parsed_val = val_s.lower() == "true"
            elif val_s.startswith("[") and val_s.endswith("]"):
                parsed_val = [x.strip().strip("\"'") for x in val_s[1:-1].split(",") if x.strip()]
            elif val_s.isdigit():
                parsed_val = int(val_s)
            else:
                parsed_val = val_s.strip("\"'")
            if indent > 0 and current_section:
                result.setdefault(current_section, {})[key] = parsed_val
            else:
                current_section = None
                result[key] = parsed_val
        return result


def load_config(path: Path | None = None) -> dict[str, Any]:
    target = path or Path(os.getenv("OSINT_CONFIG_PATH", str(CONFIG_PATH)))
    if target.exists():
        raw = _parse_yaml_or_fallback(target.read_text(encoding="utf-8"))
        cfg = _deep_merge(DEFAULT_CONFIG, raw)
    else:
        cfg = copy.deepcopy(DEFAULT_CONFIG)

    if os.getenv("OSINT_DATA_DIR"):
        cfg["data_dir"] = os.getenv("OSINT_DATA_DIR")
    if os.getenv("OSINT_NETWORK_ENABLED") is not None:
        cfg["network"]["enabled"] = os.getenv("OSINT_NETWORK_ENABLED", "").lower() in ("1", "true", "yes")
    if os.getenv("OSINT_REVERSE_SEARCH_ENABLED") is not None:
        cfg["reverse_search"]["enabled"] = os.getenv("OSINT_REVERSE_SEARCH_ENABLED", "").lower() in ("1", "true", "yes")
    return cfg


def get_data_dir(cfg: dict[str, Any] | None = None) -> Path:
    c = cfg or load_config()
    raw = Path(str(c.get("data_dir", "./data")))
    resolved = raw if raw.is_absolute() else (ROOT_DIR / raw)
    resolved = resolved.resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    (resolved / "sessions").mkdir(parents=True, exist_ok=True)
    (resolved / "enf_logs").mkdir(parents=True, exist_ok=True)
    return resolved


def is_network_allowed(cfg: dict[str, Any], feature_flag: bool = True) -> bool:
    return bool(cfg.get("network", {}).get("enabled", False)) and bool(feature_flag)

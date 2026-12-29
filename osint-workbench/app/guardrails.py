"""Safety, privacy, and local-first path guardrails."""

from __future__ import annotations

import ipaddress
import logging
import socket
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

logger = logging.getLogger("osint_workbench.guardrails")


class GuardrailViolation(ValueError):
    """Raised when a request violates OSINT Workbench privacy or security guardrails."""


def enforce_no_individual_targeting(target_individual: Any = None, notes: str = "") -> None:
    """Refuse requests attempting to target identifiable private individuals."""
    if target_individual:
        logger.warning(
            "GUARDRAIL BLOCK: Rejected request with target_individual flag set (%s). "
            "This tool is strictly for media provenance verification and CTF/OSINT training.",
            str(target_individual)[:80],
        )
        raise GuardrailViolation(
            "Refused: this workbench must not be used to target specific named or identifiable "
            "private individuals. Clear the target_individual flag and only analyze media for "
            "provenance verification or training."
        )


def ensure_within_data_dir(candidate: Path, data_dir: Path) -> Path:
    """Guarantee all session/artifact writes remain strictly under ./data/."""
    resolved_base = data_dir.resolve()
    resolved_target = candidate.resolve()
    if not resolved_target.is_relative_to(resolved_base):
        logger.warning("GUARDRAIL BLOCK: Path escape attempt detected: %s", resolved_target)
        raise GuardrailViolation(f"Path must remain inside data directory: {resolved_base}")
    return resolved_target


def validate_safe_filename(filename: str) -> str:
    clean = Path(filename or "upload.bin").name.strip()
    if not clean or clean in (".", ".."):
        return "upload.bin"
    # Keep only safe ASCII filename chars
    safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in clean)
    return safe[:160] or "upload.bin"


def validate_remote_url(url: str, cfg: dict[str, Any]) -> str:
    """Enforce opt-in URL ingest + basic SSRF protection against private/loopback ranges."""
    if not cfg.get("network", {}).get("enabled", False) or not cfg.get("server", {}).get("allow_remote_urls", False):
        raise GuardrailViolation(
            "Remote URL ingest is disabled by default (local-first mode). "
            "Set network.enabled: true and server.allow_remote_urls: true in config.yaml to enable."
        )
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise GuardrailViolation("Only valid http:// or https:// URLs are allowed.")
    host = parsed.hostname.lower()
    if host in ("localhost", "127.0.0.1", "::1") or host.endswith(".local"):
        raise GuardrailViolation("Loopback/local network URLs are blocked for SSRF protection.")
    try:
        infos = socket.getaddrinfo(host, None)
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                raise GuardrailViolation("Private or internal IP ranges are blocked for SSRF protection.")
    except socket.gaierror as exc:
        raise GuardrailViolation(f"Could not resolve hostname: {host}") from exc
    return url.strip()

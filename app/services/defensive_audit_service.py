"""Defensive Authorized Web/TLS Posture & Local Config Hygiene Auditor.

Strictly passive and defensive:
- Single read-only HTTP(S) GET for header/cookie/CORS/TLS posture assessment.
- SSRF-guarded (blocks RFC1918/loopback/link-local unless allow_localhost=True for owned dev servers).
- Local static config/source scanner redacts matched secrets before persisting reports.
- Zero exploit payloads, zero fuzzing, zero brute-forcing, zero credential harvesting.
"""

from __future__ import annotations

import hashlib
import io
import ipaddress
import re
import socket
import ssl
import uuid
import zipfile
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import requests
from sqlmodel import Session

from app.core.database import get_engine
from app.db.models import MobileAssessment
from app.services.mobile_security_service import _compute_risk, _finding

USER_AGENT = "Quesitor-DefensiveAudit/1.0 (+authorized-posture-check)"

_CONFIG_SECRET_RULES: list[tuple[str, re.Pattern[str], str, str, str]] = [
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}"), "CRITICAL", "ASVS-V6.4.1", "CWE-798"),
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}"), "HIGH", "ASVS-V6.4.1", "CWE-798"),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}"), "CRITICAL", "ASVS-V6.4.1", "CWE-798"),
    ("Stripe Live Secret Key", re.compile(r"\bsk_live_[0-9A-Za-z]{20,}"), "CRITICAL", "ASVS-V6.4.1", "CWE-798"),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{16,}"), "HIGH", "ASVS-V6.4.1", "CWE-798"),
    ("PEM Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "CRITICAL", "ASVS-V6.4.1", "CWE-321"),
    ("Hardcoded Bearer Token", re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]{24,}"), "HIGH", "ASVS-V3.5", "CWE-798"),
]

_CONFIG_HYGIENE_RULES: list[tuple[str, re.Pattern[str], str, str, str, str]] = [
    ("Debug mode enabled", re.compile(r"\bDEBUG\s*[:=]\s*['\"]?(?:true|1|yes)['\"]?", re.I), "MEDIUM", "ASVS-V14.2", "CWE-489", "Disable DEBUG mode in production deployments."),
    ("TLS verification disabled", re.compile(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|CERT_NONE", re.I), "HIGH", "ASVS-V9.2", "CWE-295", "Re-enable strict TLS certificate verification."),
    ("Wildcard ALLOWED_HOSTS / CORS", re.compile(r"ALLOWED_HOSTS\s*=\s*\[\s*['\"]\*['\"]\s*\]|allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]", re.I), "MEDIUM", "ASVS-V14.4", "CWE-942", "Restrict ALLOWED_HOSTS and CORS origins to explicit trusted domains."),
    ("Weak hash or cipher reference", re.compile(r"\b(?:hashlib\.md5|hashlib\.sha1|AES\.MODE_ECB|DES\.new|ARC4\.new)\b"), "MEDIUM", "ASVS-V6.2", "CWE-327", "Replace MD5/SHA1/ECB/DES/RC4 with SHA-256+, AES-GCM, or Argon2/bcrypt for passwords."),
    ("Cleartext http:// endpoint", re.compile(r"http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])[a-zA-Z0-9.\-]{4,}"), "LOW", "ASVS-V9.1", "CWE-319", "Upgrade external endpoints from HTTP to HTTPS."),
    ("Android cleartext / backup flag", re.compile(r'usesCleartextTraffic\s*=\s*"true"|allowBackup\s*=\s*"true"', re.I), "HIGH", "MASVS-NETWORK-1", "CWE-319", "Disable cleartext traffic and backups in release Android manifests."),
]


def _validate_target_url(raw_url: str, allow_localhost: bool = False) -> tuple[str, str, int]:
    u = (raw_url or "").strip()
    if not u:
        raise ValueError("Target URL is required.")
    if not u.lower().startswith(("http://", "https://")):
        u = f"https://{u}"
    parsed = urlparse(u)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("Invalid target URL hostname.")
    if host in ("localhost", "127.0.0.1", "::1") or host.endswith(".local"):
        if not allow_localhost:
            raise ValueError("Loopback targets blocked unless 'Allow local dev server (127.0.0.1)' is checked.")
    else:
        for info in socket.getaddrinfo(host, None):
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                raise ValueError(f"Blocked non-public IP range ({ip}) for SSRF protection.")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return u, host, port


def _grade_from_score(risk_score: int) -> str:
    if risk_score == 0:
        return "A+"
    if risk_score <= 10:
        return "A"
    if risk_score <= 22:
        return "B"
    if risk_score <= 40:
        return "C"
    if risk_score <= 65:
        return "D"
    return "F"


def audit_web_posture(
    target_url: str,
    scope_confirmed: bool = False,
    scope_note: str = "",
    allow_localhost: bool = False,
) -> MobileAssessment:
    if not scope_confirmed:
        raise ValueError("Confirm ownership or written authorization before running a defensive posture audit.")
    url, host, port = _validate_target_url(target_url, allow_localhost=allow_localhost)
    findings: list[dict[str, Any]] = []
    headers_seen: dict[str, str] = {}
    tls_info: dict[str, Any] = {}

    resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=12, allow_redirects=True)
    headers_seen = {k: v for k, v in resp.headers.items()}
    final_scheme = urlparse(resp.url).scheme.lower()
    if final_scheme != "https":
        findings.append(_finding("Final endpoint served over cleartext HTTP", "HIGH", "ASVS-V9.1", "CWE-319", f"Final URL: {resp.url}", "Enforce HTTPS with a 301 redirect and HSTS header."))

    # Check TLS certificate & protocol when HTTPS
    if final_scheme == "https" or port == 443:
        try:
            import certifi
            ctx = ssl.create_default_context(cafile=certifi.where())
        except Exception:
            ctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, 443 if final_scheme == "https" else port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    tls_ver = ssock.version() or ""
                    issuer = dict(x[0] for x in cert.get("issuer", []))
                    not_after = cert.get("notAfter") or ""
                    tls_info = {"protocol": tls_ver, "issuer": issuer.get("organizationName") or issuer.get("commonName"), "not_after": not_after}
                    if tls_ver in ("TLSv1", "TLSv1.1", "SSLv3"):
                        findings.append(_finding(f"Deprecated TLS protocol negotiated ({tls_ver})", "HIGH", "ASVS-V9.1", "CWE-327", tls_ver, "Disable TLS 1.0/1.1; require TLS 1.2+ (prefer TLS 1.3)."))
                    if not_after:
                        try:
                            exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                            days_left = (exp_dt - datetime.now(timezone.utc)).days
                            tls_info["days_until_expiry"] = days_left
                            if days_left < 30:
                                findings.append(_finding(f"TLS certificate expires soon ({days_left} days)", "MEDIUM", "ASVS-V9.2", "CWE-298", not_after, "Renew the TLS certificate and automate renewal."))
                        except Exception:
                            pass
        except Exception as exc:
            findings.append(_finding("TLS inspection failed / certificate untrusted", "MEDIUM", "ASVS-V9.2", "CWE-295", str(exc)[:220], "Verify certificate chain, hostname SAN, and CA trust."))

    # Defensive security headers
    hlow = {k.lower(): v for k, v in resp.headers.items()}
    checks = [
        ("strict-transport-security", "Missing Strict-Transport-Security (HSTS)", "MEDIUM", "ASVS-V14.4", "Set Strict-Transport-Security: max-age=31536000; includeSubDomains"),
        ("content-security-policy", "Missing Content-Security-Policy (CSP)", "MEDIUM", "ASVS-V14.4", "Add a restrictive CSP limiting script-src, object-src, and frame-ancestors."),
        ("x-content-type-options", "Missing X-Content-Type-Options: nosniff", "LOW", "ASVS-V14.4", "Add header X-Content-Type-Options: nosniff."),
        ("referrer-policy", "Missing Referrer-Policy", "LOW", "ASVS-V14.4", "Add Referrer-Policy: strict-origin-when-cross-origin."),
        ("permissions-policy", "Missing Permissions-Policy", "LOW", "ASVS-V14.4", "Restrict unused browser features via Permissions-Policy."),
    ]
    for hdr, title, sev, asvs, rem in checks:
        if hdr not in hlow:
            if hdr == "strict-transport-security" and final_scheme != "https":
                continue
            findings.append(_finding(title, sev, asvs, "CWE-693", f"Header '{hdr}' absent on {resp.url}", rem))
    if "x-frame-options" not in hlow and "frame-ancestors" not in hlow.get("content-security-policy", "").lower():
        findings.append(_finding("Missing clickjacking protection (X-Frame-Options / frame-ancestors)", "LOW", "ASVS-V14.4", "CWE-1021", "Neither X-Frame-Options nor CSP frame-ancestors present.", "Add X-Frame-Options: DENY or CSP frame-ancestors 'none'."))

    # Cookie flags
    raw_cookies = resp.headers.get("Set-Cookie") or ""
    if raw_cookies:
        clow = raw_cookies.lower()
        missing_flags = [f for f in ("secure", "httponly", "samesite") if f not in clow]
        if missing_flags:
            findings.append(_finding(f"Cookie missing attribute(s): {', '.join(missing_flags)}", "MEDIUM", "ASVS-V3.4", "CWE-614", f"Set-Cookie attributes missing: {', '.join(missing_flags)}", "Set Secure, HttpOnly, and SameSite=Lax/Strict on session cookies."))

    # CORS posture
    acao = hlow.get("access-control-allow-origin", "")
    acac = hlow.get("access-control-allow-credentials", "").lower()
    if acao == "*" and acac == "true":
        findings.append(_finding("Dangerous CORS: wildcard origin with credentials", "HIGH", "ASVS-V14.5", "CWE-942", f"ACAO={acao}, ACAC={acac}", "Never combine Access-Control-Allow-Origin: * with Allow-Credentials: true."))
    elif acao == "*":
        findings.append(_finding("Permissive CORS wildcard (Access-Control-Allow-Origin: *)", "LOW", "ASVS-V14.5", "CWE-942", f"ACAO={acao}", "Restrict CORS to explicit trusted origins for non-public APIs."))

    # Server disclosure
    for leak_hdr in ("server", "x-powered-by"):
        if leak_hdr in hlow and re.search(r"\d+\.\d+", hlow[leak_hdr]):
            findings.append(_finding(f"Version disclosure in {leak_hdr} header", "INFO", "ASVS-V14.3", "CWE-200", f"{leak_hdr}: {hlow[leak_hdr]}", "Suppress detailed version banners in reverse proxy / framework config."))

    risk_score = _compute_risk(findings)
    grade = _grade_from_score(risk_score)
    aid = uuid.uuid4().hex[:12]
    sev_counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    row = MobileAssessment(
        id=aid,
        platform="web",
        target_name=host,
        package_name=f"Grade {grade}",
        sha256=hashlib.sha256(url.encode("utf-8")).hexdigest(),
        scope_note=scope_note or f"Authorized passive posture check for {url}",
        risk_score=risk_score,
        severity_counts_json=sev_counts,
        findings_json=findings,
        metadata_json={"final_url": resp.url, "status_code": resp.status_code, "grade": grade, "tls": tls_info, "headers_count": len(headers_seen)},
        created_at=datetime.now(timezone.utc),
    )
    with Session(get_engine()) as session:
        session.add(row)
        session.commit()
        session.refresh(row)
        return row


def _scan_text_content(filename: str, text: str, findings: list[dict[str, Any]]) -> None:
    for label, pat, sev, asvs, cwe in _CONFIG_SECRET_RULES:
        if pat.search(text):
            findings.append(_finding(f"Potential secret in {filename}: {label}", sev, asvs, cwe, f"Matched {label} pattern in {filename} (value redacted).", "Move secrets to environment variables / vault and rotate any committed credentials immediately."))
    for label, pat, sev, asvs, cwe, rem in _CONFIG_HYGIENE_RULES:
        m = pat.search(text)
        if m:
            snippet = m.group(0)[:80]
            findings.append(_finding(f"{label} ({filename})", sev, asvs, cwe, f"Found pattern: {snippet}", rem))


def scan_config_bytes(filename: str, raw: bytes, scope_note: str = "", scope_confirmed: bool = False) -> MobileAssessment:
    if not scope_confirmed:
        raise ValueError("Confirm authorization before scanning configuration or source files.")
    if not raw:
        raise ValueError("Uploaded file is empty.")
    if len(raw) > 25 * 1024 * 1024:
        raise ValueError("File exceeds 25 MB static scan limit.")

    findings: list[dict[str, Any]] = []
    scanned_files: list[str] = []
    allowed_exts = (".env", ".json", ".yaml", ".yml", ".xml", ".toml", ".ini", ".cfg", ".properties", ".py", ".js", ".ts", ".conf", ".txt")
    if filename.lower().endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            for name in zf.namelist()[:120]:
                if name.endswith("/") or any(skip in name.lower() for skip in ("node_modules/", ".git/", "__pycache__/")):
                    continue
                if name.lower().endswith(allowed_exts) or name.lower().endswith(".env"):
                    scanned_files.append(name)
                    _scan_text_content(name, zf.read(name)[:500_000].decode("utf-8", errors="ignore"), findings)
    else:
        scanned_files.append(filename)
        _scan_text_content(filename, raw[:1_000_000].decode("utf-8", errors="ignore"), findings)

    risk_score = _compute_risk(findings)
    grade = _grade_from_score(risk_score)
    aid = uuid.uuid4().hex[:12]
    sev_counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    row = MobileAssessment(
        id=aid,
        platform="config",
        target_name=filename,
        package_name=f"{len(scanned_files)} file(s) · Grade {grade}",
        sha256=hashlib.sha256(raw).hexdigest(),
        scope_note=scope_note or f"Authorized static hygiene scan: {filename}",
        risk_score=risk_score,
        severity_counts_json=sev_counts,
        findings_json=findings,
        metadata_json={"files_scanned": scanned_files[:50], "grade": grade},
        created_at=datetime.now(timezone.utc),
    )
    with Session(get_engine()) as session:
        session.add(row)
        session.commit()
        session.refresh(row)
        return row

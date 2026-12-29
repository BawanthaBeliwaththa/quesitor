"""Authorized Mobile Application & Device Security Testing Service.

Integrations:
- ADB (Android Debug Bridge) for owned/authorized test devices (graceful if missing).
- Pure-Python APK static security analysis (zipfile + manifest/config/DEX pattern audit).
- Pure-Python IPA static security analysis (zipfile + plistlib Info.plist ATS/permission audit).
- Optional MobSF REST API client (MOBSF_URL + MOBSF_API_KEY env vars).
- OWASP MASVS v2.0 & MASTG control mapping with remediation recommendations.

Strictly defensive: no device auth bypass, no spyware, no covert monitoring,
no unauthorized private data extraction.
"""

from __future__ import annotations

import hashlib
import html
import io
import os
import plistlib
import re
import shutil
import subprocess
import uuid
import zipfile
from datetime import datetime, timezone
from typing import Any

import requests
from sqlmodel import Session, select

from app.core.database import get_engine
from app.db.models import MobileAssessment

_SEVERITY_WEIGHTS = {"CRITICAL": 30, "HIGH": 18, "MEDIUM": 10, "LOW": 4, "INFO": 0}

_DANGEROUS_ANDROID_PERMS = {
    "READ_SMS": ("MASVS-PLATFORM-1", "MASTG-TEST-0001", "HIGH", "Review necessity of SMS read permission; restrict or use SMS Retriever API."),
    "RECEIVE_SMS": ("MASVS-PLATFORM-1", "MASTG-TEST-0001", "MEDIUM", "Use SMS User Consent / Retriever API instead of raw RECEIVE_SMS."),
    "READ_CALL_LOG": ("MASVS-PLATFORM-1", "MASTG-TEST-0001", "HIGH", "Call log access is restricted; remove unless strictly required by core function."),
    "READ_CONTACTS": ("MASVS-PLATFORM-1", "MASTG-TEST-0001", "MEDIUM", "Use scoped contact pickers instead of broad READ_CONTACTS."),
    "ACCESS_FINE_LOCATION": ("MASVS-PLATFORM-1", "MASTG-TEST-0001", "MEDIUM", "Request foreground location only when needed with clear rationale."),
    "ACCESS_BACKGROUND_LOCATION": ("MASVS-PLATFORM-1", "MASTG-TEST-0001", "HIGH", "Avoid background location unless essential and explicitly consented."),
    "RECORD_AUDIO": ("MASVS-PLATFORM-1", "MASTG-TEST-0001", "MEDIUM", "Ensure runtime mic consent and active recording indicator."),
    "CAMERA": ("MASVS-PLATFORM-1", "MASTG-TEST-0001", "LOW", "Confirm camera access is strictly foreground and user-initiated."),
    "WRITE_EXTERNAL_STORAGE": ("MASVS-STORAGE-1", "MASTG-TEST-0052", "MEDIUM", "Use Scoped Storage / app-private encrypted storage instead of shared storage."),
    "SYSTEM_ALERT_WINDOW": ("MASVS-PLATFORM-1", "MASTG-TEST-0001", "HIGH", "Overlay permission increases tapjacking risk; justify or remove."),
}

_SECRET_PATTERNS = [
    ("Google API Key pattern", re.compile(rb"AIza[0-9A-Za-z\-_]{35}"), "HIGH"),
    ("AWS Access Key ID pattern", re.compile(rb"AKIA[0-9A-Z]{16}"), "CRITICAL"),
    ("Private Key PEM header", re.compile(rb"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"), "CRITICAL"),
    ("Hardcoded Bearer token pattern", re.compile(rb"Bearer\s+[A-Za-z0-9\-._~+/]{24,}"), "HIGH"),
]

_HTTP_URL_RE = re.compile(rb"http://[a-zA-Z0-9.\-]{3,}(?::\d+)?(?:/[^\s\"'<>)]{0,60})?")

OWASP_MASVS_CONTROLS = [
    {"id": "MASVS-STORAGE-1", "domain": "Storage", "desc": "The app securely stores sensitive data."},
    {"id": "MASVS-STORAGE-2", "domain": "Storage", "desc": "The app prevents leakage of sensitive data (backups, logs, clipboard)."},
    {"id": "MASVS-CRYPTO-1", "domain": "Crypto", "desc": "The app employs current strong cryptography and uses it according to best practices."},
    {"id": "MASVS-NETWORK-1", "domain": "Network", "desc": "The app secures all network traffic according to current best practices (TLS/ATS)."},
    {"id": "MASVS-NETWORK-2", "domain": "Network", "desc": "The app performs identity pinning for critical remote endpoints where appropriate."},
    {"id": "MASVS-PLATFORM-1", "domain": "Platform", "desc": "The app uses platform APIs and IPC components securely (minimal permissions, safe exports)."},
    {"id": "MASVS-PLATFORM-2", "domain": "Platform", "desc": "The app uses WebViews securely."},
    {"id": "MASVS-CODE-3", "domain": "Code", "desc": "The app is built in release mode with debugging disabled."},
    {"id": "MASVS-CODE-4", "domain": "Code", "desc": "The app validates and sanitizes untrusted inputs and secrets are not hardcoded."},
]


def _finding(
    title: str,
    severity: str,
    masvs: str,
    mastg: str,
    evidence: str,
    remediation: str,
) -> dict[str, Any]:
    return {
        "title": title,
        "severity": severity,
        "masvs_id": masvs,
        "mastg_id": mastg,
        "evidence": evidence[:300],
        "remediation": remediation,
    }


def _compute_risk(findings: list[dict[str, Any]]) -> int:
    return min(100, sum(_SEVERITY_WEIGHTS.get(f["severity"], 0) for f in findings))


# ── ADB Integration (Authorized Test Devices Only) ──────────────────────────


def list_adb_devices(scope_confirmed: bool = False) -> dict[str, Any]:
    if not scope_confirmed:
        raise ValueError("Confirm device ownership / testing scope before querying ADB.")
    adb_bin = shutil.which("adb")
    if not adb_bin:
        return {
            "status": "unavailable",
            "adb_installed": False,
            "devices": [],
            "reason": "ADB binary not found on PATH. Install Android Platform Tools to inspect connected test devices.",
        }
    try:
        proc = subprocess.run([adb_bin, "devices", "-l"], capture_output=True, text=True, timeout=10, check=True)
        devices = []
        for line in proc.stdout.splitlines()[1:]:
            line = line.strip()
            if not line:
                continue
            parts = line.split()
            serial = parts[0]
            state = parts[1] if len(parts) > 1 else "unknown"
            meta = {"serial": serial, "state": state}
            if state == "device":
                for prop, key in (("ro.product.model", "model"), ("ro.build.version.release", "android_version"), ("ro.build.version.security_patch", "security_patch")):
                    try:
                        p = subprocess.run([adb_bin, "-s", serial, "shell", "getprop", prop], capture_output=True, text=True, timeout=5)
                        meta[key] = p.stdout.strip()
                    except Exception:
                        meta[key] = ""
                try:
                    pkgs = subprocess.run([adb_bin, "-s", serial, "shell", "pm", "list", "packages", "-3"], capture_output=True, text=True, timeout=8)
                    meta["user_packages"] = [ln.replace("package:", "").strip() for ln in pkgs.stdout.splitlines() if ln.startswith("package:")][:100]
                except Exception:
                    meta["user_packages"] = []
            devices.append(meta)
        return {"status": "ok", "adb_installed": True, "devices": devices}
    except Exception as exc:
        return {"status": "error", "adb_installed": True, "devices": [], "reason": str(exc)}


# ── Optional MobSF Integration ──────────────────────────────────────────────


def mobsf_status() -> dict[str, Any]:
    url = os.getenv("MOBSF_URL", "").strip()
    key = os.getenv("MOBSF_API_KEY", "").strip()
    if not url or not key:
        return {
            "status": "unconfigured",
            "configured": False,
            "reason": "Set MOBSF_URL and MOBSF_API_KEY in .env to enable optional MobSF dynamic/deep static scans.",
        }
    try:
        r = requests.get(f"{url.rstrip('/')}/api/v1/scans", headers={"Authorization": key}, timeout=5)
        return {"status": "ok" if r.ok else "error", "configured": True, "http_status": r.status_code, "url": url}
    except Exception as exc:
        return {"status": "unreachable", "configured": True, "url": url, "reason": str(exc)}


def mobsf_scan_bytes(filename: str, raw: bytes) -> dict[str, Any]:
    url = os.getenv("MOBSF_URL", "").strip().rstrip("/")
    key = os.getenv("MOBSF_API_KEY", "").strip()
    if not url or not key:
        return {"status": "unconfigured", "reason": "MOBSF_URL / MOBSF_API_KEY not set."}
    hdr = {"Authorization": key}
    up = requests.post(f"{url}/api/v1/upload", headers=hdr, files={"file": (filename, raw)}, timeout=60)
    up.raise_for_status()
    file_hash = up.json().get("hash")
    sc = requests.post(f"{url}/api/v1/scan", headers=hdr, data={"hash": file_hash}, timeout=120)
    sc.raise_for_status()
    return {"status": "ok", "hash": file_hash, "scan_result": sc.json()}


# ── Static APK Security Analyzer ────────────────────────────────────────────


def analyze_apk_bytes(filename: str, raw: bytes, scope_note: str = "", scope_confirmed: bool = False) -> MobileAssessment:
    if not scope_confirmed:
        raise ValueError("Confirm authorization and defined testing scope before analyzing APK files.")
    if not raw:
        raise ValueError("Uploaded APK file is empty.")

    sha256 = hashlib.sha256(raw).hexdigest()
    findings: list[dict[str, Any]] = []
    files_list: list[str] = []
    permissions_found: list[str] = []
    cert_files: list[str] = []
    package_name = ""

    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            files_list = zf.namelist()
            if "AndroidManifest.xml" not in files_list:
                findings.append(
                    _finding(
                        "Missing AndroidManifest.xml",
                        "MEDIUM",
                        "MASVS-CODE-3",
                        "MASTG-TEST-0001",
                        "Archive does not contain AndroidManifest.xml.",
                        "Verify the uploaded file is a valid Android APK package.",
                    )
                )
            else:
                man = zf.read("AndroidManifest.xml")
                man_str = man.decode("utf-8", errors="ignore")
                # Check package heuristic for plain XML or UTF-16LE/ASCII binary XML strings
                m_pkg = re.search(r'package="([a-zA-Z0-9_.]+)"', man_str)
                if m_pkg:
                    package_name = m_pkg.group(1)

                if re.search(r'debuggable\s*=\s*"true"', man_str, re.I):
                    findings.append(
                        _finding(
                            "Application built as debuggable",
                            "HIGH",
                            "MASVS-CODE-3",
                            "MASTG-TEST-0039",
                            "android:debuggable=\"true\" detected in AndroidManifest.xml.",
                            "Set android:debuggable=\"false\" in release builds.",
                        )
                    )
                if re.search(r'allowBackup\s*=\s*"true"', man_str, re.I):
                    findings.append(
                        _finding(
                            "Android backup enabled (allowBackup=true)",
                            "MEDIUM",
                            "MASVS-STORAGE-2",
                            "MASTG-TEST-0009",
                            "android:allowBackup=\"true\" found in AndroidManifest.xml.",
                            "Set android:allowBackup=\"false\" or exclude sensitive directories with dataExtractionRules.",
                        )
                    )
                if re.search(r'usesCleartextTraffic\s*=\s*"true"', man_str, re.I):
                    findings.append(
                        _finding(
                            "Cleartext HTTP traffic allowed",
                            "HIGH",
                            "MASVS-NETWORK-1",
                            "MASTG-TEST-0019",
                            "android:usesCleartextTraffic=\"true\" detected.",
                            "Disable cleartext traffic and enforce HTTPS via Network Security Config.",
                        )
                    )
                exported_hits = len(re.findall(r'exported\s*=\s*"true"', man_str, re.I))
                if exported_hits > 0:
                    findings.append(
                        _finding(
                            f"Exported Android component(s) detected ({exported_hits})",
                            "MEDIUM",
                            "MASVS-PLATFORM-1",
                            "MASTG-TEST-0029",
                            f"Found {exported_hits} exported=\"true\" declaration(s) in manifest.",
                            "Review each exported Activity/Service/Receiver/Provider and enforce permission checks or set exported=\"false\".",
                        )
                    )
                for perm, (masvs, mastg, sev, rem) in _DANGEROUS_ANDROID_PERMS.items():
                    if perm.encode("ascii") in man or perm.encode("utf-16le") in man:
                        permissions_found.append(perm)
                        findings.append(_finding(f"Sensitive permission: {perm}", sev, masvs, mastg, f"Permission android.permission.{perm} present.", rem))

            # Network Security Config inspection
            nsc_files = [n for n in files_list if "network_security_config" in n.lower() and n.endswith(".xml")]
            for nf in nsc_files:
                content = zf.read(nf).decode("utf-8", errors="ignore")
                if "cleartextTrafficPermitted=\"true\"" in content:
                    findings.append(
                        _finding(
                            "Network Security Config permits cleartext traffic",
                            "HIGH",
                            "MASVS-NETWORK-1",
                            "MASTG-TEST-0019",
                            f"cleartextTrafficPermitted=\"true\" in {nf}.",
                            "Set cleartextTrafficPermitted=\"false\" for production domains.",
                        )
                    )
                if "certificates src=\"user\"" in content:
                    findings.append(
                        _finding(
                            "User-installed CA certificates trusted",
                            "MEDIUM",
                            "MASVS-NETWORK-2",
                            "MASTG-TEST-0020",
                            f"User CA trust configured in {nf}.",
                            "Restrict user CA trust strictly to debug-overrides in release builds.",
                        )
                    )

            # Signing certs
            cert_files = [n for n in files_list if n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))]
            if not cert_files:
                findings.append(
                    _finding(
                        "No v1 JAR signature certificate found in META-INF/",
                        "INFO",
                        "MASVS-CODE-3",
                        "MASTG-TEST-0038",
                        "META-INF/ contains no .RSA/.DSA/.EC file (app may use APK Signature Scheme v2/v3 only).",
                        "Verify APK Signature Scheme v2/v3 with apksigner.",
                    )
                )

            # Scan DEX & text resources (capped to keep fast & safe)
            scan_targets = [n for n in files_list if n.endswith((".dex", ".xml", ".json", ".properties", ".txt"))][:60]
            http_hits: set[str] = set()
            for name in scan_targets:
                blob = zf.read(name)[:2_000_000]
                for label, pat, sev in _SECRET_PATTERNS:
                    if pat.search(blob):
                        findings.append(
                            _finding(
                                f"Potential hardcoded secret: {label}",
                                sev,
                                "MASVS-CODE-4",
                                "MASTG-TEST-0013",
                                f"Matched pattern in {name} (value redacted).",
                                "Remove secrets from client packages; issue short-lived tokens server-side.",
                            )
                        )
                if b"MODE_WORLD_READABLE" in blob or b"MODE_WORLD_WRITEABLE" in blob:
                    findings.append(
                        _finding(
                            "Insecure world-accessible storage flag",
                            "HIGH",
                            "MASVS-STORAGE-1",
                            "MASTG-TEST-0001",
                            f"Found legacy MODE_WORLD_* reference in {name}.",
                            "Use MODE_PRIVATE with EncryptedSharedPreferences / Android Keystore.",
                        )
                    )
                if b"addJavascriptInterface" in blob:
                    findings.append(
                        _finding(
                            "WebView JavaScript bridge detected",
                            "MEDIUM",
                            "MASVS-PLATFORM-2",
                            "MASTG-TEST-0032",
                            f"addJavascriptInterface reference in {name}.",
                            "Restrict loaded origins to trusted HTTPS URLs and annotate exposed methods carefully.",
                        )
                    )
                for m in _HTTP_URL_RE.findall(blob):
                    url_s = m.decode("ascii", errors="ignore")
                    if "schemas.android.com" not in url_s and "www.w3.org" not in url_s and "apache.org" not in url_s:
                        http_hits.add(url_s)
            if http_hits:
                sample = ", ".join(sorted(http_hits)[:5])
                findings.append(
                    _finding(
                        f"Cleartext HTTP URL reference(s) ({len(http_hits)})",
                        "MEDIUM",
                        "MASVS-NETWORK-1",
                        "MASTG-TEST-0019",
                        f"Sample: {sample}",
                        "Upgrade embedded API/asset URLs to HTTPS.",
                    )
                )
    except zipfile.BadZipFile as exc:
        raise ValueError("Uploaded file is not a valid APK/ZIP archive.") from exc

    assessment = MobileAssessment(
        id=uuid.uuid4().hex[:12],
        platform="android",
        target_name=filename,
        file_sha256=sha256,
        scope_note=scope_note,
        scope_confirmed=True,
        package_name=package_name,
        risk_score=_compute_risk(findings),
        findings_json=findings,
        metadata_json={
            "file_count": len(files_list),
            "size_bytes": len(raw),
            "permissions": permissions_found,
            "certificates": cert_files,
            "masvs_controls": OWASP_MASVS_CONTROLS,
        },
        created_at=datetime.now(timezone.utc),
    )
    with Session(get_engine()) as session:
        session.add(assessment)
        session.commit()
        session.refresh(assessment)
    return assessment


# ── Static iOS IPA Security Analyzer ────────────────────────────────────────


def analyze_ipa_bytes(filename: str, raw: bytes, scope_note: str = "", scope_confirmed: bool = False) -> MobileAssessment:
    if not scope_confirmed:
        raise ValueError("Confirm authorization and defined testing scope before analyzing IPA files.")
    if not raw:
        raise ValueError("Uploaded IPA file is empty.")

    sha256 = hashlib.sha256(raw).hexdigest()
    findings: list[dict[str, Any]] = []
    bundle_id = ""
    version_name = ""
    usage_keys: list[str] = []
    files_list: list[str] = []

    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            files_list = zf.namelist()
            plists = [n for n in files_list if re.match(r"^Payload/[^/]+\.app/Info\.plist$", n)]
            if not plists:
                findings.append(
                    _finding(
                        "Missing Payload/*.app/Info.plist",
                        "MEDIUM",
                        "MASVS-CODE-3",
                        "MASTG-TEST-0050",
                        "Could not locate main bundle Info.plist inside IPA archive.",
                        "Verify the uploaded archive is a standard iOS IPA package.",
                    )
                )
            else:
                info = plistlib.loads(zf.read(plists[0]))
                bundle_id = str(info.get("CFBundleIdentifier") or "")
                version_name = str(info.get("CFBundleShortVersionString") or info.get("CFBundleVersion") or "")
                ats = info.get("NSAppTransportSecurity") or {}
                if ats.get("NSAllowsArbitraryLoads"):
                    findings.append(
                        _finding(
                            "App Transport Security (ATS) globally disabled",
                            "HIGH",
                            "MASVS-NETWORK-1",
                            "MASTG-TEST-0063",
                            "NSAllowsArbitraryLoads = true in Info.plist.",
                            "Remove NSAllowsArbitraryLoads and enforce TLS 1.2+ with scoped domain exceptions only if unavoidable.",
                        )
                    )
                if info.get("UIFileSharingEnabled"):
                    findings.append(
                        _finding(
                            "iTunes / Finder File Sharing enabled",
                            "MEDIUM",
                            "MASVS-STORAGE-2",
                            "MASTG-TEST-0053",
                            "UIFileSharingEnabled = true exposes Documents/ directory.",
                            "Disable UIFileSharingEnabled or avoid placing sensitive data in Documents/.",
                        )
                    )
                schemes = info.get("CFBundleURLTypes") or []
                if schemes:
                    findings.append(
                        _finding(
                            f"Custom URL scheme(s) registered ({len(schemes)})",
                            "LOW",
                            "MASVS-PLATFORM-1",
                            "MASTG-TEST-0075",
                            "App registers custom URL schemes that can be invoked by other apps.",
                            "Validate URL parameters strictly and prefer Universal Links for sensitive flows.",
                        )
                    )
                for k in info.keys():
                    if k.endswith("UsageDescription"):
                        usage_keys.append(k)
                        if k == "NSLocationAlwaysUsageDescription" or k == "NSLocationAlwaysAndWhenInUseUsageDescription":
                            findings.append(
                                _finding(
                                    f"Always-on location usage declared: {k}",
                                    "MEDIUM",
                                    "MASVS-PLATFORM-1",
                                    "MASTG-TEST-0069",
                                    f"{k} present in Info.plist.",
                                    "Prefer WhenInUse location permissions unless continuous background tracking is core and consented.",
                                )
                            )

            # Check embedded configs / strings for hardcoded secrets
            for name in [n for n in files_list if n.endswith((".plist", ".json", ".strings", ".txt"))][:40]:
                blob = zf.read(name)[:1_000_000]
                for label, pat, sev in _SECRET_PATTERNS:
                    if pat.search(blob):
                        findings.append(
                            _finding(
                                f"Potential hardcoded secret: {label}",
                                sev,
                                "MASVS-CODE-4",
                                "MASTG-TEST-0052",
                                f"Matched pattern in {name} (value redacted).",
                                "Move secrets to backend services and store session tokens in Keychain.",
                            )
                        )
    except zipfile.BadZipFile as exc:
        raise ValueError("Uploaded file is not a valid IPA/ZIP archive.") from exc

    assessment = MobileAssessment(
        id=uuid.uuid4().hex[:12],
        platform="ios",
        target_name=filename,
        file_sha256=sha256,
        scope_note=scope_note,
        scope_confirmed=True,
        package_name=bundle_id,
        version_name=version_name,
        risk_score=_compute_risk(findings),
        findings_json=findings,
        metadata_json={
            "file_count": len(files_list),
            "size_bytes": len(raw),
            "usage_descriptions": usage_keys,
            "masvs_controls": OWASP_MASVS_CONTROLS,
        },
        created_at=datetime.now(timezone.utc),
    )
    with Session(get_engine()) as session:
        session.add(assessment)
        session.commit()
        session.refresh(assessment)
    return assessment


def assessment_to_dict(a: MobileAssessment) -> dict[str, Any]:
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in a.findings_json or []:
        s = f.get("severity", "INFO")
        sev_counts[s] = sev_counts.get(s, 0) + 1
    return {
        "id": a.id,
        "platform": a.platform,
        "target_name": a.target_name,
        "file_sha256": a.file_sha256,
        "scope_note": a.scope_note,
        "package_name": a.package_name,
        "version_name": a.version_name,
        "risk_score": a.risk_score,
        "severity_counts": sev_counts,
        "findings": a.findings_json,
        "metadata": a.metadata_json,
        "created_at": a.created_at.isoformat() if a.created_at else None,
    }


def list_assessments() -> list[dict[str, Any]]:
    with Session(get_engine()) as session:
        rows = session.exec(select(MobileAssessment).order_by(MobileAssessment.created_at.desc())).all()
        return [assessment_to_dict(r) for r in rows]


def render_assessment_html(a: dict[str, Any]) -> str:
    def e(v: Any) -> str:
        return html.escape("" if v is None else str(v))

    rows = "".join(
        f"<tr><td><strong>{e(f['severity'])}</strong></td><td>{e(f['masvs_id'])}<br><small>{e(f['mastg_id'])}</small></td>"
        f"<td><strong>{e(f['title'])}</strong><br><small>{e(f['evidence'])}</small></td><td>{e(f['remediation'])}</td></tr>"
        for f in (a.get("findings") or [])
    ) or "<tr><td colspan='4'>No findings flagged by static checks.</td></tr>"
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>Mobile Security Report — {e(a['target_name'])}</title>
<style>body{{font-family:-apple-system,Segoe UI,sans-serif;background:#0f172a;color:#f1f5f9;max-width:980px;margin:0 auto;padding:28px}}
h1{{color:#38bdf8}} table{{width:100%;border-collapse:collapse;font-size:13px}} th,td{{border-bottom:1px solid #334155;padding:9px;text-align:left;vertical-align:top}} th{{color:#94a3b8}}</style>
</head><body><h1>OWASP MASVS Security Assessment: {e(a['target_name'])}</h1>
<p>Platform: <strong>{e(a['platform']).upper()}</strong> · Package/Bundle: {e(a['package_name'] or 'N/A')} · Risk Score: <strong>{e(a['risk_score'])}/100</strong> · SHA-256: <code>{e(a['file_sha256'])}</code></p>
<p>Scope: {e(a['scope_note'] or 'Authorized self-owned test binary')}</p>
<table><thead><tr><th>Severity</th><th>MASVS / MASTG</th><th>Finding &amp; Evidence</th><th>Remediation</th></tr></thead><tbody>{rows}</tbody></table></body></html>"""

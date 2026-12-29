"""Automated tests for Mobile Security Testing (APK/IPA static, ADB, MobSF, MASVS) and RBAC."""

from __future__ import annotations

import io
import plistlib
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.database import create_db_and_tables, reset_engine
from app.main import app


@pytest.fixture()
def client(tmp_path: Path):
    reset_engine(f"sqlite:///{(tmp_path / 'mob_test.db').as_posix()}")
    create_db_and_tables()
    with TestClient(app) as tc:
        yield tc


def _make_sample_apk() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "AndroidManifest.xml",
            '<manifest package="com.example.labapp">'
            '<uses-permission android:name="android.permission.READ_SMS"/>'
            '<uses-permission android:name="android.permission.ACCESS_FINE_LOCATION"/>'
            '<application android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true">'
            '<activity android:name=".Main" android:exported="true"/></application></manifest>',
        )
        zf.writestr("res/xml/network_security_config.xml", '<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>')
        zf.writestr("classes.dex", b"http://insecure.example.com/api addJavascriptInterface MODE_WORLD_READABLE")
    return buf.getvalue()


def _make_sample_ipa() -> bytes:
    buf = io.BytesIO()
    plist_bytes = plistlib.dumps(
        {
            "CFBundleIdentifier": "com.example.ioslab",
            "CFBundleShortVersionString": "1.2.3",
            "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
            "UIFileSharingEnabled": True,
            "NSLocationAlwaysAndWhenInUseUsageDescription": "Background demo",
            "CFBundleURLTypes": [{"CFBundleURLSchemes": ["labapp"]}],
        }
    )
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("Payload/LabApp.app/Info.plist", plist_bytes)
    return buf.getvalue()


def test_apk_analysis_and_reports_require_scope(client: TestClient):
    apk = _make_sample_apk()
    # Refused without scope confirmation
    bad = client.post("/api/v1/mobile/analyze/apk", files={"file": ("lab.apk", apk, "application/octet-stream")}, data={"scope_confirmed": "false"})
    assert bad.status_code == 400

    ok = client.post(
        "/api/v1/mobile/analyze/apk",
        files={"file": ("lab.apk", apk, "application/octet-stream")},
        data={"scope_confirmed": "true", "scope_note": "Owned test APK"},
    )
    assert ok.status_code == 201
    data = ok.json()
    assert data["platform"] == "android"
    assert data["package_name"] == "com.example.labapp"
    assert data["risk_score"] >= 50
    titles = " ".join(f["title"] for f in data["findings"])
    assert "debuggable" in titles.lower()
    assert "cleartext" in titles.lower()
    assert "READ_SMS" in titles
    assert "Exported" in titles

    aid = data["id"]
    assert client.get(f"/api/v1/mobile/assessments/{aid}/report.html").status_code == 200
    assert client.get(f"/api/v1/mobile/assessments/{aid}/report.json").status_code == 200
    assert client.delete(f"/api/v1/mobile/assessments/{aid}").status_code == 200


def test_ipa_static_analysis(client: TestClient):
    ipa = _make_sample_ipa()
    r = client.post(
        "/api/v1/mobile/analyze/ipa",
        files={"file": ("lab.ipa", ipa, "application/octet-stream")},
        data={"scope_confirmed": "true", "scope_note": "Owned iOS test IPA"},
    )
    assert r.status_code == 201
    d = r.json()
    assert d["platform"] == "ios"
    assert d["package_name"] == "com.example.ioslab"
    titles = " ".join(f["title"] for f in d["findings"])
    assert "ATS" in titles
    assert "File Sharing" in titles
    assert "Always-on location" in titles


def test_adb_and_mobsf_honest_status(client: TestClient):
    ts = client.get("/api/v1/mobile/tools/status")
    assert ts.status_code == 200
    assert ts.json()["mobsf"]["status"] == "unconfigured"

    bad = client.get("/api/v1/mobile/devices?scope_confirmed=false")
    assert bad.status_code == 400
    res = client.get("/api/v1/mobile/devices?scope_confirmed=true")
    assert res.status_code == 200
    assert "devices" in res.json()


def test_defensive_web_ssrf_and_config_hygiene_redaction(client: TestClient):
    # Loopback blocked without explicit allow_localhost
    bad = client.post("/api/v1/mobile/audit/web", json={"url": "http://127.0.0.1:8000", "scope_confirmed": True, "allow_localhost": False})
    assert bad.status_code == 400
    assert "ssrf" in bad.json()["detail"].lower() or "loopback" in bad.json()["detail"].lower()

    # Scope required
    no_scope = client.post("/api/v1/mobile/audit/web", json={"url": "https://example.org", "scope_confirmed": False})
    assert no_scope.status_code == 400

    # Config scan detects hygiene issues & REDACTS secret values before storing report
    fake_secret = "AKIA" + "1234567890ABCDEF"
    sample_env = f"DEBUG=true\nAWS_KEY={fake_secret}\nrequests_opt=verify=False\nh=hashlib.md5(b'x')\n".encode("utf-8")
    r = client.post(
        "/api/v1/mobile/audit/config",
        files={"file": (".env.sample", sample_env, "text/plain")},
        data={"scope_confirmed": "true", "scope_note": "Unit test hygiene scan"},
    )
    assert r.status_code == 201
    d = r.json()
    assert d["platform"] == "config"
    assert d["risk_score"] >= 50
    joined = str(d["findings"])
    assert "AWS Access Key ID" in joined
    assert "Debug mode" in joined
    assert "TLS verification disabled" in joined
    assert fake_secret not in joined  # NEVER leak raw secret into persisted report!
    assert client.delete(f"/api/v1/mobile/assessments/{d['id']}").status_code == 200


def test_rbac_enforcement_when_keys_configured(client: TestClient, monkeypatch):
    monkeypatch.setenv("VIEWER_API_KEY", "vk-123")
    monkeypatch.setenv("ANALYST_API_KEY", "ak-456")
    monkeypatch.setenv("ADMIN_API_KEY", "mk-789")

    # Missing key -> 401
    assert client.get("/api/v1/mobile/assessments").status_code == 401
    # Viewer can read assessments but cannot scan APK
    assert client.get("/api/v1/mobile/assessments", headers={"X-API-Key": "vk-123"}).status_code == 200
    apk = _make_sample_apk()
    assert (
        client.post(
            "/api/v1/mobile/analyze/apk",
            headers={"X-API-Key": "vk-123"},
            files={"file": ("lab.apk", apk, "application/octet-stream")},
            data={"scope_confirmed": "true"},
        ).status_code
        == 403
    )
    # Analyst can scan APK
    created = client.post(
        "/api/v1/mobile/analyze/apk",
        headers={"X-API-Key": "ak-456"},
        files={"file": ("lab.apk", apk, "application/octet-stream")},
        data={"scope_confirmed": "true"},
    )
    assert created.status_code == 201
    aid = created.json()["id"]
    # Analyst cannot delete (admin required)
    assert client.delete(f"/api/v1/mobile/assessments/{aid}", headers={"X-API-Key": "ak-456"}).status_code == 403
    # Admin can delete
    assert client.delete(f"/api/v1/mobile/assessments/{aid}", headers={"X-API-Key": "mk-789"}).status_code == 200

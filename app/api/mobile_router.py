"""Authorized Mobile Security Testing API (ADB, APK/IPA static, MASVS, MobSF & Reports)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel
from sqlmodel import Session

from app.core.auth import require_role
from app.core.database import get_engine
from app.db.models import MobileAssessment
from app.services.defensive_audit_service import audit_web_posture, scan_config_bytes
from app.services.mobile_security_service import (
    OWASP_MASVS_CONTROLS,
    analyze_apk_bytes,
    analyze_ipa_bytes,
    assessment_to_dict,
    list_adb_devices,
    list_assessments,
    mobsf_status,
    render_assessment_html,
)

router = APIRouter(prefix="/api/v1/mobile", tags=["Mobile Security Testing"])


@router.get("/masvs", summary="List OWASP MASVS v2.0 control reference checklist")
def get_masvs() -> dict[str, Any]:
    return {"count": len(OWASP_MASVS_CONTROLS), "controls": OWASP_MASVS_CONTROLS}


@router.get("/tools/status", summary="Check ADB and optional MobSF availability")
def tools_status() -> dict[str, Any]:
    import shutil
    return {
        "adb_installed": shutil.which("adb") is not None,
        "keytool_installed": shutil.which("keytool") is not None,
        "openssl_installed": shutil.which("openssl") is not None,
        "mobsf": mobsf_status(),
    }


@router.get("/devices", summary="Detect authorized connected Android devices via ADB")
def detect_devices(
    scope_confirmed: bool = False,
    _principal: dict[str, str] = Depends(require_role("analyst")),
) -> dict[str, Any]:
    try:
        return list_adb_devices(scope_confirmed=scope_confirmed)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/analyze/apk", status_code=201, summary="Run static OWASP MASVS security analysis on an APK file")
async def scan_apk(
    file: UploadFile = File(...),
    scope_confirmed: bool = Form(False),
    scope_note: str = Form(""),
    _principal: dict[str, str] = Depends(require_role("analyst")),
) -> dict[str, Any]:
    raw = await file.read()
    try:
        assessment = analyze_apk_bytes(file.filename or "app.apk", raw, scope_note=scope_note, scope_confirmed=scope_confirmed)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return assessment_to_dict(assessment)


@router.post("/analyze/ipa", status_code=201, summary="Run static OWASP MASVS security analysis on an IPA file")
async def scan_ipa(
    file: UploadFile = File(...),
    scope_confirmed: bool = Form(False),
    scope_note: str = Form(""),
    _principal: dict[str, str] = Depends(require_role("analyst")),
) -> dict[str, Any]:
    raw = await file.read()
    try:
        assessment = analyze_ipa_bytes(file.filename or "app.ipa", raw, scope_note=scope_note, scope_confirmed=scope_confirmed)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return assessment_to_dict(assessment)


class WebAuditReq(BaseModel):
    url: str
    scope_confirmed: bool = False
    scope_note: str = ""
    allow_localhost: bool = False


@router.post("/audit/web", status_code=201, summary="Passive read-only Web/TLS/Cookie/CORS security posture audit")
def scan_web_posture(
    body: WebAuditReq,
    _principal: dict[str, str] = Depends(require_role("analyst")),
) -> dict[str, Any]:
    try:
        assessment = audit_web_posture(
            body.url,
            scope_confirmed=body.scope_confirmed,
            scope_note=body.scope_note,
            allow_localhost=body.allow_localhost,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Target unreachable: {exc}") from exc
    return assessment_to_dict(assessment)


@router.post("/audit/config", status_code=201, summary="Static hygiene & redacted secret scan for uploaded config/source files")
async def scan_config_upload(
    file: UploadFile = File(...),
    scope_confirmed: bool = Form(False),
    scope_note: str = Form(""),
    _principal: dict[str, str] = Depends(require_role("analyst")),
) -> dict[str, Any]:
    raw = await file.read()
    try:
        assessment = scan_config_bytes(file.filename or "config.txt", raw, scope_note=scope_note, scope_confirmed=scope_confirmed)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return assessment_to_dict(assessment)


@router.get("/assessments", summary="List persisted mobile vulnerability assessments")
def get_assessments(_principal: dict[str, str] = Depends(require_role("viewer"))) -> dict[str, Any]:
    items = list_assessments()
    return {"count": len(items), "items": items}


@router.get("/assessments/{assessment_id}", summary="Get one mobile security assessment")
def get_one_assessment(assessment_id: str, _principal: dict[str, str] = Depends(require_role("viewer"))) -> dict[str, Any]:
    with Session(get_engine()) as session:
        row = session.get(MobileAssessment, assessment_id)
        if not row:
            raise HTTPException(status_code=404, detail="Assessment not found.")
        return assessment_to_dict(row)


@router.get("/assessments/{assessment_id}/report.html", response_class=HTMLResponse, summary="Download HTML vulnerability report")
def get_assessment_html(assessment_id: str) -> HTMLResponse:
    with Session(get_engine()) as session:
        row = session.get(MobileAssessment, assessment_id)
        if not row:
            raise HTTPException(status_code=404, detail="Assessment not found.")
        data = assessment_to_dict(row)
    return HTMLResponse(content=render_assessment_html(data))


@router.get("/assessments/{assessment_id}/report.json", summary="Download JSON vulnerability report")
def get_assessment_json(assessment_id: str) -> JSONResponse:
    with Session(get_engine()) as session:
        row = session.get(MobileAssessment, assessment_id)
        if not row:
            raise HTTPException(status_code=404, detail="Assessment not found.")
        return JSONResponse(
            content=assessment_to_dict(row),
            headers={"Content-Disposition": f'attachment; filename="mobile_assessment_{assessment_id}.json"'},
        )


@router.delete("/assessments/{assessment_id}", summary="Delete a vulnerability assessment report")
def delete_assessment(assessment_id: str, _principal: dict[str, str] = Depends(require_role("admin"))) -> dict[str, Any]:
    with Session(get_engine()) as session:
        row = session.get(MobileAssessment, assessment_id)
        if not row:
            raise HTTPException(status_code=404, detail="Assessment not found.")
        session.delete(row)
        session.commit()
    return {"deleted": True, "id": assessment_id}

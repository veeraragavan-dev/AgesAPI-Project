from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status

from app.config import get_settings
from app.database import get_db
from app.schemas import AiAnalyzeScanRequest, AiAnalyzeVulnerabilityRequest, AiChatRequest
from app.security import get_current_user, parse_object_id
from app.services.ai_service import (
    analyze_scan_summary,
    analyze_vulnerability,
    chat_with_assistant,
)

router = APIRouter(prefix="/ai", tags=["AI Security Analysis"])


@router.get("/status")
async def ai_status(current_user=Depends(get_current_user)):
    settings = get_settings()
    return {
        "llm_configured": settings.ai_configured,
        "provider": settings.ai_provider if settings.ai_configured else "builtin_rule_based",
        "model": (
            (settings.gemini_model if settings.ai_provider == "gemini" else settings.ai_model)
            if settings.ai_configured
            else "aegis-builtin-analyzer"
        ),
    }


@router.post("/analyze-vulnerability")
async def ai_analyze_vulnerability(
    payload: AiAnalyzeVulnerabilityRequest,
    current_user=Depends(get_current_user),
):
    db = get_db()
    user_id = str(current_user["_id"])
    oid = parse_object_id(payload.vulnerability_id, "vulnerability")
    vuln = await db.vulnerabilities.find_one({"_id": oid, "user_id": user_id})
    if not vuln:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability not found.")

    analysis = await analyze_vulnerability(vuln)
    analysis["analyzed_at"] = datetime.now(timezone.utc).isoformat()
    await db.vulnerabilities.update_one(
        {"_id": oid, "user_id": user_id},
        {"$set": {"ai_analysis": analysis, "updated_at": datetime.now(timezone.utc)}},
    )
    return {"vulnerability_id": payload.vulnerability_id, "analysis": analysis}


@router.post("/analyze-scan")
async def ai_analyze_scan(payload: AiAnalyzeScanRequest, current_user=Depends(get_current_user)):
    db = get_db()
    user_id = str(current_user["_id"])
    oid = parse_object_id(payload.scan_id, "scan")
    scan = await db.scans.find_one({"_id": oid, "user_id": user_id})
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    vulns = []
    async for v in db.vulnerabilities.find({"scan_id": payload.scan_id, "user_id": user_id}).limit(50):
        vulns.append(v)

    analysis = await analyze_scan_summary(scan, vulns)
    analysis["analyzed_at"] = datetime.now(timezone.utc).isoformat()
    await db.scans.update_one(
        {"_id": oid, "user_id": user_id},
        {"$set": {"ai_summary": analysis}},
    )
    return {"scan_id": payload.scan_id, "analysis": analysis}


@router.post("/chat")
async def ai_chat(payload: AiChatRequest, current_user=Depends(get_current_user)):
    db = get_db()
    user_id = str(current_user["_id"])
    query = {"user_id": user_id}
    if payload.vulnerability_id:
        oid = parse_object_id(payload.vulnerability_id, "vulnerability")
        query["_id"] = oid
    elif payload.scan_id:
        query["scan_id"] = payload.scan_id

    context_findings = []
    async for v in db.vulnerabilities.find(query).sort("created_at", -1).limit(20):
        context_findings.append(v)

    history = [{"role": m.role, "content": m.content} for m in payload.history]
    result = await chat_with_assistant(payload.message, history, context_findings)
    return result

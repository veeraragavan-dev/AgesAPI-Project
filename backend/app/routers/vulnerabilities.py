from datetime import datetime, timezone
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, status

from app.database import get_db
from app.schemas import VulnerabilityStatusUpdate
from app.security import get_current_user, parse_object_id

router = APIRouter(prefix="/vulnerabilities", tags=["Vulnerabilities"])

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _serialize_vuln(doc: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": str(doc["_id"]),
        "api_id": doc.get("api_id"),
        "api_name": doc.get("api_name", ""),
        "scan_id": doc.get("scan_id"),
        "title": doc.get("title", ""),
        "category": doc.get("category", ""),
        "severity": doc.get("severity", "info"),
        "owasp_category": doc.get("owasp_category", ""),
        "cwe": doc.get("cwe"),
        "endpoint": doc.get("endpoint", ""),
        "method": doc.get("method", "GET"),
        "description": doc.get("description", ""),
        "evidence": doc.get("evidence", ""),
        "remediation": doc.get("remediation", ""),
        "source": doc.get("source", ""),
        "status": doc.get("status", "open"),
        "notes": doc.get("notes", ""),
        "ai_analysis": doc.get("ai_analysis"),
        "created_at": doc.get("created_at"),
        "updated_at": doc.get("updated_at"),
    }


@router.get("")
async def list_vulnerabilities(
    severity: Optional[str] = None,
    status_filter: Optional[str] = None,
    scan_id: Optional[str] = None,
    api_id: Optional[str] = None,
    current_user=Depends(get_current_user),
):
    db = get_db()
    query: Dict[str, Any] = {"user_id": str(current_user["_id"])}
    if severity:
        query["severity"] = severity.lower()
    if status_filter:
        query["status"] = status_filter.lower()
    if scan_id:
        query["scan_id"] = scan_id
    if api_id:
        query["api_id"] = api_id

    items = []
    async for doc in db.vulnerabilities.find(query).sort("created_at", -1).limit(300):
        items.append(_serialize_vuln(doc))
    items.sort(key=lambda x: SEV_ORDER.get(x["severity"], 9))
    return {"vulnerabilities": items}


@router.get("/{vuln_id}")
async def get_vulnerability(vuln_id: str, current_user=Depends(get_current_user)):
    db = get_db()
    oid = parse_object_id(vuln_id, "vulnerability")
    doc = await db.vulnerabilities.find_one({"_id": oid, "user_id": str(current_user["_id"])})
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability not found.")
    return {"vulnerability": _serialize_vuln(doc)}


@router.patch("/{vuln_id}")
async def update_vulnerability_status(
    vuln_id: str,
    payload: VulnerabilityStatusUpdate,
    current_user=Depends(get_current_user),
):
    db = get_db()
    oid = parse_object_id(vuln_id, "vulnerability")
    user_id = str(current_user["_id"])
    existing = await db.vulnerabilities.find_one({"_id": oid, "user_id": user_id})
    if not existing:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vulnerability not found.")

    updates: Dict[str, Any] = {
        "status": payload.status,
        "updated_at": datetime.now(timezone.utc),
    }
    if payload.notes is not None:
        updates["notes"] = payload.notes.strip()

    await db.vulnerabilities.update_one({"_id": oid, "user_id": user_id}, {"$set": updates})
    updated = await db.vulnerabilities.find_one({"_id": oid, "user_id": user_id})
    return {"vulnerability": _serialize_vuln(updated)}

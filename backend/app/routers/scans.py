from datetime import datetime, timezone
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, status

from app.database import get_db
from app.schemas import ScanCreateRequest
from app.security import decrypt_secret, get_current_user, parse_object_id
from app.services.scanner import run_security_scan
from app.services.zap_client import ZapClient

router = APIRouter(prefix="/scans", tags=["Security Scanner"])


def _serialize_scan(doc: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": str(doc["_id"]),
        "api_id": doc.get("api_id"),
        "api_name": doc.get("api_name", ""),
        "target_url": doc.get("target_url", ""),
        "method": doc.get("method", "GET"),
        "status": doc.get("status", "completed"),
        "use_zap": bool(doc.get("use_zap", False)),
        "checks_requested": doc.get("checks_requested", []),
        "checks_executed": doc.get("checks_executed", []),
        "probe_summary": doc.get("probe_summary", {}),
        "severity_counts": doc.get("severity_counts", {}),
        "total_findings": doc.get("total_findings", 0),
        "risk_score": doc.get("risk_score", 0),
        "security_grade": doc.get("security_grade", "A"),
        "error_message": doc.get("error_message"),
        "created_at": doc.get("created_at"),
        "completed_at": doc.get("completed_at"),
    }


@router.get("/zap-status")
async def get_zap_status(current_user=Depends(get_current_user)):
    client = ZapClient()
    return await client.check_status()


@router.post("", status_code=status.HTTP_201_CREATED)
async def start_scan(payload: ScanCreateRequest, current_user=Depends(get_current_user)):
    if not payload.authorized_confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You must confirm that you have explicit authorization to test this target API.",
        )

    db = get_db()
    user_id = str(current_user["_id"])
    api_oid = parse_object_id(payload.api_id, "API")
    api_doc = await db.apis.find_one({"_id": api_oid, "user_id": user_id})
    if not api_doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target API not found.")

    now = datetime.now(timezone.utc)
    auth_cfg = api_doc.get("auth") or {}
    decrypted_secret = decrypt_secret(auth_cfg.get("encrypted_secret"))

    scan_doc: Dict[str, Any] = {
        "user_id": user_id,
        "api_id": str(api_oid),
        "api_name": api_doc.get("name", ""),
        "target_url": api_doc.get("url", ""),
        "method": api_doc.get("method", "GET"),
        "status": "running",
        "use_zap": payload.use_zap,
        "checks_requested": payload.checks,
        "checks_executed": [],
        "probe_summary": {},
        "severity_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "total_findings": 0,
        "risk_score": 0,
        "security_grade": "A",
        "error_message": None,
        "created_at": now,
        "completed_at": None,
    }
    res = await db.scans.insert_one(scan_doc)
    scan_id = str(res.inserted_id)

    try:
        result = await run_security_scan(
            api_doc=api_doc,
            checks=payload.checks,
            use_zap=payload.use_zap,
            decrypted_secret=decrypted_secret,
            sample_jwt=payload.sample_jwt,
        )
    except ValueError as exc:
        await db.scans.update_one(
            {"_id": res.inserted_id},
            {
                "$set": {
                    "status": "failed",
                    "error_message": str(exc),
                    "completed_at": datetime.now(timezone.utc),
                }
            },
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except Exception as exc:
        await db.scans.update_one(
            {"_id": res.inserted_id},
            {
                "$set": {
                    "status": "failed",
                    "error_message": str(exc)[:300],
                    "completed_at": datetime.now(timezone.utc),
                }
            },
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Scan execution failed: {str(exc)[:200]}",
        )

    # Persist real vulnerability findings
    saved_vulns = []
    for f in result["findings"]:
        v_doc = {
            "user_id": user_id,
            "api_id": str(api_oid),
            "api_name": api_doc.get("name", ""),
            "scan_id": scan_id,
            "title": f["title"],
            "category": f.get("category", "general"),
            "severity": f.get("severity", "info"),
            "owasp_category": f.get("owasp_category", ""),
            "cwe": f.get("cwe"),
            "endpoint": f.get("endpoint", api_doc.get("url", "")),
            "method": f.get("method", api_doc.get("method", "GET")),
            "description": f.get("description", ""),
            "evidence": f.get("evidence", ""),
            "remediation": f.get("remediation", ""),
            "source": f.get("source", "aegis_httpx_audit"),
            "status": "open",
            "notes": "",
            "ai_analysis": None,
            "created_at": result["completed_at"],
            "updated_at": result["completed_at"],
        }
        v_res = await db.vulnerabilities.insert_one(v_doc)
        v_doc["id"] = str(v_res.inserted_id)
        v_doc.pop("_id", None)
        saved_vulns.append(v_doc)

    update_fields = {
        "status": "completed",
        "checks_executed": result["checks_executed"],
        "probe_summary": result["probe_summary"],
        "severity_counts": result["severity_counts"],
        "total_findings": result["total_findings"],
        "risk_score": result["risk_score"],
        "security_grade": result["security_grade"],
        "completed_at": result["completed_at"],
    }
    await db.scans.update_one({"_id": res.inserted_id}, {"$set": update_fields})

    await db.apis.update_one(
        {"_id": api_oid, "user_id": user_id},
        {
            "$set": {
                "last_scan_at": result["completed_at"],
                "last_grade": result["security_grade"],
                "last_risk_score": result["risk_score"],
                "authorized_target": True,
                "updated_at": result["completed_at"],
            }
        },
    )

    crit = result["severity_counts"].get("critical", 0)
    high = result["severity_counts"].get("high", 0)
    notif_sev = "critical" if crit > 0 else "high" if high > 0 else "info"
    await db.notifications.insert_one(
        {
            "user_id": user_id,
            "title": f"Scan completed: {api_doc.get('name', 'API')} (Grade {result['security_grade']})",
            "message": (
                f"Found {result['total_findings']} issue(s) "
                f"({crit} critical, {high} high) on {api_doc.get('url')}."
            ),
            "severity": notif_sev,
            "read": False,
            "created_at": result["completed_at"],
        }
    )

    completed_doc = await db.scans.find_one({"_id": res.inserted_id})
    return {
        "scan": _serialize_scan(completed_doc),
        "vulnerabilities": saved_vulns,
    }


@router.get("")
async def list_scans(api_id: str | None = None, current_user=Depends(get_current_user)):
    db = get_db()
    query: Dict[str, Any] = {"user_id": str(current_user["_id"])}
    if api_id:
        query["api_id"] = api_id
    items = []
    async for s in db.scans.find(query).sort("created_at", -1).limit(100):
        items.append(_serialize_scan(s))
    return {"scans": items}


@router.get("/{scan_id}")
async def get_scan_detail(scan_id: str, current_user=Depends(get_current_user)):
    db = get_db()
    oid = parse_object_id(scan_id, "scan")
    user_id = str(current_user["_id"])
    scan = await db.scans.find_one({"_id": oid, "user_id": user_id})
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    vulns = []
    async for v in db.vulnerabilities.find({"scan_id": scan_id, "user_id": user_id}).sort("created_at", -1):
        vulns.append(
            {
                "id": str(v["_id"]),
                "api_id": v.get("api_id"),
                "api_name": v.get("api_name", ""),
                "scan_id": v.get("scan_id"),
                "title": v.get("title", ""),
                "category": v.get("category", ""),
                "severity": v.get("severity", "info"),
                "owasp_category": v.get("owasp_category", ""),
                "cwe": v.get("cwe"),
                "endpoint": v.get("endpoint", ""),
                "method": v.get("method", "GET"),
                "description": v.get("description", ""),
                "evidence": v.get("evidence", ""),
                "remediation": v.get("remediation", ""),
                "source": v.get("source", ""),
                "status": v.get("status", "open"),
                "notes": v.get("notes", ""),
                "ai_analysis": v.get("ai_analysis"),
                "created_at": v.get("created_at"),
            }
        )
    return {"scan": _serialize_scan(scan), "vulnerabilities": vulns}


@router.delete("/{scan_id}")
async def delete_scan(scan_id: str, current_user=Depends(get_current_user)):
    db = get_db()
    oid = parse_object_id(scan_id, "scan")
    user_id = str(current_user["_id"])
    res = await db.scans.delete_one({"_id": oid, "user_id": user_id})
    if res.deleted_count == 0:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    await db.vulnerabilities.delete_many({"scan_id": scan_id, "user_id": user_id})
    return {"message": "Scan and associated findings deleted."}

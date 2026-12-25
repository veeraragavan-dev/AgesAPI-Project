import os
from datetime import datetime, timezone

from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse

from app.database import get_db
from app.schemas import ReportGenerateRequest
from app.security import get_current_user, parse_object_id
from app.services.ai_service import analyze_scan_summary
from app.services.pdf_service import generate_scan_pdf_report

router = APIRouter(prefix="/reports", tags=["PDF Reports"])


def _serialize_report(doc):
    return {
        "id": str(doc["_id"]),
        "scan_id": doc.get("scan_id"),
        "api_id": doc.get("api_id"),
        "api_name": doc.get("api_name", ""),
        "title": doc.get("title", ""),
        "target_url": doc.get("target_url", ""),
        "security_grade": doc.get("security_grade", "A"),
        "risk_score": doc.get("risk_score", 0),
        "total_findings": doc.get("total_findings", 0),
        "file_size_bytes": doc.get("file_size_bytes", 0),
        "created_at": doc.get("created_at"),
    }


@router.get("")
async def list_reports(current_user=Depends(get_current_user)):
    db = get_db()
    items = []
    async for doc in db.reports.find({"user_id": str(current_user["_id"])}).sort("created_at", -1):
        items.append(_serialize_report(doc))
    return {"reports": items}


@router.post("/generate", status_code=status.HTTP_201_CREATED)
async def generate_report(payload: ReportGenerateRequest, current_user=Depends(get_current_user)):
    db = get_db()
    user_id = str(current_user["_id"])
    scan_oid = parse_object_id(payload.scan_id, "scan")
    scan = await db.scans.find_one({"_id": scan_oid, "user_id": user_id})
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    api_doc = None
    if scan.get("api_id") and ObjectId.is_valid(scan["api_id"]):
        api_doc = await db.apis.find_one({"_id": ObjectId(scan["api_id"]), "user_id": user_id})
    api_doc = api_doc or {"name": scan.get("api_name", "API"), "environment": "N/A"}

    vulns = []
    async for v in db.vulnerabilities.find({"scan_id": payload.scan_id, "user_id": user_id}).sort("created_at", -1):
        vulns.append(v)

    ai_summary_text = None
    if payload.include_ai_summary:
        cached = scan.get("ai_summary")
        if isinstance(cached, dict) and cached.get("summary"):
            ai_summary_text = cached["summary"]
        else:
            ai_res = await analyze_scan_summary(scan, vulns)
            ai_summary_text = ai_res.get("summary")

    report_oid = ObjectId()
    report_title = (payload.title or f"{api_doc.get('name', 'API')} Security Assessment Report").strip()
    file_path = generate_scan_pdf_report(
        report_id=str(report_oid),
        title=report_title,
        user=current_user,
        api_doc=api_doc,
        scan=scan,
        vulnerabilities=vulns,
        ai_summary=ai_summary_text,
    )
    file_size = os.path.getsize(file_path) if os.path.exists(file_path) else 0

    now = datetime.now(timezone.utc)
    report_doc = {
        "_id": report_oid,
        "user_id": user_id,
        "scan_id": payload.scan_id,
        "api_id": scan.get("api_id"),
        "api_name": api_doc.get("name", ""),
        "title": report_title,
        "target_url": scan.get("target_url", ""),
        "security_grade": scan.get("security_grade", "A"),
        "risk_score": scan.get("risk_score", 0),
        "total_findings": len(vulns),
        "file_path": file_path,
        "file_size_bytes": file_size,
        "created_at": now,
    }
    await db.reports.insert_one(report_doc)
    return {"report": _serialize_report(report_doc)}


@router.get("/{report_id}/download")
async def download_report(report_id: str, current_user=Depends(get_current_user)):
    db = get_db()
    oid = parse_object_id(report_id, "report")
    doc = await db.reports.find_one({"_id": oid, "user_id": str(current_user["_id"])})
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")

    file_path = doc.get("file_path", "")
    if not file_path or not os.path.exists(file_path):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Generated PDF file is no longer available on disk. Please regenerate it.",
        )
    safe_name = f"AegisAPI_Report_{report_id[-6:]}.pdf"
    return FileResponse(file_path, media_type="application/pdf", filename=safe_name)


@router.delete("/{report_id}")
async def delete_report(report_id: str, current_user=Depends(get_current_user)):
    db = get_db()
    oid = parse_object_id(report_id, "report")
    user_id = str(current_user["_id"])
    doc = await db.reports.find_one({"_id": oid, "user_id": user_id})
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
    file_path = doc.get("file_path")
    if file_path and os.path.exists(file_path):
        try:
            os.remove(file_path)
        except OSError:
            pass
    await db.reports.delete_one({"_id": oid, "user_id": user_id})
    return {"message": "Report deleted."}

from fastapi import APIRouter, Depends

from app.database import get_db
from app.security import get_current_user

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/stats")
async def get_dashboard_stats(current_user=Depends(get_current_user)):
    db = get_db()
    user_id = str(current_user["_id"])

    total_apis = await db.apis.count_documents({"user_id": user_id})
    total_scans = await db.scans.count_documents({"user_id": user_id})

    # Distinct APIs scanned
    scanned_api_ids = await db.scans.distinct("api_id", {"user_id": user_id, "status": "completed"})
    total_apis_scanned = len(scanned_api_ids)

    # Vulnerability counts (only open/in_review for active posture, plus total)
    vuln_pipeline = [
        {"$match": {"user_id": user_id, "status": {"$in": ["open", "in_review"]}}},
        {"$group": {"_id": "$severity", "count": {"$sum": 1}}},
    ]
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    async for row in db.vulnerabilities.aggregate(vuln_pipeline):
        key = str(row["_id"] or "info").lower()
        if key in sev_counts:
            sev_counts[key] = row["count"]

    total_vulnerabilities = sum(sev_counts.values())
    critical_issues = sev_counts["critical"]

    # Secure APIs: scanned APIs whose latest completed scan has 0 critical and 0 high findings
    secure_apis = 0
    for api_id in scanned_api_ids:
        latest = await db.scans.find_one(
            {"user_id": user_id, "api_id": api_id, "status": "completed"},
            sort=[("created_at", -1)],
        )
        if latest:
            sc = latest.get("severity_counts", {})
            if sc.get("critical", 0) == 0 and sc.get("high", 0) == 0:
                secure_apis += 1

    # Recent scans (up to 6)
    recent_scans = []
    cursor = db.scans.find({"user_id": user_id}).sort("created_at", -1).limit(6)
    async for s in cursor:
        recent_scans.append(
            {
                "id": str(s["_id"]),
                "api_id": s.get("api_id"),
                "api_name": s.get("api_name", "API"),
                "target_url": s.get("target_url", ""),
                "status": s.get("status", "completed"),
                "security_grade": s.get("security_grade", "A"),
                "risk_score": s.get("risk_score", 0),
                "total_findings": s.get("total_findings", 0),
                "severity_counts": s.get("severity_counts", {}),
                "created_at": s.get("created_at"),
            }
        )

    # Latest alerts (unread/recent notifications + critical/high findings)
    latest_alerts = []
    notif_cursor = db.notifications.find({"user_id": user_id}).sort("created_at", -1).limit(6)
    async for n in notif_cursor:
        latest_alerts.append(
            {
                "id": str(n["_id"]),
                "title": n.get("title", ""),
                "message": n.get("message", ""),
                "severity": n.get("severity", "info"),
                "read": n.get("read", False),
                "created_at": n.get("created_at"),
            }
        )

    distribution = [
        {"name": "Critical", "value": sev_counts["critical"], "key": "critical"},
        {"name": "High", "value": sev_counts["high"], "key": "high"},
        {"name": "Medium", "value": sev_counts["medium"], "key": "medium"},
        {"name": "Low", "value": sev_counts["low"], "key": "low"},
        {"name": "Info", "value": sev_counts["info"], "key": "info"},
    ]

    # Category breakdown for bar chart
    cat_pipeline = [
        {"$match": {"user_id": user_id, "status": {"$in": ["open", "in_review"]}}},
        {"$group": {"_id": "$category", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
        {"$limit": 6},
    ]
    categories = []
    async for row in db.vulnerabilities.aggregate(cat_pipeline):
        categories.append({"category": str(row["_id"] or "other").replace("_", " ").title(), "count": row["count"]})

    return {
        "kpis": {
            "total_apis": total_apis,
            "total_apis_scanned": total_apis_scanned,
            "total_scans": total_scans,
            "total_vulnerabilities": total_vulnerabilities,
            "critical_issues": critical_issues,
            "secure_apis": secure_apis,
        },
        "severity_counts": sev_counts,
        "vulnerability_distribution": distribution,
        "category_breakdown": categories,
        "latest_alerts": latest_alerts,
        "recent_scans": recent_scans,
    }

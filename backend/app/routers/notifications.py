from fastapi import APIRouter, Depends, HTTPException, status

from app.database import get_db
from app.security import get_current_user, parse_object_id

router = APIRouter(prefix="/notifications", tags=["Notifications"])


@router.get("")
async def list_notifications(current_user=Depends(get_current_user)):
    db = get_db()
    user_id = str(current_user["_id"])
    items = []
    async for n in db.notifications.find({"user_id": user_id}).sort("created_at", -1).limit(30):
        items.append(
            {
                "id": str(n["_id"]),
                "title": n.get("title", ""),
                "message": n.get("message", ""),
                "severity": n.get("severity", "info"),
                "read": bool(n.get("read", False)),
                "created_at": n.get("created_at"),
            }
        )
    unread = await db.notifications.count_documents({"user_id": user_id, "read": False})
    return {"notifications": items, "unread_count": unread}


@router.patch("/{notif_id}/read")
async def mark_read(notif_id: str, current_user=Depends(get_current_user)):
    db = get_db()
    oid = parse_object_id(notif_id, "notification")
    res = await db.notifications.update_one(
        {"_id": oid, "user_id": str(current_user["_id"])},
        {"$set": {"read": True}},
    )
    if res.matched_count == 0:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found.")
    return {"message": "Marked as read."}


@router.post("/read-all")
async def mark_all_read(current_user=Depends(get_current_user)):
    db = get_db()
    await db.notifications.update_many(
        {"user_id": str(current_user["_id"]), "read": False},
        {"$set": {"read": True}},
    )
    return {"message": "All notifications marked as read."}

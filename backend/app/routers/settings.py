from datetime import datetime, timezone

from fastapi import APIRouter, Depends

from app.config import get_settings
from app.database import get_db
from app.schemas import UpdateSettingsRequest
from app.security import get_current_user, serialize_user
from app.services.zap_client import ZapClient

router = APIRouter(prefix="/settings", tags=["Settings"])


@router.get("")
async def get_settings_info(current_user=Depends(get_current_user)):
    settings = get_settings()
    zap_status = await ZapClient().check_status()
    db_ok = True
    try:
        from app.database import get_db
        await get_db().command("ping")
    except Exception:
        db_ok = False
    return {
        "user": serialize_user(current_user),
        "system": {
            "app_name": settings.app_name,
            "environment": settings.environment,
            "allow_local_targets": settings.allow_local_targets,
            "ai_configured": settings.ai_configured,
            "ai_provider": settings.ai_provider if settings.ai_configured else "builtin_rule_based",
            "ai_model": (
                (settings.gemini_model if settings.ai_provider == "gemini" else settings.ai_model)
                if settings.ai_configured
                else "aegis-builtin-analyzer"
            ),
            "zap": zap_status,
            "database": settings.mongodb_db,
            "database_connected": db_ok,
        },
    }


@router.put("")
async def update_settings(payload: UpdateSettingsRequest, current_user=Depends(get_current_user)):
    db = get_db()
    updates = {"updated_at": datetime.now(timezone.utc)}
    if payload.name is not None:
        updates["name"] = payload.name.strip()
    if payload.organization is not None:
        updates["organization"] = payload.organization.strip()
    if payload.preferences is not None:
        updates["preferences"] = payload.preferences.model_dump()

    await db.users.update_one({"_id": current_user["_id"]}, {"$set": updates})
    updated = await db.users.find_one({"_id": current_user["_id"]})
    return {"user": serialize_user(updated), "message": "Settings saved."}

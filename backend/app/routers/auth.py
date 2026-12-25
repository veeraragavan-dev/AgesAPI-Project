from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from pymongo.errors import DuplicateKeyError

from app.database import get_db
from app.schemas import ChangePasswordRequest, LoginRequest, RegisterRequest
from app.security import (
    create_access_token,
    get_current_user,
    hash_password,
    serialize_user,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register(payload: RegisterRequest):
    db = get_db()
    email = payload.email.lower().strip()

    existing = await db.users.find_one({"email": email})
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    now = datetime.now(timezone.utc)
    user_doc = {
        "name": payload.name.strip(),
        "email": email,
        "password_hash": hash_password(payload.password),
        "organization": (payload.organization or "").strip(),
        "role": "analyst",
        "preferences": {
            "auto_ai_summary": True,
            "email_alerts": False,
            "default_scan_mode": "standard",
            "zap_enabled": False,
        },
        "created_at": now,
        "updated_at": now,
    }

    try:
        res = await db.users.insert_one(user_doc)
    except DuplicateKeyError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    user_doc["_id"] = res.inserted_id
    user_id = str(res.inserted_id)

    await db.notifications.insert_one(
        {
            "user_id": user_id,
            "title": "Welcome to AegisAPI",
            "message": "Register an authorized API in API Management to run your first non-destructive security scan.",
            "severity": "info",
            "read": False,
            "created_at": now,
        }
    )

    token = create_access_token(user_id, email)
    return {"access_token": token, "token_type": "bearer", "user": serialize_user(user_doc)}


@router.post("/login")
async def login(payload: LoginRequest):
    db = get_db()
    email = payload.email.lower().strip()
    user = await db.users.find_one({"email": email})
    if not user or not verify_password(payload.password, user.get("password_hash", "")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )
    token = create_access_token(str(user["_id"]), email)
    return {"access_token": token, "token_type": "bearer", "user": serialize_user(user)}


@router.get("/me")
async def me(current_user=Depends(get_current_user)):
    return {"user": serialize_user(current_user)}


@router.post("/change-password")
async def change_password(payload: ChangePasswordRequest, current_user=Depends(get_current_user)):
    if not verify_password(payload.current_password, current_user.get("password_hash", "")):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect.",
        )
    if payload.current_password == payload.new_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be different from your current password.",
        )
    db = get_db()
    await db.users.update_one(
        {"_id": current_user["_id"]},
        {
            "$set": {
                "password_hash": hash_password(payload.new_password),
                "updated_at": datetime.now(timezone.utc),
            }
        },
    )
    return {"message": "Password updated successfully."}

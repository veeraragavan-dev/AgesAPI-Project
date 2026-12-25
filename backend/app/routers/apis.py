from datetime import datetime, timezone
from typing import Any, Dict

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status

from app.database import get_db
from app.schemas import ApiCreateRequest, ApiUpdateRequest
from app.security import encrypt_secret, get_current_user, mask_secret, parse_object_id
from app.services.scanner import parse_openapi_spec

router = APIRouter(prefix="/apis", tags=["API Management"])


def _serialize_api(doc: Dict[str, Any]) -> Dict[str, Any]:
    auth = doc.get("auth") or {}
    has_secret = bool(auth.get("encrypted_secret"))
    openapi = doc.get("openapi")
    return {
        "id": str(doc["_id"]),
        "name": doc.get("name", ""),
        "url": doc.get("url", ""),
        "method": doc.get("method", "GET"),
        "description": doc.get("description", ""),
        "environment": doc.get("environment", "staging"),
        "authorized_target": bool(doc.get("authorized_target", False)),
        "tags": doc.get("tags", []),
        "auth": {
            "type": auth.get("type", "none"),
            "header_name": auth.get("header_name", "Authorization"),
            "has_secret": has_secret,
            "secret_preview": mask_secret(has_secret),
        },
        "openapi": (
            {
                "spec_version": openapi.get("spec_version"),
                "title": openapi.get("title"),
                "endpoint_count": openapi.get("endpoint_count", 0),
                "security_schemes": openapi.get("security_schemes", []),
                "uploaded_at": openapi.get("uploaded_at"),
                "endpoints": openapi.get("endpoints", [])[:25],
            }
            if openapi
            else None
        ),
        "last_scan_at": doc.get("last_scan_at"),
        "last_grade": doc.get("last_grade"),
        "last_risk_score": doc.get("last_risk_score"),
        "created_at": doc.get("created_at"),
        "updated_at": doc.get("updated_at"),
    }


@router.get("")
async def list_apis(current_user=Depends(get_current_user)):
    db = get_db()
    user_id = str(current_user["_id"])
    items = []
    async for doc in db.apis.find({"user_id": user_id}).sort("created_at", -1):
        items.append(_serialize_api(doc))
    return {"apis": items}


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_api(payload: ApiCreateRequest, current_user=Depends(get_current_user)):
    db = get_db()
    user_id = str(current_user["_id"])
    now = datetime.now(timezone.utc)

    encrypted = encrypt_secret(payload.auth.secret_value) if payload.auth.type != "none" else None
    doc = {
        "user_id": user_id,
        "name": payload.name.strip(),
        "url": str(payload.url),
        "method": payload.method,
        "description": (payload.description or "").strip(),
        "environment": payload.environment,
        "authorized_target": payload.authorized_target,
        "tags": payload.tags,
        "auth": {
            "type": payload.auth.type,
            "header_name": (payload.auth.header_name or "Authorization").strip(),
            "encrypted_secret": encrypted,
        },
        "openapi": None,
        "last_scan_at": None,
        "last_grade": None,
        "last_risk_score": None,
        "created_at": now,
        "updated_at": now,
    }
    res = await db.apis.insert_one(doc)
    doc["_id"] = res.inserted_id
    return {"api": _serialize_api(doc)}


@router.get("/{api_id}")
async def get_api(api_id: str, current_user=Depends(get_current_user)):
    db = get_db()
    oid = parse_object_id(api_id, "API")
    doc = await db.apis.find_one({"_id": oid, "user_id": str(current_user["_id"])})
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API not found.")
    return {"api": _serialize_api(doc)}


@router.put("/{api_id}")
async def update_api(api_id: str, payload: ApiUpdateRequest, current_user=Depends(get_current_user)):
    db = get_db()
    oid = parse_object_id(api_id, "API")
    user_id = str(current_user["_id"])
    existing = await db.apis.find_one({"_id": oid, "user_id": user_id})
    if not existing:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API not found.")

    updates: Dict[str, Any] = {"updated_at": datetime.now(timezone.utc)}
    if payload.name is not None:
        updates["name"] = payload.name.strip()
    if payload.url is not None:
        updates["url"] = str(payload.url)
    if payload.method is not None:
        updates["method"] = payload.method
    if payload.description is not None:
        updates["description"] = payload.description.strip()
    if payload.environment is not None:
        updates["environment"] = payload.environment
    if payload.authorized_target is not None:
        updates["authorized_target"] = payload.authorized_target
    if payload.tags is not None:
        updates["tags"] = [t.strip()[:32] for t in payload.tags if t.strip()]

    if payload.auth is not None:
        current_auth = existing.get("auth") or {}
        if payload.auth.type == "none":
            encrypted = None
        elif payload.auth.secret_value:
            encrypted = encrypt_secret(payload.auth.secret_value)
        else:
            # Preserve existing secret if user left password field blank
            encrypted = current_auth.get("encrypted_secret")
        updates["auth"] = {
            "type": payload.auth.type,
            "header_name": (payload.auth.header_name or "Authorization").strip(),
            "encrypted_secret": encrypted,
        }

    await db.apis.update_one({"_id": oid, "user_id": user_id}, {"$set": updates})
    updated = await db.apis.find_one({"_id": oid, "user_id": user_id})
    return {"api": _serialize_api(updated)}


@router.delete("/{api_id}", status_code=status.HTTP_200_OK)
async def delete_api(api_id: str, current_user=Depends(get_current_user)):
    db = get_db()
    oid = parse_object_id(api_id, "API")
    user_id = str(current_user["_id"])
    res = await db.apis.delete_one({"_id": oid, "user_id": user_id})
    if res.deleted_count == 0:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API not found.")
    await db.scans.delete_many({"api_id": api_id, "user_id": user_id})
    await db.vulnerabilities.delete_many({"api_id": api_id, "user_id": user_id})
    await db.reports.delete_many({"api_id": api_id, "user_id": user_id})
    return {"message": "API and related scan data deleted."}


@router.post("/{api_id}/openapi")
async def upload_openapi_spec(
    api_id: str,
    file: UploadFile = File(...),
    current_user=Depends(get_current_user),
):
    db = get_db()
    oid = parse_object_id(api_id, "API")
    user_id = str(current_user["_id"])
    existing = await db.apis.find_one({"_id": oid, "user_id": user_id})
    if not existing:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API not found.")

    raw = await file.read()
    if len(raw) > 5 * 1024 * 1024:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="OpenAPI file must be under 5 MB.",
        )

    try:
        parsed = parse_openapi_spec(raw, file.filename or "")
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    parsed["uploaded_at"] = datetime.now(timezone.utc)
    await db.apis.update_one(
        {"_id": oid, "user_id": user_id},
        {"$set": {"openapi": parsed, "updated_at": datetime.now(timezone.utc)}},
    )
    updated = await db.apis.find_one({"_id": oid, "user_id": user_id})
    return {
        "message": f"Parsed {parsed['endpoint_count']} endpoint(s) from {parsed['spec_version']} specification.",
        "api": _serialize_api(updated),
    }

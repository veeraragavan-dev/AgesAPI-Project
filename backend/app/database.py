import logging
import time
from typing import Any, Dict

from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorDatabase
from pymongo import ASCENDING, DESCENDING

from app.config import get_settings

logger = logging.getLogger("aegisapi.database")

_client: AsyncIOMotorClient | None = None
_db: AsyncIOMotorDatabase | None = None
_indexes_ready: bool = False
_db_connected: bool = False
_db_error_type: str | None = None
_last_check_ts: float = 0.0
_HEALTH_RETRY_INTERVAL_SECONDS = 15.0


async def connect_to_mongo() -> None:
    global _client, _db, _indexes_ready, _db_connected, _db_error_type, _last_check_ts
    settings = get_settings()
    _client = AsyncIOMotorClient(
        settings.mongodb_uri,
        serverSelectionTimeoutMS=5000,
    )
    _db = _client[settings.mongodb_db]
    _last_check_ts = time.monotonic()
    try:
        await ensure_indexes(_db)
        _indexes_ready = True
        _db_connected = True
        _db_error_type = None
        logger.info("Connected to MongoDB database '%s'.", settings.mongodb_db)
    except Exception as exc:
        _indexes_ready = False
        _db_connected = False
        _db_error_type = type(exc).__name__
        logger.error(
            "MongoDB connection/index setup failed at startup (%s). "
            "Verify MONGODB_URI and network access rules; the API will start in degraded mode.",
            _db_error_type,
        )


async def close_mongo_connection() -> None:
    global _client, _db, _indexes_ready, _db_connected, _db_error_type
    if _client is not None:
        _client.close()
        _client = None
        _db = None
    _indexes_ready = False
    _db_connected = False
    _db_error_type = None


def get_db() -> AsyncIOMotorDatabase:
    if _db is None:
        raise RuntimeError("Database connection has not been initialized.")
    return _db


async def get_mongo_health(force: bool = False) -> Dict[str, Any]:
    global _indexes_ready, _db_connected, _db_error_type, _last_check_ts
    if _db is None:
        return {
            "database": "disconnected",
            "error_type": "Uninitialized",
            "hint": "MongoDB client has not been initialized.",
        }

    now = time.monotonic()
    if force or (not _db_connected and (now - _last_check_ts) >= _HEALTH_RETRY_INTERVAL_SECONDS):
        _last_check_ts = now
        try:
            await _db.command("ping")
            if not _indexes_ready:
                await ensure_indexes(_db)
                _indexes_ready = True
            _db_connected = True
            _db_error_type = None
        except Exception as exc:
            _db_connected = False
            _db_error_type = type(exc).__name__

    if _db_connected:
        return {"database": "connected"}

    return {
        "database": "disconnected",
        "error_type": _db_error_type or "ConnectionError",
        "hint": "Verify MONGODB_URI and MongoDB Atlas Network Access (allow 0.0.0.0/0 for Render).",
    }


async def ensure_indexes(db: AsyncIOMotorDatabase) -> None:
    await db.users.create_index([("email", ASCENDING)], unique=True)
    await db.apis.create_index([("user_id", ASCENDING), ("created_at", DESCENDING)])
    await db.scans.create_index([("user_id", ASCENDING), ("created_at", DESCENDING)])
    await db.scans.create_index([("api_id", ASCENDING), ("user_id", ASCENDING)])
    await db.vulnerabilities.create_index([("user_id", ASCENDING), ("severity", ASCENDING)])
    await db.vulnerabilities.create_index([("scan_id", ASCENDING), ("user_id", ASCENDING)])
    await db.reports.create_index([("user_id", ASCENDING), ("created_at", DESCENDING)])
    await db.notifications.create_index([("user_id", ASCENDING), ("created_at", DESCENDING)])

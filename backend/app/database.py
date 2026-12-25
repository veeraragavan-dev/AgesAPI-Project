from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorDatabase
from pymongo import ASCENDING, DESCENDING

from app.config import get_settings

_client: AsyncIOMotorClient | None = None
_db: AsyncIOMotorDatabase | None = None


async def connect_to_mongo() -> None:
    global _client, _db
    settings = get_settings()
    _client = AsyncIOMotorClient(
        settings.mongodb_uri,
        serverSelectionTimeoutMS=5000,
    )
    _db = _client[settings.mongodb_db]
    await ensure_indexes(_db)


async def close_mongo_connection() -> None:
    global _client, _db
    if _client is not None:
        _client.close()
        _client = None
        _db = None


def get_db() -> AsyncIOMotorDatabase:
    if _db is None:
        raise RuntimeError("Database connection has not been initialized.")
    return _db


async def ensure_indexes(db: AsyncIOMotorDatabase) -> None:
    await db.users.create_index([("email", ASCENDING)], unique=True)
    await db.apis.create_index([("user_id", ASCENDING), ("created_at", DESCENDING)])
    await db.scans.create_index([("user_id", ASCENDING), ("created_at", DESCENDING)])
    await db.scans.create_index([("api_id", ASCENDING), ("user_id", ASCENDING)])
    await db.vulnerabilities.create_index([("user_id", ASCENDING), ("severity", ASCENDING)])
    await db.vulnerabilities.create_index([("scan_id", ASCENDING), ("user_id", ASCENDING)])
    await db.reports.create_index([("user_id", ASCENDING), ("created_at", DESCENDING)])
    await db.notifications.create_index([("user_id", ASCENDING), ("created_at", DESCENDING)])

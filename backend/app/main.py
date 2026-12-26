from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pymongo.errors import PyMongoError

from app.config import get_settings
from app.database import close_mongo_connection, connect_to_mongo, get_mongo_health
from app.routers import (
    ai,
    apis,
    auth,
    dashboard,
    notifications,
    reports,
    scans,
    settings as settings_router,
    vulnerabilities,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await connect_to_mongo()
    yield
    await close_mongo_connection()


def create_app() -> FastAPI:
    cfg = get_settings()
    app = FastAPI(
        title="AegisAPI – AI-Powered API Security Testing Platform",
        description=(
            "Authorized, non-destructive API security auditing, OWASP ZAP integration, "
            "AI vulnerability analysis, and PDF reporting backend."
        ),
        version="1.0.0",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.exception_handler(PyMongoError)
    async def pymongo_exception_handler(request: Request, exc: PyMongoError):
        return JSONResponse(
            status_code=503,
            content={
                "detail": "Database temporarily unavailable. Verify MONGODB_URI and MongoDB Atlas Network Access."
            },
        )

    @app.api_route("/", methods=["GET", "HEAD"], tags=["Health"])
    async def root():
        return {
            "status": "ok",
            "service": cfg.app_name,
            "version": "1.0.0",
            "health": "/api/health",
            "docs": "/docs",
        }

    @app.api_route("/api/health", methods=["GET", "HEAD"], tags=["Health"])
    async def health(check_db: bool = False):
        db_health = await get_mongo_health(force=check_db)
        overall = "ok" if db_health["database"] == "connected" else "degraded"
        return {
            "status": overall,
            "service": cfg.app_name,
            "version": "1.0.0",
            **db_health,
        }

    prefix = "/api"
    app.include_router(auth.router, prefix=prefix)
    app.include_router(dashboard.router, prefix=prefix)
    app.include_router(apis.router, prefix=prefix)
    app.include_router(scans.router, prefix=prefix)
    app.include_router(vulnerabilities.router, prefix=prefix)
    app.include_router(ai.router, prefix=prefix)
    app.include_router(reports.router, prefix=prefix)
    app.include_router(notifications.router, prefix=prefix)
    app.include_router(settings_router.router, prefix=prefix)

    return app


app = create_app()

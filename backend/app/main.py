"""RiskScope API — FastAPI app factory (ARCHITECTURE §4.1).

Security headers (NFR-02) are sent on every response. The API is
stateless; all session state lives in PostgreSQL.
"""

from __future__ import annotations

import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from app.config import settings
from app.db import SessionLocal
from app.routers import auth, dashboard, findings, github, organizations, reports, repositories, scans

logger = logging.getLogger(__name__)


def create_app() -> FastAPI:
    app = FastAPI(title="RiskScope API", version="0.1.0-phase1",
                  docs_url="/api/docs", openapi_url="/openapi.json")

    @app.middleware("http")
    async def security_headers(request, call_next):
        response = await call_next(request)
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/health")
    def health():
        """NFR-15: API / DB / Redis status. Redis is reported honestly —
        'unavailable' when it cannot be reached, never faked."""
        db_status = "unavailable"
        try:
            db = SessionLocal()
            try:
                db.execute(text("SELECT 1"))
                db_status = "ok"
            finally:
                db.close()
        except Exception:
            logger.exception("Health check: database unavailable")
        redis_status = "unavailable"
        try:
            import redis as redis_lib

            client = redis_lib.Redis.from_url(settings.REDIS_URL, socket_connect_timeout=2)
            if client.ping():
                redis_status = "ok"
        except Exception:
            redis_status = "unavailable"
        overall = "ok" if db_status == "ok" else "degraded"
        return {"status": overall, "api": "ok", "db": db_status, "redis": redis_status}

    app.include_router(auth.router, prefix="/api/v1")
    app.include_router(dashboard.router, prefix="/api/v1")
    app.include_router(organizations.router, prefix="/api/v1")
    app.include_router(repositories.router, prefix="/api/v1")
    app.include_router(scans.router, prefix="/api/v1")
    app.include_router(github.router, prefix="/api/v1")
    app.include_router(findings.router, prefix="/api/v1")
    app.include_router(reports.router, prefix="/api/v1")
    return app


app = create_app()

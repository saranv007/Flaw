from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware

import flaw.models  # noqa: F401
from flaw import __version__
from flaw.api import ws
from flaw.api.deps import enforce_rate_limit
from flaw.api.router import api_router
from flaw.config import get_settings
from flaw.core.rbac import ensure_default_rbac
from flaw.database import Base, get_engine, get_sessionmaker

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("flaw.app")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    engine = get_engine()
    Base.metadata.create_all(bind=engine)
    SessionLocal = get_sessionmaker()
    with SessionLocal() as db:
        ensure_default_rbac(db)
        db.commit()
    logger.info("FLAW Core initialized (version=%s)", __version__)
    yield
    logger.info("FLAW Core shutting down")


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="FLAW Core API",
        description="Open-Source Autonomous Security Research & Bug Bounty Intelligence Platform",
        version=__version__,
        lifespan=lifespan,
        dependencies=[Depends(enforce_rate_limit)],
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        return response

    app.include_router(api_router)
    app.include_router(ws.router)
    return app


app = create_app()

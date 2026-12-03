"""Incident tracker API for a small SOC team: application factory."""

from __future__ import annotations

import logging
import re
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import HTMLResponse, JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from starlette.exceptions import HTTPException

from . import auth, incidents, observability
from .config import Settings, load_settings
from .db import Database
from .security import LoginThrottle
from .tokens import TokenService

log = logging.getLogger("incident_api")


async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    # FastAPI's default 422 echoes the submitted value back, which would repeat a rejected
    # password to the client (and crash on text that cannot be encoded). Location and
    # reason are enough to fix the request.
    detail = [{"loc": list(e["loc"]), "msg": e["msg"], "type": e["type"]} for e in exc.errors()]
    return JSONResponse({"detail": detail}, status_code=422)


async def method_not_allowed(request: Request, exc: HTTPException) -> JSONResponse:
    # Starlette's Allow header names only the first route that matched the path; HTTP
    # requires every method the path supports (GET, PATCH and DELETE on one incident).
    # The documented contract is the source of truth for that list.
    allowed = {
        method.upper()
        for template, operations in request.app.openapi()["paths"].items()
        if re.fullmatch(re.sub(r"\{[^/]+\}", "[^/]+", template), request.url.path)
        for method in operations
    }
    return JSONResponse({"detail": "method not allowed"}, status_code=405, headers={"Allow": ", ".join(sorted(allowed))})


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    db = Database(settings.database_url)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        db.open()  # connection pool and migrations
        yield
        db.close()

    app = FastAPI(
        title="Incident Tracker API",
        version="2.0.0",
        lifespan=lifespan,
        # The spec and docs are served by ordinary routes below, so they get metrics labels.
        openapi_url=None,
        docs_url=None,
        redoc_url=None,
    )
    app.state.settings = settings
    app.state.db = db
    app.state.tokens = TokenService(db, settings)
    app.state.throttle = LoginThrottle(settings.login_attempts, settings.login_window_seconds)
    app.state.metrics = metrics = observability.Metrics()
    observability.install(app, metrics)
    app.add_exception_handler(RequestValidationError, validation_error)
    app.add_exception_handler(405, method_not_allowed)
    app.include_router(auth.router)
    app.include_router(incidents.router)

    @app.get("/openapi.json", include_in_schema=False)
    def openapi_spec() -> dict:
        return app.openapi()

    if settings.docs_enabled:

        @app.get("/docs", include_in_schema=False)
        def docs() -> HTMLResponse:
            return get_swagger_ui_html(openapi_url="/openapi.json", title=f"{app.title} docs")

    @app.get("/health", tags=["ops"])
    def health() -> dict:
        """Liveness: the process is up."""
        return {"status": "ok"}

    @app.get("/ready", tags=["ops"], responses={503: {"description": "Database unreachable"}})
    def ready() -> Response:
        """Readiness: the database answers."""
        if db.ping():
            return JSONResponse({"status": "ready"})
        log.warning("readiness check failed: database unreachable")
        return JSONResponse({"status": "unavailable"}, status_code=503)

    if settings.metrics_enabled:
        # Unauthenticated so Prometheus can scrape it; keep it off the public ingress, or
        # set METRICS_ENABLED=false. Labels never carry usernames or raw paths.
        @app.get("/metrics", include_in_schema=False)
        def prometheus() -> Response:
            return Response(generate_latest(metrics.registry), media_type=CONTENT_TYPE_LATEST)

    return app

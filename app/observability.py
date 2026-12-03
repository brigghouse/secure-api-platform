"""Request IDs, structured JSON logs and Prometheus metrics."""

from __future__ import annotations

import json
import logging
import re
import time
import uuid
from contextvars import ContextVar
from datetime import UTC, datetime

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from prometheus_client import CollectorRegistry, Counter, GCCollector, Histogram, PlatformCollector, ProcessCollector

log = logging.getLogger("incident_api")

REQUEST_ID: ContextVar[str] = ContextVar("request_id", default="-")
# A caller-supplied ID is reused only if it is short and plain, so it cannot inject into logs.
_REQUEST_ID_FORMAT = re.compile(r"[A-Za-z0-9._-]{1,64}")
_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_QUIET_PATHS = {"/health", "/ready", "/metrics"}  # probes and scrapes log at DEBUG

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
}
# Swagger UI loads its bundle from a CDN and starts with an inline script. This looser
# policy applies to the docs page only, and only when DOCS_ENABLED is set.
DOCS_CSP = (
    "default-src 'none'; script-src https://cdn.jsdelivr.net 'unsafe-inline'; style-src https://cdn.jsdelivr.net; "
    "img-src https://fastapi.tiangolo.com data:; connect-src 'self'; frame-ancestors 'none'"
)


_default_record_factory = logging.getLogRecordFactory()


def _record_with_request_id(*args, **kwargs) -> logging.LogRecord:
    # Stamp the ID when the record is created, while the request's context is still current.
    record = _default_record_factory(*args, **kwargs)
    record.request_id = REQUEST_ID.get()
    return record


logging.setLogRecordFactory(_record_with_request_id)


class JsonFormatter(logging.Formatter):
    """One JSON object per line. Extra fields go in `extra={"fields": {...}}`."""

    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
            "request_id": getattr(record, "request_id", "-"),
        }
        entry.update(getattr(record, "fields", {}))
        if record.exc_info:
            entry["exc"] = self.formatException(record.exc_info)
        return json.dumps(entry, default=str)


LOG_CONFIG = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"json": {"()": JsonFormatter}},
    "handlers": {"stdout": {"class": "logging.StreamHandler", "formatter": "json", "stream": "ext://sys.stdout"}},
    "root": {"handlers": ["stdout"], "level": "INFO"},
    # uvicorn's own loggers go through the same JSON handler; its access log is replaced
    # by the request log below, which carries the request ID and route template.
    "loggers": {
        "uvicorn": {"handlers": [], "propagate": True},
        "uvicorn.error": {"handlers": [], "propagate": True},
        "uvicorn.access": {"handlers": [], "propagate": False},
    },
}


class Metrics:
    """Prometheus metrics. Labels are bounded: route *templates*, never raw paths or usernames.

    Names and labels match what the k8s-observability-lab dashboards query.
    """

    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        for collector in (ProcessCollector, PlatformCollector, GCCollector):
            collector(registry=self.registry)
        self.requests = Counter(
            "http_requests_total", "HTTP requests handled", ["handler", "method", "status"], registry=self.registry
        )
        self.latency = Histogram(
            "http_request_duration_seconds", "HTTP request latency", ["handler", "method"], registry=self.registry
        )
        self.login_failures = Counter("incident_api_login_failures_total", "Failed login attempts", registry=self.registry)
        self.login_throttled = Counter(
            "incident_api_login_throttled_total", "Login attempts refused by the throttle", registry=self.registry
        )
        self.refresh_reuse = Counter(
            "incident_api_refresh_token_reuse_total", "Reused refresh tokens (family revoked)", registry=self.registry
        )


def install(app: FastAPI, metrics: Metrics) -> None:
    """Add the middleware that tags, measures, logs and hardens every response."""

    @app.middleware("http")
    async def observe(request: Request, call_next) -> Response:
        supplied = request.headers.get("x-request-id", "")
        request_id = supplied if _REQUEST_ID_FORMAT.fullmatch(supplied) else uuid.uuid4().hex
        reset = REQUEST_ID.set(request_id)
        started = time.perf_counter()
        try:
            try:
                response = await call_next(request)
            except Exception:
                # Handled here rather than in an exception handler so a 500 still gets the
                # security headers, the request ID and a metric. Never leak the trace.
                log.exception("unhandled error")
                response = JSONResponse({"detail": "internal error"}, status_code=500)
            elapsed = time.perf_counter() - started
            route = request.scope.get("route")
            template = getattr(route, "path", "unmatched")  # 404s must not mint new label values
            method = request.method if request.method in _METHODS else "OTHER"
            metrics.requests.labels(template, method, str(response.status_code)).inc()
            metrics.latency.labels(template, method).observe(elapsed)
            log.log(
                logging.DEBUG if request.url.path in _QUIET_PATHS else logging.INFO,
                "request",
                extra={
                    "fields": {
                        "method": method,
                        "route": template,
                        "path": request.url.path[:200],
                        "status": response.status_code,
                        "duration_ms": round(elapsed * 1000, 2),
                        "client": request.client.host if request.client else None,
                    }
                },
            )
            response.headers.update(SECURITY_HEADERS)
            if request.url.path == "/docs" and response.status_code == 200:
                response.headers["Content-Security-Policy"] = DOCS_CSP
            response.headers["X-Request-ID"] = request_id
            return response
        finally:
            REQUEST_ID.reset(reset)

"""The auth service's app: `create_app(settings_file, data_dir)` (plan D-1).

Every answer is `Cache-Control: no-store`. The access log leaves out query strings, so a token a client puts
in one never reaches it (secrets are only ever read from bodies, plan D-7).
"""
from __future__ import annotations

import logging
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from ..fastapi import install, problem
from ..keys import KeyStore, KeyStoreError
from ..store import StoreError, StoreUnavailable, TooManyAttempts
from .backend import DOWN, Backend, Unavailable
from .settings import SettingsError, read, settings_file

log = logging.getLogger("bifrost.auth.server")
access = logging.getLogger("bifrost.auth.server.access")

# store error code -> problem type (plan D-8)
PROBLEMS = {"bad-credentials": "unauthenticated", "unauthenticated": "unauthenticated",
            "disabled": "account-disabled", "too-many-attempts": "too-many-attempts", "forbidden": "forbidden",
            "not-found": "not-found", "name-taken": "conflict", "last-owner": "conflict",
            "import-conflict": "conflict", "invite-invalid": "invalid-request", "invalid-request": "invalid-request"}
_STATUS_CODES = {401: "unauthenticated", 403: "forbidden", 404: "not-found", 405: "not-found"}


def data_dir() -> Path:
    return Path(os.environ.get("JP_AUTH_DATA") or "/data")


def create_app(settings: Optional[Path | str] = None, data: Optional[Path | str] = None) -> FastAPI:
    """Refuses to start (SettingsError) without usable settings or a usable signing key."""
    cfg = read(settings if settings is not None else settings_file())
    folder = Path(data if data is not None else data_dir()) / "jwt"
    try:
        keys = KeyStore(folder)
    except (KeyStoreError, OSError) as exc:
        raise SettingsError(f"the signing key in {folder} can't be used: {exc}") from None
    return build(Backend(cfg), keys)


def build(backend: Optional[Backend], keys: Optional[KeyStore]) -> FastAPI:
    """The app around a backend and a key store; both None only to print the OpenAPI document."""

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if backend is not None and backend.health() != "up":
            log.warning("starting without the account database: auth routes answer 503 until it can be reached")
        yield
        if backend is not None:
            backend.close()

    app = FastAPI(title="jp-auth", version="1", summary="JotunheimPress sign-in (jp-parent docs/spec-shared-auth.md)",
                  docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    install(app)

    @app.middleware("http")
    async def every_answer(request: Request, call_next):
        start = time.monotonic()
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        access.info("%s %s %d %.0f ms", request.method, request.url.path, response.status_code,
                    (time.monotonic() - start) * 1000)
        return response

    @app.exception_handler(StoreError)
    async def _store_error(request: Request, exc: StoreError):
        headers = {"Retry-After": str(exc.retry_after)} if isinstance(exc, TooManyAttempts) else None
        return problem(PROBLEMS.get(exc.code, "invalid-request"), exc.detail, headers)

    @app.exception_handler(Unavailable)
    async def _unavailable(request: Request, exc: Unavailable):
        return problem("auth-unavailable", str(exc))

    @app.exception_handler(StoreUnavailable)
    async def _down(request: Request, exc: StoreUnavailable):
        return problem("auth-unavailable", DOWN)

    @app.exception_handler(RequestValidationError)
    async def _invalid(request: Request, exc: RequestValidationError):
        # Never FastAPI's own answer: it echoes the input, which may be a password (plan D-7).
        parts = []
        for e in exc.errors()[:5]:
            where = ".".join(str(x) for x in e.get("loc", ()) if x != "body")
            parts.append(f"{where}: {e.get('msg', 'not valid')}" if where else str(e.get("msg", "not valid")))
        return problem("invalid-request", "; ".join(parts))

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException):
        code = _STATUS_CODES.get(exc.status_code)
        if code is None:
            return problem("invalid-request", str(exc.detail))
        return problem(code, "" if exc.status_code in (404, 405) else str(exc.detail))

    @app.get("/api/health", include_in_schema=False)
    def health():
        state = backend.health() if backend is not None else "down"
        body = {"ok": state == "up", "database": state}
        from fastapi.responses import JSONResponse
        return JSONResponse(body, 200 if state == "up" else 503)

    from .routes import router
    app.include_router(router(backend, keys), prefix="/api/v1/auth")
    return app

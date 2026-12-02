"""`caller(cache)` as a FastAPI dependency, and problem+json answers (RFC 9457)."""
from __future__ import annotations

from typing import Awaitable, Callable, Optional

from fastapi import FastAPI, Request, Security
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .jwks import JwksCache
from .tokens import AuthError, Claims

PROBLEM = "urn:jotunheim:problem:"
_STATUS = {"unauthenticated": (401, "Sign in first"), "not-found": (404, "Not found"),
           "auth-unavailable": (503, "Sign-in can't be checked right now"),
           "forbidden": (403, "Not allowed"), "account-disabled": (403, "This account is disabled"),
           "too-many-attempts": (429, "Too many attempts"), "conflict": (409, "Conflict"),
           "invalid-request": (400, "The request isn't valid")}
_bearer = HTTPBearer(auto_error=False, bearerFormat="JWT")


def caller(cache: JwksCache) -> Callable[..., Awaitable[Claims]]:
    """Who is calling. On a route with `project_id` in its path, a token for any other project is a 404."""

    async def _caller(request: Request,
                      given: Optional[HTTPAuthorizationCredentials] = Security(_bearer)) -> Claims:
        if given is None or len(request.headers.getlist("authorization")) != 1:
            raise AuthError("a Bearer token is needed")
        claims = await cache.verify(given.credentials)
        if "project_id" in request.path_params and request.path_params["project_id"] != claims.project_id:
            raise AuthError(code="not-found")
        return claims

    return _caller


def problem(code: str, detail: str = "", headers: Optional[dict] = None) -> JSONResponse:
    """A problem+json answer of one of the contract's types (`_STATUS`)."""
    status, title = _STATUS[code]
    body = {"type": PROBLEM + code, "title": title, "status": status}
    if detail:
        body["detail"] = detail
    out = {"Cache-Control": "no-store", **(headers or {})}
    if status == 401:
        out["WWW-Authenticate"] = "Bearer"
    return JSONResponse(body, status, out, media_type="application/problem+json")


def install(app: FastAPI) -> None:
    @app.exception_handler(AuthError)
    async def _problem(request: Request, exc: AuthError) -> JSONResponse:
        return problem(exc.code, str(exc))

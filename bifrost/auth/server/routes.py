"""`/api/v1/auth`: the contract's routes (jp-parent docs/spec-shared-auth.md, "The contract"; plan "Routes").

Plain `def` routes: the store is synchronous, so FastAPI runs them in its thread pool (plan D-1).
"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter

from ..keys import KeyStore
from .backend import Backend


def router(backend: Optional[Backend], keys: Optional[KeyStore]) -> APIRouter:
    r = APIRouter(tags=["auth"])

    @r.get("/jwks", summary="The public keys tokens are signed with")
    def jwks() -> dict:
        return keys.jwks()

    return r

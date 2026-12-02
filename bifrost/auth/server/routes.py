"""`/api/v1/auth`: the contract's routes (jp-parent docs/spec-shared-auth.md, "The contract"; plan "Routes").

Plain `def` routes: the store is synchronous, so FastAPI runs them in its thread pool (plan D-1). Secrets are
read from bodies only (plan D-7), and every body refuses fields it doesn't know.
"""
from __future__ import annotations

from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, Request, Response, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

from ..keys import KeyStore, keys_from_jwks
from ..store import Account, AccountStore, BadCredentials, Forbidden
from ..tokens import LIFETIME, AuthError, Claims, sign, verify
from .backend import Backend

Text = Field(min_length=1, max_length=4096)
_bearer = HTTPBearer(auto_error=False, bearerFormat="JWT")


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SignInBody(Body):
    name: str = Text
    password: str = Text


class TokenBody(Body):
    refresh_token: str = Text
    project_id: Optional[str] = Field(None, min_length=1, max_length=200)


class SignOutBody(Body):
    refresh_token: str = Text
    all: bool = False


class PasswordBody(Body):
    old: str = Text
    new: str = Text
    refresh_token: Optional[str] = Field(None, min_length=1, max_length=4096, description="the session to keep")


class AccountOut(BaseModel):
    id: str
    name: str
    is_admin: bool
    can_create_projects: bool
    created_at: datetime
    disabled: bool

    @classmethod
    def of(cls, a: Account) -> "AccountOut":
        return cls(id=a.id, name=a.name, is_admin=a.is_admin, can_create_projects=a.can_create_projects,
                   created_at=a.created_at, disabled=a.disabled)


class Tokens(BaseModel):
    refresh_token: str
    access_token: str
    token_type: str = "Bearer"
    expires_in: int = LIFETIME


class SignedIn(Tokens):
    account: AccountOut
    password_reset_notice: bool


class Me(BaseModel):
    account: AccountOut


def router(backend: Optional[Backend], keys: Optional[KeyStore]) -> APIRouter:
    r = APIRouter(tags=["auth"])

    def store() -> AccountStore:
        return backend.store()

    def access(account_id: str, project_id: Optional[str] = None, role: Optional[str] = None) -> str:
        return sign(Claims.new(account_id, "user", project_id=project_id, role=role), *keys.current())

    def signed_in(request: Request, given: Optional[HTTPAuthorizationCredentials] = Security(_bearer)) -> Account:
        """The caller's account, read again on every call: a disabled one is refused at once (plan D-6)."""
        if given is None or len(request.headers.getlist("authorization")) != 1:
            raise AuthError("a Bearer token is needed")
        claims = verify(given.credentials, keys_from_jwks(keys.jwks()))
        if claims.kind != "user":
            raise AuthError("a person's token is needed")
        acct = store().account(claims.sub)
        if acct is None or acct.disabled:
            raise AuthError("this account can't be used")
        return acct

    @r.get("/jwks", summary="The public keys tokens are signed with")
    def jwks() -> dict:
        return keys.jwks()

    @r.post("/sign-in", summary="Name and password for a session", response_model=SignedIn)
    def sign_in(body: SignInBody) -> SignedIn:
        s = store().sign_in(body.name, body.password)
        return SignedIn(refresh_token=s.refresh_token, access_token=access(s.account.id),
                        account=AccountOut.of(s.account), password_reset_notice=s.password_reset_notice)

    @r.post("/token", summary="A new access token, for a project if given; the refresh token is replaced",
            response_model=Tokens)
    def token(body: TokenBody) -> Tokens:
        s = store().refresh(body.refresh_token)
        role = store().project_role(s.account.id, body.project_id) if body.project_id else None   # plan D-5
        return Tokens(refresh_token=s.refresh_token, access_token=access(s.account.id, body.project_id, role))

    @r.post("/sign-out", status_code=204, summary="End this session, or every one with `all`")
    def sign_out(body: SignOutBody) -> Response:
        store().sign_out(body.refresh_token, all=body.all)        # an unknown token: nothing to end
        return Response(status_code=204)

    @r.get("/me", summary="Your own account", response_model=Me)
    def me(acct: Account = Depends(signed_in)) -> Me:
        return Me(account=AccountOut.of(acct))

    @r.post("/me/password", status_code=204, summary="Change your password; other sessions end")
    def change_password(body: PasswordBody, acct: Account = Depends(signed_in)) -> Response:
        try:
            store().change_password(acct.id, body.old, body.new, keep=body.refresh_token)
        except BadCredentials:
            raise Forbidden("the current password is wrong") from None      # not a 401: still signed in
        return Response(status_code=204)

    return r

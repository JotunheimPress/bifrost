"""`/api/v1/auth`: the contract's routes (jp-parent docs/spec-shared-auth.md, "The contract"; plan "Routes").

Plain `def` routes: the store is synchronous, so FastAPI runs them in its thread pool (plan D-1). Secrets are
read from bodies only (plan D-7), and every body refuses fields it doesn't know.
"""
from __future__ import annotations

from datetime import datetime
from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, Request, Response, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

from ..keys import KeyStore, keys_from_jwks
from ..store import Account, AccountStore, BadCredentials, Forbidden, InvalidInput, SessionInvalid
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


class InviteOut(BaseModel):
    id: str
    code: str = Field(description="shown once; only its hash is kept")
    expires_at: datetime


class NewAccountBody(Body):
    code: str = Text
    name: str = Text
    password: str = Text


class AddAccountBody(Body):
    name: str = Text
    password: str = Text
    can_create_projects: bool = False


class AccountPatch(Body):
    name: Optional[str] = Field(None, min_length=1, max_length=4096)
    disabled: Optional[bool] = None
    can_create_projects: Optional[bool] = None
    new_password: Optional[str] = Field(None, min_length=1, max_length=4096)


class Accounts(BaseModel):
    accounts: List[AccountOut]


class ProjectBody(Body):
    name: str = Text


class ProjectOut(BaseModel):
    id: str
    name: str
    created_at: datetime


class OneProject(BaseModel):
    project: ProjectOut


class ProjectRole(ProjectOut):
    role: str


class Projects(BaseModel):
    projects: List[ProjectRole]


class MemberOut(BaseModel):
    account_id: str
    name: str
    role: str


class Members(BaseModel):
    members: List[MemberOut]


class RoleBody(Body):
    role: Literal["owner", "editor", "tester", "viewer"]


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
        except SessionInvalid:
            raise InvalidInput("refresh_token: not a session of this account") from None
        return Response(status_code=204)

    # ---- invitations and accounts (admin) ----
    @r.post("/invites", status_code=201, summary="A single-use sign-up code, 7 days (admin)", response_model=InviteOut)
    def create_invite(acct: Account = Depends(signed_in)) -> InviteOut:
        inv, code = store().create_invite(acct.id)
        return InviteOut(id=inv.id, code=code, expires_at=inv.expires_at)

    @r.delete("/invites/{invite_id}", status_code=204, summary="Revoke an unused invite (admin)")
    def revoke_invite(invite_id: str, acct: Account = Depends(signed_in)) -> Response:
        store().revoke_invite(acct.id, invite_id)
        return Response(status_code=204)

    @r.post("/accounts", status_code=201, summary="Make an account with an invite code", response_model=Me)
    def create_account(body: NewAccountBody) -> Me:
        return Me(account=AccountOut.of(store().create_account(body.code, body.name, body.password)))

    @r.post("/accounts/new", status_code=201, summary="Make someone's account, no invite needed (admin)",
            response_model=Me)
    def add_account(body: AddAccountBody, acct: Account = Depends(signed_in)) -> Me:
        return Me(account=AccountOut.of(store().add_account(acct.id, body.name, body.password,
                                                            can_create_projects=body.can_create_projects)))

    @r.get("/accounts", summary="Every account (admin)", response_model=Accounts)
    def list_accounts(acct: Account = Depends(signed_in)) -> Accounts:
        return Accounts(accounts=[AccountOut.of(a) for a in store().accounts(acct.id)])

    @r.patch("/accounts/{account_id}", summary="Rename, disable, enable, reset, or let create projects (admin)",
             response_model=Me)
    def update_account(account_id: str, body: AccountPatch, acct: Account = Depends(signed_in)) -> Me:
        return Me(account=AccountOut.of(store().update_account(
            acct.id, account_id, disabled=body.disabled, can_create_projects=body.can_create_projects,
            new_password=body.new_password, name=body.name)))

    @r.delete("/accounts/{account_id}", status_code=204,
              summary="Delete an account, its sessions and the projects it has to itself (admin)")
    def delete_account(account_id: str, acct: Account = Depends(signed_in)) -> Response:
        store().delete_account(acct.id, account_id)
        return Response(status_code=204)

    # ---- projects ----
    @r.post("/projects", status_code=201, summary="A new project; you are its owner", response_model=OneProject)
    def create_project(body: ProjectBody, acct: Account = Depends(signed_in)) -> OneProject:
        p = store().create_project(acct.id, body.name)
        return OneProject(project=ProjectOut(id=p.id, name=p.name, created_at=p.created_at))

    @r.get("/projects", summary="Your projects and your role in each", response_model=Projects)
    def my_projects(acct: Account = Depends(signed_in)) -> Projects:
        return Projects(projects=[ProjectRole(id=p.id, name=p.name, created_at=p.created_at, role=role)
                                  for p, role in store().projects_of(acct.id)])

    @r.patch("/projects/{project_id}", summary="Rename a project (owner)", response_model=OneProject)
    def rename_project(project_id: str, body: ProjectBody, acct: Account = Depends(signed_in)) -> OneProject:
        p = store().rename_project(acct.id, project_id, body.name)
        return OneProject(project=ProjectOut(id=p.id, name=p.name, created_at=p.created_at))

    @r.delete("/projects/{project_id}", status_code=204,
              summary="Delete a project, its members and its API keys (owner); its tokens run out by themselves")
    def delete_project(project_id: str, acct: Account = Depends(signed_in)) -> Response:
        store().delete_project(acct.id, project_id)
        return Response(status_code=204)

    @r.get("/projects/{project_id}/members", summary="A project's members (owner)", response_model=Members)
    def members(project_id: str, acct: Account = Depends(signed_in)) -> Members:
        return Members(members=[MemberOut(account_id=m.account_id, name=m.name, role=m.role)
                                for m in store().members(acct.id, project_id)])

    @r.put("/projects/{project_id}/members/{account_id}", status_code=204, summary="Give a role (owner)")
    def set_member(project_id: str, account_id: str, body: RoleBody, acct: Account = Depends(signed_in)) -> Response:
        store().set_member(acct.id, project_id, account_id, body.role)
        return Response(status_code=204)

    @r.delete("/projects/{project_id}/members/{account_id}", status_code=204, summary="Remove a member (owner)")
    def remove_member(project_id: str, account_id: str, acct: Account = Depends(signed_in)) -> Response:
        store().remove_member(acct.id, project_id, account_id)
        return Response(status_code=204)

    return r

"""What every part of the store shares: the account record, sessions, names, the audit log."""
from __future__ import annotations

import hashlib
import secrets
import unicodedata
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

import sqlalchemy as sa

from .db import Db, accounts, audit, refresh_tokens
from .errors import Forbidden, InvalidInput

FAMILY_DAYS, IDLE_DAYS, GRACE_S = 90, 30, 30
INVITE_DAYS = 7
NAME_MAX = 64


@dataclass(frozen=True)
class Account:
    id: str
    name: str
    is_admin: bool
    can_create_projects: bool
    created_at: datetime
    disabled: bool

    @classmethod
    def of(cls, row) -> "Account":
        return cls(row.id, row.name, row.is_admin, row.can_create_projects, row.created_at, row.disabled_at is not None)


@dataclass(frozen=True)
class Session:
    """A sign-in. `refresh_token` is shown once, to whoever signed in; only its hash is kept."""
    account: Account
    refresh_token: str = field(repr=False)
    family: str
    password_reset_notice: bool = False


def digest(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def new_secret() -> str:
    return secrets.token_urlsafe(32)                    # 256 random bits


def new_id() -> str:
    return str(uuid.uuid4())


def clean_name(name: object, limit: int = NAME_MAX) -> tuple[str, str]:
    """(the name as shown, the key it is unique by): NFKC, trimmed, case-folded (plan D-7)."""
    if not isinstance(name, str):
        raise InvalidInput("a name is text")
    shown = unicodedata.normalize("NFKC", name).strip()
    if not 1 <= len(shown) <= limit or any(unicodedata.category(ch).startswith("C") for ch in shown):
        raise InvalidInput(f"a name is 1–{limit} characters, without control characters")
    return shown, unicodedata.normalize("NFKC", shown.casefold())


def days(n: int):
    return sa.func.now() + sa.func.make_interval(0, 0, 0, n)


def seconds_ago(column, n: float):
    return column < sa.func.now() - sa.func.make_interval(0, 0, 0, 0, 0, 0, n)


class StoreBase:
    def __init__(self, engine: sa.Engine):
        self.engine = engine
        self.db = Db(engine)

    @staticmethod
    def _actor(c: sa.Connection, by: str):
        """The acting account, enabled. Anyone else may do nothing."""
        row = c.execute(sa.select(accounts).where(accounts.c.id == by)).first() if by else None
        if row is None or row.disabled_at is not None:
            raise Forbidden("not signed in as an enabled account")
        return row

    @staticmethod
    def _audit(c: sa.Connection, actor: Optional[str], action: str, subject: str = "", **detail) -> None:
        c.execute(sa.insert(audit).values(actor=actor or "system", action=action, subject=subject or "", detail=detail))

    @staticmethod
    def _start_session(c: sa.Connection, account_id: str, family: Optional[str] = None, family_expires=None) -> tuple[str, str]:
        token, family = new_secret(), family or new_id()
        c.execute(sa.insert(refresh_tokens).values(
            hash=digest(token), account_id=account_id, family=family, created_at=sa.func.now(),
            last_used_at=sa.func.now(), family_expires_at=family_expires if family_expires is not None else days(FAMILY_DAYS)))
        return token, family

    @staticmethod
    def _end_sessions(c: sa.Connection, account_id: str, except_family: Optional[str] = None) -> None:
        where = [refresh_tokens.c.account_id == account_id, refresh_tokens.c.revoked_at.is_(None)]
        if except_family:
            where.append(refresh_tokens.c.family != except_family)
        c.execute(sa.update(refresh_tokens).where(*where).values(revoked_at=sa.func.now()))

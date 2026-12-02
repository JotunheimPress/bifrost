"""Refresh tokens: rotation, the 30 s grace, families, limits (plan S-3)."""
from __future__ import annotations

import sqlalchemy as sa

from .base import GRACE_S, IDLE_DAYS, Account, Session, StoreBase, digest, seconds_ago
from .db import accounts, refresh_tokens
from .errors import SessionInvalid


class SessionsMixin(StoreBase):
    def refresh(self, token: str) -> Session:
        """A new refresh token for this one, which is then replaced. Within 30 s a replaced one still gives a new
        token (two tabs at once); after that, using it ends its whole family (plan D-6)."""
        rt = refresh_tokens
        h = digest(token if isinstance(token, str) else "")
        with self.db.tx() as c:
            row = c.execute(sa.select(
                rt, (rt.c.replaced_at.is_not(None) & seconds_ago(rt.c.replaced_at, GRACE_S)).label("stale"),
                (rt.c.family_expires_at <= sa.func.now()).label("too_old"),
                seconds_ago(rt.c.last_used_at, IDLE_DAYS * 86400).label("idle"),
                accounts.c.disabled_at.is_not(None).label("disabled"))
                .join(accounts, accounts.c.id == rt.c.account_id).where(rt.c.hash == h)
                .with_for_update(of=rt)).first()
            if row is None or row.revoked_at is not None or row.too_old or row.idle or row.disabled:
                outcome = None
            elif row.stale:                               # a token replaced long ago, back again: treat as stolen
                c.execute(sa.update(rt).where(rt.c.family == row.family, rt.c.revoked_at.is_(None))
                          .values(revoked_at=sa.func.now()))
                self._audit(c, None, "session-reused", row.account_id, family=row.family)
                outcome = None
            else:
                c.execute(sa.update(rt).where(rt.c.hash == h).values(
                    replaced_at=sa.func.coalesce(rt.c.replaced_at, sa.func.now()), last_used_at=sa.func.now()))
                new, _ = self._start_session(c, row.account_id, row.family, row.family_expires_at)
                acct = Account.of(c.execute(sa.select(accounts).where(accounts.c.id == row.account_id)).one())
                outcome = Session(acct, new, row.family)
        if outcome is None:
            raise SessionInvalid("sign in again")
        return outcome

    def sign_out(self, token: str, all: bool = False) -> bool:
        """End this session, or every one of its account's. False, and nothing ended, if the token is unknown or
        no longer live (revoked, replaced past the grace, idle or too old): an old token from a log or a backup
        must not sign anyone out."""
        rt = refresh_tokens
        with self.db.tx() as c:
            row = c.execute(sa.select(rt.c.account_id, rt.c.family).where(
                rt.c.hash == digest(token if isinstance(token, str) else ""), rt.c.revoked_at.is_(None),
                rt.c.replaced_at.is_(None) | ~seconds_ago(rt.c.replaced_at, GRACE_S),
                rt.c.family_expires_at > sa.func.now(), ~seconds_ago(rt.c.last_used_at, IDLE_DAYS * 86400))).first()
            if row is None:
                return False
            where = rt.c.account_id == row.account_id if all else rt.c.family == row.family
            c.execute(sa.update(rt).where(where, rt.c.revoked_at.is_(None)).values(revoked_at=sa.func.now()))
            self._audit(c, row.account_id, "signed-out-everywhere" if all else "signed-out", row.account_id)
            return True

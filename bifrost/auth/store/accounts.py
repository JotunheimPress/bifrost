"""Accounts, invitations and sign-in (plan S-2)."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import List, Optional

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import insert

from . import passwords
from .base import INVITE_DAYS, Account, Session, StoreBase, clean_name, days, digest, new_id, new_secret
from .db import accounts, api_keys, invites, project_members, projects, refresh_tokens
from .errors import (BadCredentials, Disabled, Forbidden, InvalidInput, InviteInvalid, LastOwner, NameTaken,
                     NotFound, SessionInvalid, TooManyAttempts)

WAIT_FROM, WAIT_MAX = 5, 60


@dataclass(frozen=True)
class Invite:
    id: str
    created_at: datetime
    expires_at: datetime


def _password(password: object) -> str:
    if not passwords.acceptable(password):
        raise InvalidInput(f"a password is {passwords.MIN_LEN}–{passwords.MAX_LEN} characters")
    return password                                  # type: ignore[return-value]


class AccountsMixin(StoreBase):
    # ---- making accounts ----
    def _insert_account(self, c: sa.Connection, name_key: tuple[str, str], stored: str, *, is_admin: bool = False,
                        can_create_projects: bool = False, account_id: Optional[str] = None, created_at=None) -> Account:
        values = dict(id=account_id or new_id(), name=name_key[0], name_key=name_key[1], password=stored, is_admin=is_admin,
                      can_create_projects=can_create_projects)
        if created_at is not None:
            values["created_at"] = created_at
        row = c.execute(insert(accounts).values(**values).on_conflict_do_nothing().returning(*accounts.c)).first()
        if row is None:
            raise NameTaken("that name is taken")
        return Account.of(row)

    def create_admin(self, name: str, password: str) -> Account:
        """For the machine's owner, from the command line: an admin account, no invite needed. It may create projects:
        otherwise the first admin of a new install can't use any frontend until it finds where to allow itself."""
        key, stored = clean_name(name), passwords.make(_password(password))
        with self.db.tx() as c:
            acct = self._insert_account(c, key, stored, is_admin=True, can_create_projects=True)
            self._audit(c, None, "account-created", acct.id, admin=True, can_create_projects=True)
            return acct

    def add_account(self, by: str, name: str, password: str, *, can_create_projects: bool = False) -> Account:
        """An admin makes someone's account with a first password, no invite needed. Never an admin account."""
        with self.db.tx() as c:                                  # who may, before what they sent
            if not self._actor(c, by).is_admin:
                raise Forbidden("only an admin makes accounts")
        key, stored = clean_name(name), passwords.make(_password(password))
        with self.db.tx() as c:
            if not self._actor(c, by).is_admin:
                raise Forbidden("only an admin makes accounts")
            acct = self._insert_account(c, key, stored, can_create_projects=bool(can_create_projects))
            self._audit(c, by, "account-created", acct.id, can_create_projects=acct.can_create_projects)
            return acct

    def reset_password(self, name: str, password: str) -> Account:
        """For the machine's owner, from the command line, like `create_admin`: a new password for a named account,
        told to the person at their next sign-in. Its sessions end and any sign-in wait is lifted."""
        key, stored = clean_name(name)[1], passwords.make(_password(password))
        with self.db.tx() as c:
            row = c.execute(sa.update(accounts).where(accounts.c.name_key == key).values(
                password=stored, password_reset_notice=True, failed_signins=0, wait_until=None)
                .returning(*accounts.c)).first()
            if row is None:
                raise NotFound("no account with that name")
            self._end_sessions(c, row.id)
            self._audit(c, None, "password-reset", row.id, by="command line")
            return Account.of(row)

    def create_invite(self, by: str) -> tuple[Invite, str]:
        """A single-use sign-up code. The code is returned once; only its hash is kept."""
        code = new_secret()
        with self.db.tx() as c:
            if not self._actor(c, by).is_admin:
                raise Forbidden("only an admin invites")
            row = c.execute(sa.insert(invites).values(id=new_id(), hash=digest(code), created_by=by,
                                                      expires_at=days(INVITE_DAYS))
                            .returning(invites.c.id, invites.c.created_at, invites.c.expires_at)).one()
            self._audit(c, by, "invite-created", row.id)
            return Invite(row.id, row.created_at, row.expires_at), code

    def revoke_invite(self, by: str, invite_id: str) -> None:
        with self.db.tx() as c:
            if not self._actor(c, by).is_admin:
                raise Forbidden("only an admin revokes invites")
            done = c.execute(sa.update(invites).where(invites.c.id == invite_id, invites.c.used_at.is_(None),
                                                      invites.c.revoked_at.is_(None))
                             .values(revoked_at=sa.func.now()).returning(invites.c.id)).first()
            if done is None:
                raise NotFound("no open invite with that id")
            self._audit(c, by, "invite-revoked", invite_id)

    def create_account(self, code: str, name: str, password: str) -> Account:
        key, stored = clean_name(name), passwords.make(_password(password))
        with self.db.tx() as c:
            inv = c.execute(sa.select(invites.c.id).where(
                invites.c.hash == digest(code if isinstance(code, str) else ""), invites.c.used_at.is_(None),
                invites.c.revoked_at.is_(None), invites.c.expires_at > sa.func.now()).with_for_update()).first()
            if inv is None:
                raise InviteInvalid("that invite can't be used")
            acct = self._insert_account(c, key, stored)
            c.execute(sa.update(invites).where(invites.c.id == inv.id).values(used_by=acct.id, used_at=sa.func.now()))
            self._audit(c, acct.id, "account-created", acct.id, invite=inv.id)
            return acct

    # ---- signing in ----
    def sign_in(self, name: str, password: str) -> Session:
        try:
            key = clean_name(name)[1]
        except InvalidInput:
            self._unknown_name()
            raise BadCredentials("wrong name or password") from None
        with self.db.tx() as c:
            row = c.execute(sa.select(accounts.c.id, accounts.c.password, sa.func.coalesce(sa.func.ceil(sa.extract(
                "epoch", accounts.c.wait_until - sa.func.now())), 0).label("wait")).where(accounts.c.name_key == key)).first()
        if row is None:
            self._unknown_name()
            raise BadCredentials("wrong name or password")
        if row.wait > 0:
            raise TooManyAttempts(int(row.wait))
        right = passwords.check(password, row.password)
        with self.db.tx() as c:
            if not right:
                c.execute(sa.text(
                    "update accounts set failed_signins = failed_signins + 1, wait_until = case "
                    "when failed_signins + 1 >= :start then now() + make_interval("
                    "secs => least(:most, power(2, failed_signins + 1 - :start))) else wait_until end where id = :id"),
                    {"id": row.id, "start": WAIT_FROM, "most": WAIT_MAX})
                self._audit(c, None, "sign-in-failed", row.id)
                outcome = None
            else:
                acct = c.execute(sa.update(accounts).where(accounts.c.id == row.id).values(
                    failed_signins=0, wait_until=None, password_reset_notice=False).returning(
                    *accounts.c, sa.select(accounts.c.password_reset_notice).where(accounts.c.id == row.id)
                    .scalar_subquery().label("notice"))).one()
                if acct.disabled_at is not None:
                    outcome = "disabled"
                else:
                    token, family = self._start_session(c, row.id)
                    self._audit(c, row.id, "signed-in", row.id)
                    outcome = Session(Account.of(acct), token, family, bool(acct.notice))
        if outcome is None:
            raise BadCredentials("wrong name or password")
        if outcome == "disabled":
            raise Disabled("this account is disabled")
        return outcome

    def _unknown_name(self) -> None:
        """The same work as a wrong password: one scrypt and one write, so timing doesn't tell names that exist."""
        passwords.waste()
        with self.db.tx() as c:
            self._audit(c, None, "sign-in-failed", "")

    # ---- reading and managing ----
    def account(self, account_id: str) -> Optional[Account]:
        with self.db.tx() as c:
            row = c.execute(sa.select(accounts).where(accounts.c.id == account_id)).first()
        return None if row is None else Account.of(row)

    def accounts(self, by: str) -> List[Account]:
        with self.db.tx() as c:
            if not self._actor(c, by).is_admin:
                raise Forbidden("only an admin lists accounts")
            return [Account.of(r) for r in c.execute(sa.select(accounts).order_by(accounts.c.name_key))]

    def update_account(self, by: str, account_id: str, *, disabled: Optional[bool] = None,
                       can_create_projects: Optional[bool] = None, new_password: Optional[str] = None,
                       name: Optional[str] = None) -> Account:
        """An admin renames, disables or enables an account, lets it create projects, or resets its password. Disabling
        and resetting end its sessions; a reset is told to the person at their next sign-in (spec D-4)."""
        stored = passwords.make(_password(new_password)) if new_password is not None else None
        with self.db.tx() as c:
            if not self._actor(c, by).is_admin:
                raise Forbidden("only an admin manages accounts")
            was = c.execute(sa.select(accounts.c.name).where(accounts.c.id == account_id).with_for_update()).first()
            if was is None:
                raise NotFound("no such account")
            if disabled and account_id == by:
                raise InvalidInput("an admin can't disable their own account")
            values: dict = {}
            if name is not None:
                shown, key = clean_name(name)
                if shown != was.name:
                    values.update(name=shown, name_key=key)
                    self._audit(c, by, "account-renamed", account_id, old=was.name, new=shown)
            if disabled is not None:
                values["disabled_at"] = sa.func.now() if disabled else None
                self._audit(c, by, "account-disabled" if disabled else "account-enabled", account_id)
            if can_create_projects is not None:
                values["can_create_projects"] = bool(can_create_projects)
                self._audit(c, by, "account-changed", account_id, can_create_projects=bool(can_create_projects))
            if stored is not None:
                values.update(password=stored, password_reset_notice=True, failed_signins=0, wait_until=None)
                self._audit(c, by, "password-reset", account_id)
            if disabled or stored is not None:
                self._end_sessions(c, account_id)
            try:
                row = c.execute(sa.update(accounts).where(accounts.c.id == account_id).values(**values)
                                .returning(*accounts.c)).one() if values else \
                    c.execute(sa.select(accounts).where(accounts.c.id == account_id)).one()
            except sa.exc.IntegrityError:                          # the only rule a value here can break
                raise NameTaken("that name is taken") from None
            return Account.of(row)

    def delete_account(self, by: str, account_id: str) -> None:
        """An admin deletes someone's account, for good. Its sessions, invites and memberships go, and so do the
        projects it has to itself. A project it shares keeps going under another owner; if it is the only owner
        of one, LastOwner. The audit keeps its rows. What other services hold for a deleted project stays there."""
        with self.db.tx() as c:
            # Both rows, in one order, so two admins deleting each other can't leave none.
            found = set(c.scalars(sa.select(accounts.c.id).where(accounts.c.id.in_([by, account_id]))
                                  .order_by(accounts.c.id).with_for_update()))
            if not self._actor(c, by).is_admin:
                raise Forbidden("only an admin deletes accounts")
            if account_id not in found:
                raise NotFound("no such account")
            if account_id == by:
                raise InvalidInput("an admin can't delete their own account")
            touched = c.execute(sa.select(projects.c.id, projects.c.name).where(sa.or_(
                projects.c.created_by == account_id,
                projects.c.id.in_(sa.select(project_members.c.project_id)
                                  .where(project_members.c.account_id == account_id)),
                projects.c.id.in_(sa.select(api_keys.c.project_id).where(api_keys.c.created_by == account_id))))
                .order_by(projects.c.id).with_for_update()).all()
            gone, stuck = [], []
            for p in touched:
                others = c.execute(sa.select(project_members.c.account_id, project_members.c.role).where(
                    project_members.c.project_id == p.id, project_members.c.account_id != account_id)
                    .order_by(project_members.c.account_id)).all()
                heir = next((m.account_id for m in others if m.role == "owner"), None)
                if heir:
                    c.execute(sa.update(projects).where(projects.c.id == p.id, projects.c.created_by == account_id)
                              .values(created_by=heir))
                    c.execute(sa.update(api_keys).where(api_keys.c.project_id == p.id,
                                                        api_keys.c.created_by == account_id).values(created_by=heir))
                elif others:
                    stuck.append(p.name)
                else:
                    c.execute(sa.delete(projects).where(projects.c.id == p.id))
                    self._audit(c, by, "project-deleted", p.id, name=p.name, members=[account_id])
                    gone.append(p.id)
            if stuck:
                raise LastOwner("they are the only owner of a shared project: " + ", ".join(stuck)
                                + ". Make someone else an owner first")
            c.execute(sa.delete(project_members).where(project_members.c.account_id == account_id))
            c.execute(sa.delete(refresh_tokens).where(refresh_tokens.c.account_id == account_id))
            c.execute(sa.update(invites).where(invites.c.used_by == account_id).values(used_by=None))
            c.execute(sa.delete(invites).where(invites.c.created_by == account_id))
            name = c.scalar(sa.delete(accounts).where(accounts.c.id == account_id).returning(accounts.c.name))
            self._audit(c, by, "account-deleted", account_id, name=name, projects=gone)

    def change_password(self, account_id: str, old: str, new: str, keep: Optional[str] = None) -> None:
        """The person's own change. Every other session ends; `keep` is the caller's refresh token."""
        _password(new)
        with self.db.tx() as c:
            row = self._actor(c, account_id)
            family = c.scalar(sa.select(refresh_tokens.c.family).where(
                refresh_tokens.c.hash == digest(keep), refresh_tokens.c.account_id == account_id)) if keep else None
        if not passwords.check(old, row.password):
            raise BadCredentials("wrong password")
        if keep and family is None:
            raise SessionInvalid("that session isn't this account's")
        stored = passwords.make(new)
        with self.db.tx() as c:
            c.execute(sa.update(accounts).where(accounts.c.id == account_id).values(password=stored))
            self._end_sessions(c, account_id, except_family=family)
            self._audit(c, account_id, "password-changed", account_id)

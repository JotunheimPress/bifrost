"""Projects, their members, and reading the audit log (plan S-4)."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import List, Optional

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import insert

from .base import StoreBase, clean_name, new_id
from .db import accounts, api_keys, audit, project_members, projects
from .errors import Forbidden, InvalidInput, LastOwner, NotFound

ROLES = ("owner", "editor", "tester", "viewer")


@dataclass(frozen=True)
class Member:
    account_id: str
    name: str
    role: str


@dataclass(frozen=True)
class Project:
    id: str
    name: str
    created_at: datetime


@dataclass(frozen=True)
class AuditEntry:
    at: datetime
    actor: str
    action: str
    subject: str
    detail: dict


class ProjectsMixin(StoreBase):
    def create_project(self, by: str, name: str) -> Project:
        shown = clean_name(name, 100)[0]
        with self.db.tx() as c:
            if not self._actor(c, by).can_create_projects:
                raise Forbidden("this account can't create projects")
            row = c.execute(sa.insert(projects).values(id=new_id(), name=shown, created_by=by)
                            .returning(projects.c.id, projects.c.name, projects.c.created_at)).one()
            c.execute(sa.insert(project_members).values(project_id=row.id, account_id=by, role="owner"))
            self._audit(c, by, "project-created", row.id)
            return Project(row.id, row.name, row.created_at)

    def project_role(self, account_id: str, project_id: str) -> Optional[str]:
        """The account's role in the project, or None: no role, no such project, or a disabled account."""
        with self.db.tx() as c:
            return c.scalar(sa.select(project_members.c.role)
                            .join(accounts, accounts.c.id == project_members.c.account_id)
                            .where(project_members.c.project_id == project_id, project_members.c.account_id == account_id,
                                   accounts.c.disabled_at.is_(None)))

    def projects_of(self, account_id: str) -> List[tuple[Project, str]]:
        with self.db.tx() as c:
            rows = c.execute(sa.select(projects, project_members.c.role)
                             .join(project_members, project_members.c.project_id == projects.c.id)
                             .where(project_members.c.account_id == account_id).order_by(projects.c.name)).all()
        return [(Project(r.id, r.name, r.created_at), r.role) for r in rows]

    def _owner(self, c: sa.Connection, by: str, project_id: str, what: str = "manages members") -> None:
        """`by` owns the project. Its row is held, so two owners can't both leave at once."""
        self._actor(c, by)
        if c.execute(sa.select(projects.c.id).where(projects.c.id == project_id).with_for_update()).first() is None:
            raise NotFound("no such project")
        role = c.scalar(sa.select(project_members.c.role).where(project_members.c.project_id == project_id,
                                                                project_members.c.account_id == by))
        if role is None:
            raise NotFound("no such project")
        if role != "owner":
            raise Forbidden(f"only an owner {what}")

    @staticmethod
    def _left_owner(c: sa.Connection, project_id: str, account_id: str) -> None:
        others = c.scalar(sa.select(sa.func.count()).where(
            project_members.c.project_id == project_id, project_members.c.role == "owner",
            project_members.c.account_id != account_id))
        if not others:
            raise LastOwner("a project keeps at least one owner")

    def rename_project(self, by: str, project_id: str, name: str) -> Project:
        """Owner only (plan-project-rename-delete.md D-1). The same name changes nothing (D-2)."""
        with self.db.tx() as c:
            self._owner(c, by, project_id, "renames a project")      # who may, before what they sent
            shown = clean_name(name, 100)[0]
            row = c.execute(sa.select(projects.c.name, projects.c.created_at)
                            .where(projects.c.id == project_id)).one()
            if row.name != shown:
                c.execute(sa.update(projects).where(projects.c.id == project_id).values(name=shown))
                self._audit(c, by, "project-renamed", project_id, old=row.name, new=shown)
            return Project(project_id, shown, row.created_at)

    def delete_project(self, by: str, project_id: str) -> None:
        """Owner only. Members and API keys go with it (the schema's cascade), and the audit entry says
        which; the audit stays (D-3). Tokens already issued for it run out by themselves (D-4)."""
        with self.db.tx() as c:
            self._owner(c, by, project_id, "deletes a project")
            members = c.scalars(sa.select(project_members.c.account_id)
                                .where(project_members.c.project_id == project_id)
                                .order_by(project_members.c.account_id)).all()
            keys = c.scalars(sa.select(api_keys.c.id).where(api_keys.c.project_id == project_id,
                                                           api_keys.c.revoked_at.is_(None))
                             .order_by(api_keys.c.id)).all()
            name = c.scalar(sa.delete(projects).where(projects.c.id == project_id).returning(projects.c.name))
            self._audit(c, by, "project-deleted", project_id, name=name, members=list(members), api_keys=list(keys))

    def set_member(self, by: str, project_id: str, account_id: str, role: str) -> None:
        if role not in ROLES:
            raise InvalidInput(f"a role is one of {', '.join(ROLES)}")
        with self.db.tx() as c:
            self._owner(c, by, project_id)
            if c.execute(sa.select(accounts.c.id).where(accounts.c.id == account_id)).first() is None:
                raise NotFound("no such account")
            if role != "owner":
                self._left_owner(c, project_id, account_id)
            c.execute(insert(project_members).values(project_id=project_id, account_id=account_id, role=role)
                      .on_conflict_do_update(index_elements=["project_id", "account_id"], set_={"role": role}))
            self._audit(c, by, "member-set", project_id, account=account_id, role=role)

    def remove_member(self, by: str, project_id: str, account_id: str) -> None:
        with self.db.tx() as c:
            self._owner(c, by, project_id)
            self._left_owner(c, project_id, account_id)
            gone = c.execute(sa.delete(project_members).where(project_members.c.project_id == project_id,
                                                              project_members.c.account_id == account_id)
                             .returning(project_members.c.account_id)).first()
            if gone is None:
                raise NotFound("not a member")
            self._audit(c, by, "member-removed", project_id, account=account_id)

    def members(self, by: str, project_id: str) -> List[Member]:
        with self.db.tx() as c:
            self._owner(c, by, project_id)
            rows = c.execute(sa.select(project_members.c.account_id, accounts.c.name, project_members.c.role)
                             .join(accounts, accounts.c.id == project_members.c.account_id)
                             .where(project_members.c.project_id == project_id).order_by(accounts.c.name_key)).all()
        return [Member(*r) for r in rows]

    def audit(self, by: str, limit: int = 100) -> List[AuditEntry]:
        with self.db.tx() as c:
            if not self._actor(c, by).is_admin:
                raise Forbidden("only an admin reads the audit log")
            rows = c.execute(sa.select(audit.c.at, audit.c.actor, audit.c.action, audit.c.subject, audit.c.detail)
                             .order_by(audit.c.id.desc()).limit(max(1, min(int(limit), 1000)))).all()
        return [AuditEntry(*r) for r in rows]

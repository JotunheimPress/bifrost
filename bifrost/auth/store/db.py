"""The `jp_auth` tables and the connection to them (docs/plan-account-store.md).

Tables are unqualified: the login's search_path names the schema, as `stack db add` sets it up.
"""
from __future__ import annotations

import logging
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional

import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy.dialects.postgresql import JSONB

from .errors import SchemaTooNew, StoreUnavailable

log = logging.getLogger(__name__)
TS = sa.DateTime(timezone=True)
meta = sa.MetaData()
_false = sa.text("false")

accounts = sa.Table(
    "accounts", meta,
    sa.Column("id", sa.Text, primary_key=True),
    sa.Column("name", sa.Text, nullable=False),
    sa.Column("name_key", sa.Text, nullable=False),
    sa.Column("password", sa.Text, nullable=False),
    sa.Column("is_admin", sa.Boolean, nullable=False, server_default=_false),
    sa.Column("can_create_projects", sa.Boolean, nullable=False, server_default=_false),
    sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
    sa.Column("disabled_at", TS),
    sa.Column("password_reset_notice", sa.Boolean, nullable=False, server_default=_false),
    sa.Column("failed_signins", sa.Integer, nullable=False, server_default=sa.text("0")),
    sa.Column("wait_until", TS),
    sa.UniqueConstraint("name_key", name="accounts_name_key_key"))
refresh_tokens = sa.Table(
    "refresh_tokens", meta,
    sa.Column("hash", sa.Text, primary_key=True),
    sa.Column("account_id", sa.Text, sa.ForeignKey("accounts.id"), nullable=False),
    sa.Column("family", sa.Text, nullable=False),
    sa.Column("created_at", TS, nullable=False),
    sa.Column("last_used_at", TS, nullable=False),
    sa.Column("family_expires_at", TS, nullable=False),
    sa.Column("replaced_at", TS),
    sa.Column("revoked_at", TS),
    sa.Index("refresh_tokens_by_family", "family"),
    sa.Index("refresh_tokens_by_account", "account_id"))
invites = sa.Table(
    "invites", meta,
    sa.Column("id", sa.Text, primary_key=True),
    sa.Column("hash", sa.Text, nullable=False),
    sa.Column("created_by", sa.Text, sa.ForeignKey("accounts.id"), nullable=False),
    sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
    sa.Column("expires_at", TS, nullable=False),
    sa.Column("used_by", sa.Text, sa.ForeignKey("accounts.id")),
    sa.Column("used_at", TS),
    sa.Column("revoked_at", TS),
    sa.UniqueConstraint("hash", name="invites_hash_key"))
projects = sa.Table(
    "projects", meta,
    sa.Column("id", sa.Text, primary_key=True),
    sa.Column("name", sa.Text, nullable=False),
    sa.Column("created_by", sa.Text, sa.ForeignKey("accounts.id"), nullable=False),
    sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()))
project_members = sa.Table(
    "project_members", meta,
    sa.Column("project_id", sa.Text, sa.ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True),
    sa.Column("account_id", sa.Text, sa.ForeignKey("accounts.id"), primary_key=True),
    sa.Column("role", sa.Text, nullable=False),
    sa.CheckConstraint("role in ('owner', 'editor', 'tester', 'viewer')", name="project_members_role_check"),
    sa.Index("project_members_by_account", "account_id"))
api_keys = sa.Table(
    "api_keys", meta,
    sa.Column("id", sa.Text, primary_key=True),
    sa.Column("hash", sa.Text, nullable=False),
    sa.Column("project_id", sa.Text, sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
    sa.Column("world_id", sa.Text),
    sa.Column("created_by", sa.Text, sa.ForeignKey("accounts.id"), nullable=False),
    sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
    sa.Column("revoked_at", TS),
    sa.UniqueConstraint("hash", name="api_keys_hash_key"))
audit = sa.Table(
    "audit", meta,
    sa.Column("id", sa.BigInteger, sa.Identity(), primary_key=True),
    sa.Column("at", TS, nullable=False, server_default=sa.func.now()),
    sa.Column("actor", sa.Text, nullable=False),
    sa.Column("action", sa.Text, nullable=False),
    sa.Column("subject", sa.Text, nullable=False, server_default=""),
    sa.Column("detail", JSONB, nullable=False, server_default=sa.text("'{}'::jsonb")))


def open_engine(url: str, schema: Optional[str] = None) -> sa.Engine:
    """`schema` is for tests; a stack login already has its own first in its search_path."""
    u = sa.make_url(url)
    if u.drivername in ("postgres", "postgresql"):
        u = u.set(drivername="postgresql+psycopg")
    options = "-c statement_timeout=5000" + (f" -c search_path={schema},public" if schema else "")
    return sa.create_engine(u, pool_pre_ping=True, pool_size=5, max_overflow=5, pool_timeout=3,
                            connect_args={"connect_timeout": 3, "options": options})


_DOWN = (sa.exc.OperationalError, sa.exc.InterfaceError)


class Db:
    def __init__(self, engine: sa.Engine):
        self.engine = engine

    @contextmanager
    def tx(self) -> Iterator[sa.Connection]:
        try:
            with self.engine.begin() as conn:
                yield conn
        except sa.exc.DBAPIError as exc:
            if isinstance(exc, _DOWN) or exc.connection_invalidated:
                raise _unavailable(exc) from exc
            raise
        except sa.exc.TimeoutError as exc:
            raise _unavailable(exc) from exc


def _unavailable(exc: Exception) -> StoreUnavailable:
    why = str(getattr(exc, "orig", None) or exc).strip().splitlines()
    log.warning("account database: %s", why[-1] if why else type(exc).__name__)
    return StoreUnavailable("the account database can't be reached")


def migrate(engine: sa.Engine) -> None:
    """Bring the schema up to date, one service at a time, in one transaction."""
    with Db(engine).tx() as conn:
        conn.execute(sa.text("set local statement_timeout = 120000"))
        conn.execute(sa.text("select pg_advisory_xact_lock(hashtext('bifrost:jp_auth:' || current_schema()))"))
        cfg = Config()
        cfg.set_main_option("script_location", str(Path(__file__).parent / "migrations").replace("%", "%%"))
        cfg.attributes["connection"] = conn
        known = {r.revision for r in ScriptDirectory.from_config(cfg).walk_revisions()}
        for rev in MigrationContext.configure(conn).get_current_heads():
            if rev not in known:
                raise SchemaTooNew(f"the account database is at {rev}, which this bifrost doesn't know: update it")
        command.upgrade(cfg, "head")

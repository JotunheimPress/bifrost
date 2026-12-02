"""The jp_auth schema and its migrations (plan-account-store.md S-1)."""
from __future__ import annotations

import threading

import pytest
import sqlalchemy as sa

from tests import pgtest

pytestmark = pgtest.live


@pytest.fixture
def scratch():
    s = pgtest.Scratch(migrated=False)
    yield s
    s.close()


def test_from_empty_twice_and_four_at_once(scratch):
    from bifrost.auth.store import db
    errors = []

    def one():
        try:
            db.migrate(scratch.engine)
        except Exception as exc:          # noqa: BLE001
            errors.append(exc)
    ts = [threading.Thread(target=one) for _ in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert errors == []
    db.migrate(scratch.engine)
    assert {r[0] for r in scratch.sql("select tablename from pg_tables where schemaname = current_schema()")} == {
        "accounts", "refresh_tokens", "invites", "projects", "project_members", "api_keys", "audit", "alembic_version"}


def test_the_migrations_make_the_tables_in_code(scratch):
    from alembic.autogenerate import compare_metadata
    from alembic.runtime.migration import MigrationContext

    from bifrost.auth.store import db
    db.migrate(scratch.engine)
    with scratch.engine.connect() as c:
        diff = compare_metadata(MigrationContext.configure(c, opts={"compare_type": True}), db.meta)
    assert diff == []


def test_a_newer_database_is_refused(scratch):
    from bifrost.auth.store import db
    db.migrate(scratch.engine)
    scratch.sql("update alembic_version set version_num = '9999'")
    with pytest.raises(db.SchemaTooNew):
        db.migrate(scratch.engine)


def test_down_is_said_quickly():
    from bifrost.auth.store import db
    e = db.open_engine("postgresql://x:y@127.0.0.1:1/none")
    with pytest.raises(db.StoreUnavailable):
        with db.Db(e).tx() as c:
            c.execute(sa.text("select 1"))

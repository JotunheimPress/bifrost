"""The auth service (docs/plan-auth-server.md). The contract tests need BIFROST_PG_LIVE=1."""
from __future__ import annotations

import stat

import pytest
from fastapi.testclient import TestClient

from bifrost.auth.keys import KeyStore, keys_from_jwks
from bifrost.auth.server import SettingsError, create_app, read
from tests import pgtest

NOWHERE = "postgresql://jp_auth:pw@127.0.0.1:1/jotunheim"      # nothing listens on port 1


def write(path, text):
    path.write_text(text)
    return path


@pytest.fixture
def offline(tmp_path):
    """The app with a database that can't be reached."""
    app = create_app(write(tmp_path / "jp_auth.env", f"DATABASE_URL={NOWHERE}\n"), tmp_path / "data")
    with TestClient(app) as client:
        yield client


@pytest.fixture
def live(tmp_path, scratch):
    """The app on a scratch schema of the scratch Postgres."""
    cfg = write(tmp_path / "jp_auth.env", f"DATABASE_URL={pgtest.url()}\nPGSCHEMA={scratch.schema}\n")
    app = create_app(cfg, tmp_path / "data")
    with TestClient(app) as client:
        client.scratch = scratch
        yield client


# ---- S-1: settings, key, health, JWKS ----------------------------------------------------------

def test_settings_file_as_stack_db_writes_it(tmp_path):
    f = write(tmp_path / "x.env", "# made by stack db\nexport DATABASE_URL='postgresql://u:p@postgres:5432/jotunheim'\n"
                                  "PGHOST=postgres\nPGPASSWORD=p\n\nPGSCHEMA=\"jp_auth\"\nnot a line\n")
    s = read(f)
    assert (s.database_url, s.schema) == ("postgresql://u:p@postgres:5432/jotunheim", "jp_auth")
    assert "p@postgres" not in repr(s)


@pytest.mark.parametrize("text, says", [
    (None, "is missing"), ("PGHOST=postgres\n", "has no DATABASE_URL"),
    ("DATABASE_URL=mysql://x\n", "not a PostgreSQL address"),
    ("DATABASE_URL=postgresql://x\nPGSCHEMA=a;drop\n", "not a plain schema name")])
def test_bad_settings_stop_the_service_and_name_the_file(tmp_path, text, says):
    f = tmp_path / "jp_auth.env"
    if text is not None:
        write(f, text)
    with pytest.raises(SettingsError) as e:
        create_app(f, tmp_path / "data")
    assert str(f) in str(e.value) and says in str(e.value)


def test_an_unusable_key_folder_stops_the_service(tmp_path):
    cfg = write(tmp_path / "jp_auth.env", f"DATABASE_URL={NOWHERE}\n")
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "jwt").write_text("a file, not a folder")
    with pytest.raises(SettingsError) as e:
        create_app(cfg, tmp_path / "data")
    assert str(tmp_path / "data" / "jwt") in str(e.value)


def test_the_key_is_made_once_and_private(tmp_path, offline):
    pem = tmp_path / "data" / "jwt" / "signing.pem"
    assert stat.S_IMODE(pem.stat().st_mode) == 0o600
    assert stat.S_IMODE(pem.parent.stat().st_mode) == 0o700


def test_jwks_is_the_signing_key_and_needs_no_database(tmp_path, offline):
    r = offline.get("/api/v1/auth/jwks")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    kid = KeyStore(tmp_path / "data" / "jwt").current()[1]
    assert list(keys_from_jwks(r.json())) == [kid]


def test_without_the_database_health_says_so(offline):
    r = offline.get("/api/health")
    assert r.status_code == 503 and r.json() == {"ok": False, "database": "down"}


def test_an_unknown_route_is_a_problem_not_html(offline):
    r = offline.get("/api/v1/auth/nothing")
    assert r.status_code == 404 and r.headers["content-type"] == "application/problem+json"
    assert offline.get("/docs").status_code == 404 and offline.get("/openapi.json").status_code == 404


@pgtest.live
def test_health_recovers_without_a_restart(live):
    assert live.get("/api/health").json() == {"ok": True, "database": "up"}
    pgtest.stop()
    try:
        r = live.get("/api/health")
        assert r.status_code == 503 and r.json()["database"] == "down"
    finally:
        pgtest.start()
    assert live.get("/api/health").json()["ok"] is True

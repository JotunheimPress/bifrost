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


# ---- S-2: sign-in and sessions -----------------------------------------------------------------

from concurrent.futures import ThreadPoolExecutor  # noqa: E402

from bifrost.auth import verify  # noqa: E402

AUTH = "/api/v1/auth"


@pytest.fixture
def people(live, store, admin, person):
    """(client, store, admin, make): make("Name") -> (account, password)."""
    def make(name, password="a good password", projects=False):
        acct = person(name, password)
        if projects:
            store.update_account(admin.id, acct.id, can_create_projects=True)
        return acct, password
    return live, store, admin, make


def sign_in(client, name, password="a good password"):
    return client.post(f"{AUTH}/sign-in", json={"name": name, "password": password})


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def claims(client, token):
    return verify(token, keys_from_jwks(client.get(f"{AUTH}/jwks").json()))


def problem_type(r):
    return r.json()["type"].rsplit(":", 1)[-1]


def test_an_auth_route_answers_503_with_what_to_check(offline):
    r = sign_in(offline, "anyone", "a good password")
    assert r.status_code == 503 and problem_type(r) == "auth-unavailable"
    assert "restart jp-auth" in r.json()["detail"]


@pgtest.live
def test_sign_in_gives_tokens_the_jwks_verifies(people):
    client, store, admin, make = people
    ann, _ = make("Ann")
    r = sign_in(client, "ann")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    body = r.json()
    c = claims(client, body["access_token"])
    assert (c.sub, c.kind, c.project_id, c.role) == (ann.id, "user", None, None)
    assert body["expires_in"] == 900 and body["token_type"] == "Bearer"
    assert body["account"]["name"] == "Ann" and body["password_reset_notice"] is False
    assert client.get(f"{AUTH}/me", headers=bearer(body["access_token"])).json()["account"]["id"] == ann.id


@pgtest.live
def test_refusals_look_alike_until_the_password_is_right(people):
    client, store, admin, make = people
    ann, _ = make("Ann")
    wrong, unknown = sign_in(client, "Ann", "not the password"), sign_in(client, "Nobody", "not the password")
    assert wrong.status_code == unknown.status_code == 401 and wrong.json() == unknown.json()
    store.update_account(admin.id, ann.id, disabled=True)
    assert sign_in(client, "Ann", "not the password").json() == wrong.json()
    r = sign_in(client, "Ann")
    assert r.status_code == 403 and problem_type(r) == "account-disabled"


@pgtest.live
def test_the_sixth_wrong_password_waits(people):
    client, store, admin, make = people
    make("Ann")
    codes = [sign_in(client, "Ann", "not the password").status_code for _ in range(5)]
    r = sign_in(client, "Ann")
    assert codes == [401] * 5 and r.status_code == 429 and int(r.headers["retry-after"]) >= 1
    assert problem_type(r) == "too-many-attempts"


@pgtest.live
def test_project_tokens_carry_the_role_or_none(people):
    client, store, admin, make = people
    ann, _ = make("Ann", projects=True)
    make("Bo")
    project = store.create_project(ann.id, "The Town")
    for name, role in (("Ann", "owner"), ("Bo", None)):
        rt = sign_in(client, name).json()["refresh_token"]
        r = client.post(f"{AUTH}/token", json={"refresh_token": rt, "project_id": project.id})
        c = claims(client, r.json()["access_token"])
        assert (c.project_id, c.role) == (project.id, role)
        r2 = client.post(f"{AUTH}/token", json={"refresh_token": r.json()["refresh_token"]})
        assert claims(client, r2.json()["access_token"]).project_id is None
    rt = sign_in(client, "Bo").json()["refresh_token"]
    r = client.post(f"{AUTH}/token", json={"refresh_token": rt, "project_id": "no-such-project"})
    assert r.status_code == 200 and claims(client, r.json()["access_token"]).role is None


@pgtest.live
def test_two_refreshes_of_one_token_at_once_both_work(people):
    client, store, admin, make = people
    make("Ann")
    rt = sign_in(client, "Ann").json()["refresh_token"]
    with ThreadPoolExecutor(2) as pool:
        rs = list(pool.map(lambda _: client.post(f"{AUTH}/token", json={"refresh_token": rt}), range(2)))
    assert [r.status_code for r in rs] == [200, 200]
    assert rs[0].json()["refresh_token"] != rs[1].json()["refresh_token"]


@pgtest.live
def test_sign_out_and_sign_out_everywhere(people):
    client, store, admin, make = people
    make("Ann")
    a, b, c = (sign_in(client, "Ann").json()["refresh_token"] for _ in range(3))
    assert client.post(f"{AUTH}/sign-out", json={"refresh_token": a}).status_code == 204
    assert client.post(f"{AUTH}/token", json={"refresh_token": a}).status_code == 401
    assert client.post(f"{AUTH}/token", json={"refresh_token": b}).status_code == 200
    assert client.post(f"{AUTH}/sign-out", json={"refresh_token": c, "all": True}).status_code == 204
    r = client.post(f"{AUTH}/token", json={"refresh_token": b})
    assert r.status_code == 401 and problem_type(r) == "unauthenticated"
    assert client.post(f"{AUTH}/sign-out", json={"refresh_token": "never issued"}).status_code == 204


@pgtest.live
def test_a_disabled_accounts_access_token_stops_at_once(people):
    client, store, admin, make = people
    ann, _ = make("Ann")
    token = sign_in(client, "Ann").json()["access_token"]
    assert client.get(f"{AUTH}/me", headers=bearer(token)).status_code == 200
    store.update_account(admin.id, ann.id, disabled=True)
    r = client.get(f"{AUTH}/me", headers=bearer(token))
    assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"


@pgtest.live
def test_changing_the_password_keeps_only_the_given_session(people):
    client, store, admin, make = people
    make("Ann")
    keep, other = sign_in(client, "Ann").json(), sign_in(client, "Ann").json()
    h = bearer(keep["access_token"])
    r = client.post(f"{AUTH}/me/password", headers=h, json={"old": "wrong one!", "new": "a new password"})
    assert r.status_code == 403 and problem_type(r) == "forbidden"
    r = client.post(f"{AUTH}/me/password", headers=h, json={"old": "a good password", "new": "a new password",
                                                             "refresh_token": keep["refresh_token"]})
    assert r.status_code == 204
    assert client.post(f"{AUTH}/token", json={"refresh_token": keep["refresh_token"]}).status_code == 200
    assert client.post(f"{AUTH}/token", json={"refresh_token": other["refresh_token"]}).status_code == 401
    assert sign_in(client, "Ann", "a new password").status_code == 200


@pgtest.live
@pytest.mark.parametrize("body", [{"name": 5, "password": "SECRET-pw-77"},
                                  {"name": "Ann", "password": "SECRET-pw-77", "token": "SECRET-tok-88"},
                                  {"password": "SECRET-pw-77"}])
def test_a_bad_body_never_echoes_what_was_sent(people, body):
    client, *_ = people
    r = client.post(f"{AUTH}/sign-in", json=body)
    assert r.status_code == 400 and problem_type(r) == "invalid-request"
    assert "SECRET" not in r.text


@pgtest.live
def test_a_token_in_the_query_string_is_not_read(people):
    client, store, admin, make = people
    make("Ann")
    token = sign_in(client, "Ann").json()["access_token"]
    assert client.get(f"{AUTH}/me?access_token={token}").status_code == 401

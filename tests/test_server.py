"""The auth service (docs/plan-auth-server.md). The contract tests need BIFROST_PG_LIVE=1."""
from __future__ import annotations

import json
import logging
import os
import stat
import subprocess
import sys
import uuid
from pathlib import Path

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


SECRET_KEYS = {"password", "old", "new", "new_password", "code", "refresh_token", "access_token"}


def _secrets(doc, out):
    if isinstance(doc, dict):
        for k, v in doc.items():
            if k in SECRET_KEYS and isinstance(v, str) and len(v) >= 8:
                out.add(v)
            _secrets(v, out)
    elif isinstance(doc, list):
        for v in doc:
            _secrets(v, out)


@pytest.fixture
def live(tmp_path, scratch):
    """The app on a scratch schema of the scratch Postgres. Every log record of the test is captured, and
    none may hold a password, invite code or token the test sent or got (plan S-4, likely failure 3)."""
    cfg = write(tmp_path / "jp_auth.env", f"DATABASE_URL={pgtest.url()}\nPGSCHEMA={scratch.schema}\n")
    app = create_app(cfg, tmp_path / "data")
    seen: set[str] = set()
    records: list[logging.LogRecord] = []
    keep = logging.Handler(logging.DEBUG)
    keep.emit = records.append
    root, level = logging.getLogger(), logging.getLogger().level
    root.addHandler(keep)
    root.setLevel(logging.DEBUG)
    with TestClient(app) as client:
        plain = client.request

        def request(method, url, **kw):
            _secrets(kw.get("json"), seen)
            r = plain(method, url, **kw)
            try:
                _secrets(r.json(), seen)
            except ValueError:
                pass
            return r

        client.request = request
        client.scratch = scratch
        try:
            yield client
        finally:
            root.removeHandler(keep)
            root.setLevel(level)
    access_lines = [r for r in records if r.name == "bifrost.auth.server.access"]
    assert access_lines, "the access log wasn't captured, so this check proves nothing"
    records = [r for r in records if not r.name.startswith("httpx")]   # the test's own client, not the service
    leaked = [r.getMessage() for r in records for x in seen if x in r.getMessage() or x in str(r.args)]
    assert not leaked, leaked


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
    ("DATABASE_URL=postgresql://x\nPGSCHEMA=a;drop\n", "not a plain schema name"),
    ("DATABASE_URL=postgresql://bad:url:x\n", "can't be read as an address")])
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


# ---- S-3: invitations, accounts, projects -------------------------------------------------------

def as_(client, name, password="a good password"):
    return bearer(sign_in(client, name, password).json()["access_token"])


@pgtest.live
def test_only_an_admin_manages_accounts(people):
    client, store, admin, make = people
    ann, _ = make("Ann")
    a, root = as_(client, "Ann"), as_(client, "Root Admin", "admin password 1")
    for method, path, body in (("post", "/invites", None), ("get", "/accounts", None),
                               ("patch", f"/accounts/{ann.id}", {"disabled": True})):
        r = client.request(method.upper(), AUTH + path, headers=a, json=body)
        assert r.status_code == 403 and problem_type(r) == "forbidden", path
    names = [x["name"] for x in client.get(f"{AUTH}/accounts", headers=root).json()["accounts"]]
    assert names == ["Ann", "Root Admin"]
    r = client.patch(f"{AUTH}/accounts/{ann.id}", headers=root, json={"disabled": True})
    assert r.status_code == 200 and r.json()["account"]["disabled"] is True
    assert client.patch(f"{AUTH}/accounts/nobody", headers=root, json={"disabled": True}).status_code == 404


@pgtest.live
def test_an_admin_adds_renames_and_deletes_an_account(people):
    client, store, admin, make = people
    make("Ann")
    a, root = as_(client, "Ann"), as_(client, "Root Admin", "admin password 1")
    new = {"name": "Bo", "password": "a good password", "can_create_projects": True}
    assert client.post(f"{AUTH}/accounts/new", json=new).status_code == 401
    assert client.post(f"{AUTH}/accounts/new", headers=a, json=new).status_code == 403
    r = client.post(f"{AUTH}/accounts/new", headers=root, json=new)
    assert r.status_code == 201 and r.json()["account"]["can_create_projects"] is True
    one = f"{AUTH}/accounts/{r.json()['account']['id']}"
    r = client.post(f"{AUTH}/accounts/new", headers=root, json=new)
    assert r.status_code == 409 and problem_type(r) == "conflict"
    b = as_(client, "Bo")
    assert client.patch(one, headers=root, json={"name": "Bob"}).json()["account"]["name"] == "Bob"
    assert client.patch(one, headers=root, json={"name": "ann"}).status_code == 409
    assert client.delete(one, headers=a).status_code == 403
    assert client.delete(f"{AUTH}/accounts/{admin.id}", headers=root).status_code == 400
    assert client.delete(one, headers=root).status_code == 204
    assert client.delete(one, headers=root).status_code == 404
    assert client.get(f"{AUTH}/me", headers=b).status_code == 401              # its access token stops at once


@pgtest.live
def test_an_invite_code_works_once(people):
    client, store, admin, make = people
    root = as_(client, "Root Admin", "admin password 1")
    inv = client.post(f"{AUTH}/invites", headers=root)
    assert inv.status_code == 201
    code = inv.json()["code"]
    new = {"code": code, "name": "Cara", "password": "cara's password"}
    r = client.post(f"{AUTH}/accounts", json=new)
    assert r.status_code == 201 and r.json()["account"]["name"] == "Cara"
    r = client.post(f"{AUTH}/accounts", json={**new, "name": "Cara Two"})
    assert r.status_code == 400 and problem_type(r) == "invalid-request"
    revoked = client.post(f"{AUTH}/invites", headers=root).json()
    assert client.delete(f"{AUTH}/invites/{revoked['id']}", headers=root).status_code == 204
    assert client.post(f"{AUTH}/accounts", json={**new, "code": revoked["code"], "name": "Dee"}).status_code == 400
    assert client.delete(f"{AUTH}/invites/{revoked['id']}", headers=root).status_code == 404
    taken = client.post(f"{AUTH}/accounts", json={**new, "code": client.post(f"{AUTH}/invites", headers=root)
                                                  .json()["code"], "name": "CARA"})
    assert taken.status_code == 409 and problem_type(taken) == "conflict"


@pgtest.live
def test_an_admins_reset_is_told_at_the_next_sign_in(people):
    client, store, admin, make = people
    ann, _ = make("Ann")
    root = as_(client, "Root Admin", "admin password 1")
    assert client.patch(f"{AUTH}/accounts/{ann.id}", headers=root, json={"new_password": "reset by admin"}).status_code == 200
    assert sign_in(client, "Ann").status_code == 401
    assert sign_in(client, "Ann", "reset by admin").json()["password_reset_notice"] is True
    assert sign_in(client, "Ann", "reset by admin").json()["password_reset_notice"] is False


@pgtest.live
def test_projects_and_their_members(people):
    client, store, admin, make = people
    ann, _ = make("Ann", projects=True)
    bo, _ = make("Bo")
    cy, _ = make("Cy")
    a, b, c = as_(client, "Ann"), as_(client, "Bo"), as_(client, "Cy")
    root = as_(client, "Root Admin", "admin password 1")
    r = client.post(f"{AUTH}/projects", headers=b, json={"name": "Bo's"})
    assert r.status_code == 403 and problem_type(r) == "forbidden"
    p = client.post(f"{AUTH}/projects", headers=a, json={"name": "The Town"}).json()["project"]
    members = f"{AUTH}/projects/{p['id']}/members"
    assert client.put(f"{members}/{bo.id}", headers=a, json={"role": "editor"}).status_code == 204
    assert [(m["name"], m["role"]) for m in client.get(members, headers=a).json()["members"]] == \
        [("Ann", "owner"), ("Bo", "editor")]
    assert client.get(members, headers=b).status_code == 403                      # a member, not owner
    for outsider in (c, root):                                                    # admin opens no project
        r = client.get(members, headers=outsider)
        assert r.status_code == 404 and problem_type(r) == "not-found"
    r = client.delete(f"{members}/{ann.id}", headers=a)
    assert r.status_code == 409 and problem_type(r) == "conflict"                 # the last owner
    r = client.put(f"{members}/{bo.id}", headers=a, json={"role": "boss"})
    assert r.status_code == 400 and "boss" not in r.text
    assert client.get(f"{AUTH}/projects", headers=b).json()["projects"][0]["role"] == "editor"
    rt = sign_in(client, "Cy").json()["refresh_token"]
    assert client.put(f"{members}/{cy.id}", headers=a, json={"role": "tester"}).status_code == 204
    t = client.post(f"{AUTH}/token", json={"refresh_token": rt, "project_id": p["id"]}).json()
    assert claims(client, t["access_token"]).role == "tester"
    assert client.delete(f"{members}/{cy.id}", headers=a).status_code == 204
    t = client.post(f"{AUTH}/token", json={"refresh_token": t["refresh_token"], "project_id": p["id"]}).json()
    assert claims(client, t["access_token"]).role is None


@pgtest.live
def test_an_owner_renames_and_deletes_a_project(people):
    """plan-project-rename-delete.md S-2."""
    client, store, admin, make = people
    ann, _ = make("Ann", projects=True)
    bo, _ = make("Bo")
    make("Cy")
    a, b, c = as_(client, "Ann"), as_(client, "Bo"), as_(client, "Cy")
    p = client.post(f"{AUTH}/projects", headers=a, json={"name": "The Town"}).json()["project"]
    url = f"{AUTH}/projects/{p['id']}"
    assert client.put(f"{url}/members/{bo.id}", headers=a, json={"role": "editor"}).status_code == 204
    r = client.patch(url, headers=a, json={"name": " The City "})
    assert r.status_code == 200 and r.json()["project"]["name"] == "The City"
    assert client.get(f"{AUTH}/projects", headers=b).json()["projects"][0]["name"] == "The City"
    for method in ("patch", "delete"):
        kw = {"json": {"name": "Mine"}} if method == "patch" else {}
        r = getattr(client, method)(url, headers=b, **kw)                        # an editor
        assert r.status_code == 403 and problem_type(r) == "forbidden"
        r = getattr(client, method)(url, headers=c, **kw)                        # not a member
        assert r.status_code == 404 and problem_type(r) == "not-found"
        r = getattr(client, method)(f"{AUTH}/projects/no-such", headers=a, **kw)
        assert r.status_code == 404
    r = client.patch(url, headers=a, json={"name": "  "})
    assert r.status_code == 400 and problem_type(r) == "invalid-request"
    assert client.delete(url, headers=a).status_code == 204
    assert client.get(f"{AUTH}/projects", headers=a).json()["projects"] == []
    assert client.get(f"{AUTH}/projects", headers=b).json()["projects"] == []
    assert client.delete(url, headers=a).status_code == 404


# ---- S-4: the command line, the record, the image -----------------------------------------------

ROOT = Path(__file__).resolve().parents[1]
ROUTES = {("POST", "/sign-in"), ("POST", "/token"), ("POST", "/sign-out"), ("GET", "/jwks"), ("GET", "/me"),
          ("POST", "/me/password"), ("POST", "/invites"), ("DELETE", "/invites/{invite_id}"),
          ("POST", "/accounts"), ("GET", "/accounts"), ("PATCH", "/accounts/{account_id}"),
          ("DELETE", "/accounts/{account_id}"), ("POST", "/accounts/new"),
          ("POST", "/projects"), ("GET", "/projects"), ("PATCH", "/projects/{project_id}"),
          ("DELETE", "/projects/{project_id}"), ("GET", "/projects/{project_id}/members"),
          ("PUT", "/projects/{project_id}/members/{account_id}"),
          ("DELETE", "/projects/{project_id}/members/{account_id}")}


def test_the_recorded_contract_is_the_code():
    from bifrost.auth.server.__main__ import openapi
    assert (ROOT / "openapi" / "v1.json").read_text() == openapi(), \
        "the API changed: python -m bifrost.auth.server openapi > openapi/v1.json, and say so in the PR"


def test_the_contract_has_every_route_and_nothing_else():
    doc = json.loads((ROOT / "openapi" / "v1.json").read_text())
    found = {(m.upper(), p.removeprefix(AUTH)) for p, ops in doc["paths"].items() for m in ops}
    assert found == ROUTES


def _cli(*args, stdin="", env=None):
    return subprocess.run([sys.executable, "-m", "bifrost.auth.server", *args], input=stdin, capture_output=True,
                          text=True, env={**os.environ, **(env or {})}, cwd=ROOT, timeout=60)


def test_the_cli_names_a_missing_settings_file(tmp_path):
    r = _cli("create-admin", "Op", stdin="admin password 9\n", env={"JP_AUTH_SETTINGS": str(tmp_path / "none.env")})
    assert r.returncode == 2 and str(tmp_path / "none.env") in r.stderr
    assert _cli("create-admin").returncode == 2 and "create-admin NAME" in _cli("create-admin").stderr


@pgtest.live
def test_create_admin_and_reset_from_the_command_line(live, tmp_path):
    env = {"JP_AUTH_SETTINGS": str(tmp_path / "jp_auth.env")}
    r = _cli("create-admin", "Op", stdin="admin password 9\n", env=env)
    assert r.returncode == 0 and "admin password 9" not in r.stdout + r.stderr, r.stderr
    body = sign_in(live, "Op", "admin password 9").json()
    assert body["account"]["is_admin"] is True and body["account"]["can_create_projects"] is True
    assert _cli("reset-password", "op", stdin="a password reset\n", env=env).returncode == 0
    assert sign_in(live, "Op", "a password reset").json()["password_reset_notice"] is True
    r = _cli("reset-password", "Nobody", stdin="a password reset\n", env=env)
    assert r.returncode == 1 and "no account" in r.stderr


IMAGE_TEST = pytest.mark.skipif(os.environ.get("BIFROST_IMAGE") != "1",
                                reason="builds the jp-auth image: BIFROST_IMAGE=1")


def _podman(*args, stdin=None, check=True):
    r = subprocess.run(["podman", *args], input=stdin, capture_output=True, text=True, timeout=600)
    if check and r.returncode:
        raise AssertionError(f"podman {' '.join(args[:2])}: {r.stdout}{r.stderr}")
    return r


@IMAGE_TEST
def test_the_image_serves_and_signs_in_an_admin(tmp_path):
    """On a scratch network with its own Postgres: never ai-net, never the real database."""
    tag, net = "localhost/jp-auth:test", f"bifrost-imgtest-{uuid.uuid4().hex[:8]}"
    db, svc = f"{net}-db", f"{net}-auth"
    _podman("build", "--format", "docker", "-t", tag, "-f", str(ROOT / "Containerfile"), str(ROOT))
    _podman("network", "create", net)
    try:
        _podman("run", "-d", "--name", db, "--network", net, "-e", "POSTGRES_PASSWORD=t", pgtest.IMAGE)
        settings = write(tmp_path / "jp_auth.env", f"DATABASE_URL=postgresql://postgres:t@{db}:5432/postgres\n")
        (tmp_path / "data").mkdir()
        _podman("run", "-d", "--name", svc, "--network", net, "-v", f"{tmp_path / 'data'}:/data:Z",
                "-v", f"{settings}:/run/jp-auth/jp_auth.env:ro,Z", tag)
        probe = ("import json,sys,time,urllib.request as u\n"
                 "for _ in range(60):\n"
                 "    try:\n"
                 "        if u.urlopen('http://127.0.0.1:8080/api/health', timeout=2).status == 200: break\n"
                 "    except Exception: time.sleep(1)\n"
                 "else: sys.exit('never healthy')\n")
        if _podman("exec", svc, "python", "-c", probe, check=False).returncode:
            raise AssertionError("jp-auth never became healthy:\n" + _podman("logs", svc, check=False).stderr[-3000:])
        _podman("exec", "-i", svc, "python", "-m", "bifrost.auth.server", "create-admin", "Op",
                stdin="admin password 9\n")
        signin = ("import json,urllib.request as u\n"
                  "r=u.Request('http://127.0.0.1:8080/api/v1/auth/sign-in',method='POST',"
                  "data=json.dumps({'name':'Op','password':'admin password 9'}).encode(),"
                  "headers={'Content-Type':'application/json'})\n"
                  "print(json.load(u.urlopen(r))['account']['is_admin'])\n")
        assert _podman("exec", svc, "python", "-c", signin).stdout.strip() == "True"
        assert (tmp_path / "data" / "jwt" / "signing.pem").exists()
        logs = _podman("logs", svc).stdout + _podman("logs", svc).stderr
        assert "admin password 9" not in logs
    finally:
        for name in (svc, db):
            _podman("rm", "-f", "-t", "5", name, check=False)
        _podman("network", "rm", net, check=False)
        _podman("rmi", tag, check=False)


def test_a_setup_the_database_refuses_is_a_503_not_a_crash(tmp_path, monkeypatch):
    import bifrost.auth.server.backend as backend

    def refuse(engine):
        raise RuntimeError("permission denied for schema jp_auth")
    monkeypatch.setattr(backend, "migrate", refuse)
    app = create_app(write(tmp_path / "jp_auth.env", f"DATABASE_URL={NOWHERE}\n"), tmp_path / "data")
    with TestClient(app) as client:                                   # the lifespan doesn't stop it
        assert client.get("/api/health").json() == {"ok": False, "database": "down"}
        r = sign_in(client, "anyone", "a good password")
        assert r.status_code == 503 and "owns its schema" in r.json()["detail"]


@pgtest.live
def test_a_password_change_naming_another_session_is_a_400_not_a_sign_out(people):
    client, store, admin, make = people
    make("Ann")
    make("Bo")
    ann, bo = sign_in(client, "Ann").json(), sign_in(client, "Bo").json()
    r = client.post(f"{AUTH}/me/password", headers=bearer(ann["access_token"]),
                    json={"old": "a good password", "new": "a new password", "refresh_token": bo["refresh_token"]})
    assert r.status_code == 400 and "www-authenticate" not in r.headers
    assert sign_in(client, "Ann").status_code == 200                  # nothing changed

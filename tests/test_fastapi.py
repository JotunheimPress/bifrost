import httpx
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from bifrost.auth import Claims, sign
from bifrost.auth.fastapi import caller, install
from bifrost.auth.jwks import JwksCache
from bifrost.auth.keys import KeyStore


@pytest.fixture()
def site(tmp_path):
    ks, up = KeyStore(tmp_path / "j"), [True]
    serve = lambda r: httpx.Response(200, json=ks.jwks()) if up[0] else httpx.Response(500)   # noqa: E731
    who = caller(JwksCache("http://issuer/jwks", httpx.AsyncClient(transport=httpx.MockTransport(serve))))
    app = FastAPI()
    install(app)

    @app.get("/me")
    async def me(c: Claims = Depends(who)):
        return {"sub": c.sub}

    @app.get("/projects/{project_id}/x")
    async def x(project_id: str, c: Claims = Depends(who)):
        return {"role": c.role}

    def get(path, header=None, **claims):
        h = header if header is not None else f"Bearer {sign(Claims.new('u', **claims), *ks.current())}"
        return TestClient(app).get(path, headers={"Authorization": h} if h else {})
    return get, up, app, ks


def problem(r, status, code):
    assert r.status_code == status and r.headers["content-type"] == "application/problem+json"
    assert r.json()["type"] == f"urn:jotunheim:problem:{code}" and r.json()["status"] == status
    assert r.headers["cache-control"] == "no-store"


def test_good(site):
    get, *_ = site
    assert get("/me").json() == {"sub": "u"}
    assert get("/projects/p/x", project_id="p", role="editor").json() == {"role": "editor"}
    assert get("/projects/p/x", project_id="p").json() == {"role": None}


@pytest.mark.parametrize("header", ["", "Bearer", "Bearer ", "Basic abc", "Bearer a.b.c", "Bearer x y", "token"])
def test_bad_headers(site, header):
    r = site[0]("/me", header=header)
    problem(r, 401, "unauthenticated")
    assert r.headers["www-authenticate"] == "Bearer"


def test_expired(site):
    r = site[0]("/me", now=1000)
    problem(r, 401, "unauthenticated")
    assert "expired" in r.json()["detail"]


def test_two_headers(site):
    _, _, app, ks = site
    t = sign(Claims.new("u"), *ks.current())
    r = TestClient(app).get("/me", headers=[("Authorization", f"Bearer {t}"), ("Authorization", "Bearer x")])
    problem(r, 401, "unauthenticated")


def test_another_project_is_not_found(site):
    problem(site[0]("/projects/p/x", project_id="q", role="owner"), 404, "not-found")
    problem(site[0]("/projects/p/x"), 404, "not-found")


def test_no_keys_is_unavailable_never_allowed(site):
    get, up, *_ = site
    up[0] = False
    problem(get("/me"), 503, "auth-unavailable")

import base64
import dataclasses
import hashlib
import hmac
import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from bifrost.auth import AuthError, Claims, UnknownKey, sign, verify
from bifrost.auth.tokens import AUDIENCE, ISSUER

KEY = Ed25519PrivateKey.generate()
PUB = {"k": KEY.public_key()}
NOW = int(time.time())
GOOD = {"iss": ISSUER, "aud": AUDIENCE, "sub": "u", "kind": "user", "iat": NOW, "exp": NOW + 600, "jti": "j"}


def raw(body, key=KEY, **header):
    return jwt.encode(body, key, algorithm="EdDSA", headers={"kid": "k", **header})


def refused(token):
    with pytest.raises(AuthError) as e:
        verify(token, PUB)
    return e.value


def b64(d):
    return base64.urlsafe_b64encode(d if isinstance(d, bytes) else json.dumps(d).encode()).rstrip(b"=").decode()


def test_round_trip():
    for c in (Claims.new("u"), Claims.new("u", project_id="p", role="editor"), Claims.new("u", project_id="p"),
              Claims.new("a", "key", project_id="p", role="tester", world_id="w"), Claims.new("s", "service")):
        assert verify(sign(c, KEY, "k"), PUB) == c
    with pytest.raises(dataclasses.FrozenInstanceError):
        c.sub = "other"
    assert verify(raw({**GOOD, "later": 1}), PUB).sub == "u"


def test_times():
    now = int(time.time())             # not NOW: the suite may run long after this file was imported
    good = {**GOOD, "iat": now, "exp": now + 600}
    assert verify(raw({**good, "iat": now - 900, "exp": now - 20}), PUB)           # within the leeway
    assert "expired" in str(refused(raw({**good, "iat": now - 900, "exp": now - 60})))
    assert "clocks" in str(refused(raw({**good, "iat": now + 300, "exp": now + 600})))
    assert "lifetime" in str(refused(raw({**good, "exp": now + 3600})))


@pytest.mark.parametrize("change", [
    {"iss": "x"}, {"aud": "x"}, {"aud": [AUDIENCE, "x"]}, {"kind": "admin"}, {"kind": []}, {"role": "owner"},
    {"role": "god", "project_id": "p"}, {"role": ["owner"], "project_id": "p"}, {"world_id": "w", "project_id": "p"},
    {"project_id": ""}, {"project_id": 1}, {"sub": ""}, {"sub": 1}, {"jti": 1}, {"exp": "soon"}, {"exp": None},
    {"iat": NOW + 0.5}, {"iat": True}])
def test_bad_claims(change):
    assert refused(raw({**GOOD, **change})).code == "unauthenticated"


@pytest.mark.parametrize("name", list(GOOD))
def test_missing_claims(name):
    refused(raw({k: v for k, v in GOOD.items() if k != name}))


def test_forgeries():
    good = raw(GOOD)
    h, b, s = good.split(".")
    refused(f"{h}.{b64({**GOOD, 'sub': 'other'})}.{s}")
    for alg in ("none", "None", "NONE"):
        refused(f"{b64({'alg': alg, 'kid': 'k'})}.{b}.")
        refused(f"{b64({'alg': alg, 'kid': 'k'})}.{b}.{s}")
    for secret in (KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
                   KEY.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)):
        head = b64({"alg": "HS256", "kid": "k"})
        mac = hmac.new(secret, f"{head}.{b}".encode(), hashlib.sha256).digest()
        refused(f"{head}.{b}.{b64(mac)}")
    refused(raw(GOOD, Ed25519PrivateKey.generate()))
    assert isinstance(refused(raw(GOOD, kid="other")), UnknownKey)


@pytest.mark.parametrize("junk", ["", ".", "..", "a.b.c", "é.é.é", None, 5, b"x", "x" * 9000])
def test_junk(junk):
    refused(junk)


def test_header_without_a_usable_kid():
    refused(jwt.encode(GOOD, KEY, algorithm="EdDSA"))
    _, b, s = raw(GOOD).split(".")
    for kid in ({}, [], 1, ""):
        refused(f"{b64({'alg': 'EdDSA', 'kid': kid})}.{b}.{s}")

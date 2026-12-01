import os

import pytest

from bifrost.auth import Claims, sign, verify
from bifrost.auth.keys import RETIRED_FOR, KeyStore, KeyStoreError, keys_from_jwks


def test_created_once_and_private(tmp_path):
    d = tmp_path / "a" / "jwt"
    ks = KeyStore(d)
    pem = d / "signing.pem"
    assert d.stat().st_mode & 0o777 == 0o700 and pem.stat().st_mode & 0o777 == 0o600
    assert KeyStore(d).current()[1] == ks.current()[1]
    assert sorted(os.listdir(d)) == ["signing.pem"]
    assert "d" not in ks.jwks()["keys"][0] and b"PRIVATE" not in str(ks.jwks()).encode()


def test_rotation(tmp_path):
    now = [1000.0]
    ks = KeyStore(tmp_path / "j", clock=lambda: now[0])
    key, kid = ks.current()
    token = sign(Claims.new("u"), key, kid)
    new = ks.rotate()
    assert new != kid and ks.current()[1] == new
    assert verify(token, keys_from_jwks(ks.jwks())).sub == "u"
    assert [k["kid"] for k in KeyStore(tmp_path / "j", clock=lambda: now[0]).jwks()["keys"]] == [new, kid]
    with pytest.raises(KeyStoreError, match="still in use"):
        ks.rotate()
    now[0] += RETIRED_FOR + 1
    assert [k["kid"] for k in ks.jwks()["keys"]] == [new]
    assert ks.rotate() != new


def test_a_crash_between_the_two_writes(tmp_path, monkeypatch):
    ks = KeyStore(tmp_path / "j")
    kid, real, calls = ks.current()[1], os.replace, []

    def fail_second(a, b):
        calls.append(b)
        if len(calls) == 2:
            raise OSError("power")
        real(a, b)
    monkeypatch.setattr(os, "replace", fail_second)
    with pytest.raises(OSError):
        ks.rotate()
    again = KeyStore(tmp_path / "j")
    assert again.current()[1] == kid and [k["kid"] for k in again.jwks()["keys"]] == [kid]


@pytest.mark.parametrize("bad", [b"", b"junk"])
def test_a_bad_file_is_never_replaced(tmp_path, bad):
    (tmp_path / "signing.pem").write_bytes(bad)
    (tmp_path / "signing.pem").chmod(0o600)
    with pytest.raises(KeyStoreError):
        KeyStore(tmp_path)
    assert (tmp_path / "signing.pem").read_bytes() == bad


def test_a_readable_key_or_a_dangling_link_is_refused(tmp_path):
    KeyStore(tmp_path / "j")
    (tmp_path / "j" / "signing.pem").chmod(0o640)
    with pytest.raises(KeyStoreError, match="others"):
        KeyStore(tmp_path / "j")
    (tmp_path / "k").mkdir()
    (tmp_path / "k" / "signing.pem").symlink_to(tmp_path / "gone")
    with pytest.raises(KeyStoreError):
        KeyStore(tmp_path / "k")


def test_jwks_junk_is_ignored(tmp_path):
    good = KeyStore(tmp_path / "j").jwks()["keys"][0]
    for doc in (None, [], "x", {}, {"keys": None}, {"keys": "x"}, {"keys": [None, 1, {}, {**good, "x": "AA"},
                {**good, "x": 5}, {**good, "kty": "RSA"}, {**good, "kid": 1}]}):
        assert keys_from_jwks(doc) == {}
    assert list(keys_from_jwks({"keys": [{"kty": "RSA"}, good]})) == [good["kid"]]

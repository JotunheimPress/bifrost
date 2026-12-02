"""Refresh tokens (plan-account-store.md S-3). Time moves by ageing rows; the database's clock is never touched."""
from __future__ import annotations

import threading

import pytest

from bifrost.auth.store import SessionInvalid, StoreUnavailable
from bifrost.auth.store.base import digest
from tests import pgtest

pytestmark = pgtest.live


@pytest.fixture
def signed_in(store, person):
    person("Pat")
    return store.sign_in("Pat", "a good password")


def age(scratch, token, column, interval):
    scratch.sql(f"update refresh_tokens set {column} = {column} - interval '{interval}' where hash = :h", h=digest(token))


def test_rotation(store, signed_in):
    a = store.refresh(signed_in.refresh_token)
    b = store.refresh(a.refresh_token)
    assert len({signed_in.refresh_token, a.refresh_token, b.refresh_token}) == 3
    assert a.family == b.family == signed_in.family and b.account == signed_in.account


def test_reuse_after_30_s_ends_the_family(store, signed_in, scratch):
    a = store.refresh(signed_in.refresh_token)
    again = store.refresh(signed_in.refresh_token)                              # within 30 s: fine
    assert again.family == a.family and again.refresh_token != a.refresh_token
    age(scratch, signed_in.refresh_token, "replaced_at", "31 seconds")
    with pytest.raises(SessionInvalid):
        store.refresh(signed_in.refresh_token)
    for t in (a.refresh_token, again.refresh_token):
        with pytest.raises(SessionInvalid):
            store.refresh(t)
    assert store.sign_in("Pat", "a good password")                              # other sign-ins are unaffected


def test_twenty_refreshes_of_one_token_at_once(store, signed_in):
    out, go = [], threading.Barrier(20)

    def one():
        go.wait()
        try:
            out.append(store.refresh(signed_in.refresh_token).refresh_token)
        except (SessionInvalid, StoreUnavailable) as exc:
            out.append(type(exc))
    ts = [threading.Thread(target=one) for _ in range(20)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(set(out)) == 20 and all(isinstance(t, str) for t in out)
    for t in out:
        store.refresh(t)                                                       # the family survived


def test_idle_and_maximum_limits(store, person, scratch):
    person("Pat")
    s = store.sign_in("Pat", "a good password")
    age(scratch, s.refresh_token, "last_used_at", "29 days 23 hours")
    s = store.refresh(s.refresh_token)
    age(scratch, s.refresh_token, "last_used_at", "30 days 1 minute")
    with pytest.raises(SessionInvalid):
        store.refresh(s.refresh_token)
    s = store.sign_in("Pat", "a good password")
    scratch.sql("update refresh_tokens set family_expires_at = now() - interval '1 second' where family = :f", f=s.family)
    with pytest.raises(SessionInvalid):
        store.refresh(s.refresh_token)
    s = store.sign_in("Pat", "a good password")
    expires = scratch.sql("select extract(day from family_expires_at - created_at) from refresh_tokens where family = :f",
                          f=s.family)[0][0]
    assert int(expires) == 90
    child = store.refresh(s.refresh_token)
    assert scratch.sql("select count(distinct family_expires_at) from refresh_tokens where family = :f",
                       f=child.family)[0][0] == 1                              # rotation never extends a family


def test_sign_out_and_sign_out_everywhere(store, person):
    person("Pat")
    a, b, c = (store.sign_in("Pat", "a good password") for _ in range(3))
    a2 = store.refresh(a.refresh_token)
    assert store.sign_out(a.refresh_token)                                     # an old token still names its family
    with pytest.raises(SessionInvalid):
        store.refresh(a2.refresh_token)
    store.refresh(b.refresh_token)
    assert store.sign_out(c.refresh_token, all=True)
    for t in (b.refresh_token, c.refresh_token):
        with pytest.raises(SessionInvalid):
            store.refresh(t)
    assert not store.sign_out("unknown")


def test_junk_is_refused(store):
    for junk in ("", "x" * 5000, None, 3):
        with pytest.raises(SessionInvalid):
            store.refresh(junk)


def test_an_old_token_signs_nobody_out(store, person, scratch):
    person("Pat")
    live = store.sign_in("Pat", "a good password")
    old = store.sign_in("Pat", "a good password")
    store.refresh(old.refresh_token)
    age(scratch, old.refresh_token, "replaced_at", "31 seconds")              # replaced long ago
    gone = store.sign_in("Pat", "a good password")
    store.sign_out(gone.refresh_token)                                         # revoked
    for t in (old.refresh_token, gone.refresh_token):
        assert not store.sign_out(t, all=True)
    assert store.refresh(live.refresh_token).account.name == "Pat"

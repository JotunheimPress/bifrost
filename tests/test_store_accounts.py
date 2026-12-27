"""Accounts, invitations and sign-in (plan-account-store.md S-2)."""
from __future__ import annotations

import hashlib
import statistics
import threading
import time

import pytest

from bifrost.auth.store import (BadCredentials, Disabled, Forbidden, InvalidInput, InviteInvalid, LastOwner, NameTaken,
                                NotFound, SessionInvalid, TooManyAttempts, passwords)
from tests import pgtest

pytestmark = pgtest.live


def npc_maker_hash(password: str, salt: str) -> str:
    """npc_maker services/auth.py:hash_password, as it is at b84af5f."""
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1, dklen=32,
                          maxmem=64 * 1024 * 1024).hex()


def test_an_npc_maker_hash_verifies():
    salt = "00112233445566778899aabbccddeeff"
    stored = passwords.from_npc_maker(salt, npc_maker_hash("old password!", salt))
    assert passwords.check("old password!", stored) and not passwords.check("old password?", stored)
    assert not passwords.check("x", "junk") and not passwords.check("x", "md5$1$2$3$aa$bb")


def test_invite_then_account_then_sign_in(store, admin):
    inv, code = store.create_invite(admin.id)
    assert (inv.expires_at - inv.created_at).days == 7
    acct = store.create_account(code, "  Ægir  ", "a good password")
    assert (acct.name, acct.is_admin, acct.can_create_projects, acct.disabled) == ("Ægir", False, False, False)
    s = store.sign_in("ÆGIR", "a good password")
    assert s.account == acct and len(s.refresh_token) >= 43 and "refresh_token" not in repr(s)
    with pytest.raises(InviteInvalid):
        store.create_account(code, "Other", "a good password")                  # single use


def test_invites_are_admin_only_and_end(store, admin, person, scratch):
    p = person("Pat")
    with pytest.raises(Forbidden):
        store.create_invite(p.id)
    inv, code = store.create_invite(admin.id)
    store.revoke_invite(admin.id, inv.id)
    with pytest.raises(NotFound):
        store.revoke_invite(admin.id, inv.id)
    with pytest.raises(InviteInvalid):
        store.create_account(code, "Late", "a good password")
    inv, code = store.create_invite(admin.id)
    scratch.sql("update invites set expires_at = now() - interval '1 second' where id = :i", i=inv.id)
    for bad in (code, "nope", None):
        with pytest.raises(InviteInvalid):
            store.create_account(bad, "Late", "a good password")


def test_names_and_passwords_are_checked(store, admin, person):
    person("Ægir")
    for clash in ("ægir", "ÆGIR ", "Ægir"):
        with pytest.raises(NameTaken):
            person(clash)
    for bad in ("", "  ", "x" * 65, "a\nb", "zero​width", 7):
        with pytest.raises(InvalidInput):
            person(bad)
    for bad in ("short", "x" * 257, None):
        with pytest.raises(InvalidInput):
            person("Okay", bad)


def test_one_name_created_twice_at_once_gives_one_account(store, admin):
    codes = [store.create_invite(admin.id)[1] for _ in range(6)]
    out, go = [], threading.Barrier(6)

    def one(code):
        go.wait()
        try:
            out.append(store.create_account(code, "Twin", "a good password").id)
        except NameTaken:
            out.append("taken")
    ts = [threading.Thread(target=one, args=(c,)) for c in codes]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert out.count("taken") == 5


def test_wrong_attempts_wait_from_the_fifth(store, person, scratch):
    p = person("Pat")
    for _ in range(4):
        with pytest.raises(BadCredentials):
            store.sign_in("Pat", "wrong password")
    store.sign_in("Pat", "a good password")                                     # a success resets the count
    for _ in range(5):
        with pytest.raises(BadCredentials):
            store.sign_in("Pat", "wrong password")
    with pytest.raises(TooManyAttempts) as e:
        store.sign_in("Pat", "a good password")                                 # even the right one waits
    assert e.value.retry_after == 1
    for n in range(6, 13):
        scratch.sql("update accounts set wait_until = null where id = :i", i=p.id)
        with pytest.raises(BadCredentials):
            store.sign_in("Pat", "wrong password")
        wait = scratch.sql("select extract(epoch from wait_until - now()) from accounts where id = :i", i=p.id)[0][0]
        assert abs(float(wait) - min(60, 2 ** (n - 5))) < 1.5


def test_disabled_is_said_only_with_the_right_password(store, admin, person):
    p = person("Pat")
    s = store.sign_in("Pat", "a good password")
    store.update_account(admin.id, p.id, disabled=True)
    with pytest.raises(BadCredentials):
        store.sign_in("Pat", "wrong password")
    with pytest.raises(Disabled):
        store.sign_in("Pat", "a good password")
    with pytest.raises(SessionInvalid):
        store.refresh(s.refresh_token)                                         # disabling ended it
    store.update_account(admin.id, p.id, disabled=False)
    with pytest.raises(SessionInvalid):
        store.refresh(s.refresh_token)                                         # enabling again doesn't bring it back
    store.sign_in("Pat", "a good password")


def test_a_disabled_admin_can_do_nothing(store, admin, person):
    other = store.create_admin("Second Admin", "admin password 2")
    p = person("Pat")
    store.update_account(other.id, admin.id, disabled=True)
    for call in (lambda: store.create_invite(admin.id), lambda: store.accounts(admin.id),
                 lambda: store.update_account(admin.id, p.id, disabled=True), lambda: store.audit(admin.id)):
        with pytest.raises(Forbidden):
            call()


def test_refusals_take_the_same_time(store, admin, person):
    p = person("Pat")
    person("Dis")
    store.update_account(admin.id, store.sign_in("Dis", "a good password").account.id, disabled=True)

    def took(name):
        t = time.perf_counter()
        with pytest.raises(BadCredentials):
            store.sign_in(name, "wrong password")
        return time.perf_counter() - t
    samples = {"unknown": [], "wrong": [], "disabled": []}
    for _ in range(4):                                       # 4 each: under the waits (from the 5th)
        for case, name in (("unknown", "Nobody"), ("wrong", "Pat"), ("disabled", "Dis")):
            samples[case].append(took(name))
    med = {k: statistics.median(v) for k, v in samples.items()}
    assert max(med.values()) < 1.2 * min(med.values()), med
    assert p


def test_at_most_two_scrypt_at_once(store, person, monkeypatch):
    person("Pat")
    real, now, most, lock = passwords.hashlib.scrypt, [0], [0], threading.Lock()

    def counted(*a, **k):
        with lock:
            now[0] += 1
            most[0] = max(most[0], now[0])
        try:
            time.sleep(0.05)
            return real(*a, **k)
        finally:
            with lock:
                now[0] -= 1
    monkeypatch.setattr(passwords.hashlib, "scrypt", counted)
    ts = [threading.Thread(target=lambda: pytest.raises(BadCredentials, store.sign_in, "Nobody", "wrong password"))
          for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert most[0] == 2


def test_an_admin_reset_is_told_once_and_ends_sessions(store, admin, person):
    p = person("Pat")
    s = store.sign_in("Pat", "a good password")
    with pytest.raises(Forbidden):
        store.update_account(p.id, p.id, can_create_projects=True)
    store.update_account(admin.id, p.id, new_password="reset password 1", can_create_projects=True)
    with pytest.raises(SessionInvalid):
        store.refresh(s.refresh_token)
    first = store.sign_in("Pat", "reset password 1")
    assert first.password_reset_notice and first.account.can_create_projects
    assert not store.sign_in("Pat", "reset password 1").password_reset_notice
    with pytest.raises(InvalidInput):
        store.update_account(admin.id, admin.id, disabled=True)
    with pytest.raises(NotFound):
        store.update_account(admin.id, "nobody", disabled=True)
    assert [a.name for a in store.accounts(admin.id)] == ["Pat", "Root Admin"]
    with pytest.raises(Forbidden):
        store.accounts(p.id)


def test_changing_ones_password_keeps_only_this_session(store, person):
    person("Pat")
    here, there = store.sign_in("Pat", "a good password"), store.sign_in("Pat", "a good password")
    with pytest.raises(BadCredentials):
        store.change_password(here.account.id, "wrong password", "a new password", keep=here.refresh_token)
    store.change_password(here.account.id, "a good password", "a new password", keep=here.refresh_token)
    store.refresh(here.refresh_token)
    with pytest.raises(SessionInvalid):
        store.refresh(there.refresh_token)
    store.sign_in("Pat", "a new password")


def test_no_secret_is_stored(store, admin, person, scratch):
    _, code = store.create_invite(admin.id)
    p = store.create_account(code, "Pat", "a good password")
    s = store.sign_in("Pat", "a good password")
    r = store.refresh(s.refresh_token)
    store.update_account(admin.id, p.id, new_password="reset password 1")
    with pytest.raises(BadCredentials):
        store.sign_in("Pat", "a guessed password")
    everything = " ".join(str(row) for t in ("accounts", "refresh_tokens", "invites", "projects", "project_members",
                                              "audit") for row in scratch.sql(f"select * from {t}"))
    for secret in (code, s.refresh_token, r.refresh_token, "a good password", "reset password 1", "a guessed password",
                   "admin password 1"):
        assert secret not in everything
    hashes = {row[1] for row in scratch.sql("select id, hash from invites")} | {
        row[0] for row in scratch.sql("select hash from refresh_tokens")}
    audit = " ".join(str(row) for row in scratch.sql("select * from audit"))
    assert not any(h in audit for h in hashes) and "scrypt$" not in audit


def test_the_owner_resets_a_password_from_the_command_line(store, person):
    ann = person("Ann")
    s = store.sign_in("Ann", "a good password")
    for _ in range(5):
        with pytest.raises(BadCredentials):
            store.sign_in("Ann", "not the password")
    store.reset_password("ANN", "a fresh password")
    with pytest.raises(SessionInvalid):
        store.refresh(s.refresh_token)
    again = store.sign_in("Ann", "a fresh password")              # no wait left, and the notice once
    assert again.account.id == ann.id and again.password_reset_notice
    with pytest.raises(NotFound):
        store.reset_password("Nobody", "a fresh password")
    with pytest.raises(InvalidInput):
        store.reset_password("Ann", "short")
    actions = [e.action for e in store.audit(store.create_admin("Op", "admin password 1").id)]
    assert "password-reset" in actions


def test_an_admin_makes_an_account_without_an_invite(store, admin, person):
    p = store.add_account(admin.id, " Pat ", "a good password", can_create_projects=True)
    assert (p.name, p.is_admin, p.can_create_projects) == ("Pat", False, True)
    assert store.sign_in("pat", "a good password").account == p
    assert not store.add_account(admin.id, "Quinn", "a good password").can_create_projects
    with pytest.raises(NameTaken):
        store.add_account(admin.id, "PAT", "a good password")
    with pytest.raises(InvalidInput):
        store.add_account(admin.id, "Rae", "short")
    with pytest.raises(Forbidden):
        store.add_account(p.id, "Rae", "short")                                # who may, before what they sent


def test_an_admin_renames_an_account(store, admin, person):
    p, _ = person("Pat"), person("Quinn")
    s = store.sign_in("Pat", "a good password")
    assert store.update_account(admin.id, p.id, name="Patricia").name == "Patricia"
    store.refresh(s.refresh_token)                                             # still signed in
    store.sign_in("patricia", "a good password")
    with pytest.raises(BadCredentials):
        store.sign_in("Pat", "a good password")
    assert store.update_account(admin.id, p.id, name="PATRICIA").name == "PATRICIA"      # its own name is no clash
    for bad, why in (("quinn", NameTaken), ("  ", InvalidInput)):
        with pytest.raises(why):
            store.update_account(admin.id, p.id, name=bad, disabled=True)
    assert not store.account(p.id).disabled                                    # refused whole
    with pytest.raises(Forbidden):
        store.update_account(p.id, p.id, name="Boss")


def test_deleting_an_account_frees_its_name_and_takes_only_its_own_projects(store, admin, person, scratch):
    ann, bo = person("Ann"), person("Bo")
    for a in (ann, bo):
        store.update_account(admin.id, a.id, can_create_projects=True)
    s = store.sign_in("Ann", "a good password")
    own, shared, bos = (store.create_project(ann.id, "Own"), store.create_project(ann.id, "Shared"),
                        store.create_project(bo.id, "Bo's"))
    store.set_member(ann.id, shared.id, bo.id, "editor")
    store.set_member(bo.id, bos.id, ann.id, "viewer")
    scratch.sql("insert into api_keys (id, hash, project_id, created_by) values ('k', 'h', :p, :a)", p=shared.id, a=ann.id)
    with pytest.raises(LastOwner) as e:
        store.delete_account(admin.id, ann.id)
    assert "Shared" in e.value.detail and "Own" not in e.value.detail
    assert len(store.projects_of(ann.id)) == 3                                 # refused whole
    store.set_member(ann.id, shared.id, bo.id, "owner")
    store.delete_account(admin.id, ann.id)
    assert store.account(ann.id) is None
    assert [p.name for p, _ in store.projects_of(bo.id)] == ["Bo's", "Shared"]
    assert not scratch.sql("select 1 from projects where id = :i", i=own.id)
    assert scratch.sql("select created_by from api_keys where id = 'k'") == [(bo.id,)]
    with pytest.raises(SessionInvalid):
        store.refresh(s.refresh_token)
    with pytest.raises(BadCredentials):
        store.sign_in("Ann", "a good password")
    assert person("Ann").id != ann.id                                          # the name is free again
    done = [e for e in store.audit(admin.id) if e.action == "account-deleted"]
    assert [(e.subject, e.detail) for e in done] == [(ann.id, {"name": "Ann", "projects": [own.id]})]


def test_who_may_delete_an_account(store, admin, person):
    p = person("Pat")
    with pytest.raises(Forbidden):
        store.delete_account(p.id, admin.id)
    with pytest.raises(InvalidInput):
        store.delete_account(admin.id, admin.id)
    with pytest.raises(NotFound):
        store.delete_account(admin.id, "nobody")
    other = store.create_admin("Second Admin", "admin password 2")
    store.create_invite(other.id)
    out, go = [], threading.Barrier(2)

    def one(by, whom):
        go.wait()
        try:
            store.delete_account(by, whom)
            out.append("done")
        except Forbidden:
            out.append("refused")
    ts = [threading.Thread(target=one, args=a) for a in ((admin.id, other.id), (other.id, admin.id))]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sorted(out) == ["done", "refused"]                                  # one admin is always left

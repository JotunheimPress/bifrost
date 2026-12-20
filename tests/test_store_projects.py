"""Projects, members and the audit log (plan-account-store.md S-4)."""
from __future__ import annotations

import threading
import time

import pytest

from bifrost.auth.store import Forbidden, InvalidInput, LastOwner, NotFound
from tests import pgtest

pytestmark = pgtest.live


@pytest.fixture
def owner(store, admin, person):
    o = person("Olive")
    store.update_account(admin.id, o.id, can_create_projects=True)
    return o


def test_only_those_allowed_create_projects(store, admin, owner, person):
    p = store.create_project(owner.id, "  Avalon ")
    assert p.name == "Avalon" and store.project_role(owner.id, p.id) == "owner"
    store.update_account(admin.id, admin.id, can_create_projects=False)
    for who in (person("Pat").id, admin.id):                                   # being admin isn't enough
        with pytest.raises(Forbidden):
            store.create_project(who, "Mine")
    assert store.projects_of(owner.id) == [(p, "owner")]



def test_an_admin_from_the_command_line_creates_projects_but_opens_no_one_elses(store, admin, owner):
    mine, theirs = store.create_project(admin.id, "Mine"), store.create_project(owner.id, "Avalon")
    assert admin.can_create_projects and store.projects_of(admin.id) == [(mine, "owner")]
    assert store.project_role(admin.id, theirs.id) is None                     # spec D-4


def test_members(store, admin, owner, person):
    p, pat, eve = store.create_project(owner.id, "Avalon"), person("Pat"), person("Eve")
    store.set_member(owner.id, p.id, pat.id, "editor")
    assert store.project_role(pat.id, p.id) == "editor"
    for who in (pat.id, admin.id, eve.id):
        with pytest.raises((Forbidden, NotFound)):
            store.set_member(who, p.id, eve.id, "viewer")
    with pytest.raises(NotFound):
        store.members(eve.id, p.id)                                            # not a member: it isn't there
    with pytest.raises(Forbidden):
        store.members(pat.id, p.id)                                            # a member who isn't owner
    with pytest.raises(InvalidInput):
        store.set_member(owner.id, p.id, eve.id, "gm")
    with pytest.raises(NotFound):
        store.set_member(owner.id, p.id, "nobody", "viewer")
    with pytest.raises(NotFound):
        store.set_member(owner.id, "no-project", eve.id, "viewer")
    assert [(m.name, m.role) for m in store.members(owner.id, p.id)] == [("Olive", "owner"), ("Pat", "editor")]
    store.update_account(admin.id, pat.id, disabled=True)
    assert store.project_role(pat.id, p.id) is None
    store.remove_member(owner.id, p.id, pat.id)
    with pytest.raises(NotFound):
        store.remove_member(owner.id, p.id, pat.id)


def test_the_last_owner_stays(store, owner, person, monkeypatch):
    p, pat = store.create_project(owner.id, "Avalon"), person("Pat")
    for change in (lambda: store.set_member(owner.id, p.id, owner.id, "editor"),
                   lambda: store.remove_member(owner.id, p.id, owner.id)):
        with pytest.raises(LastOwner):
            change()
    store.set_member(owner.id, p.id, pat.id, "owner")
    from bifrost.auth.store import projects
    real = projects.ProjectsMixin._left_owner

    def slow(c, project_id, account_id):                  # both counted before either deletes, unless serialised
        real(c, project_id, account_id)
        time.sleep(0.3)
    monkeypatch.setattr(projects.ProjectsMixin, "_left_owner", staticmethod(slow))
    errors = []

    def leave(me):
        try:
            store.remove_member(me, p.id, me)
        except LastOwner as exc:
            errors.append(exc)
    ts = [threading.Thread(target=leave, args=(m,)) for m in (owner.id, pat.id)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(errors) == 1 and len(store.members(pat.id if store.project_role(pat.id, p.id) else owner.id, p.id)) == 1


def test_every_change_is_audited(store, admin, owner, person):
    p, pat = store.create_project(owner.id, "Avalon"), person("Pat")
    store.set_member(owner.id, p.id, pat.id, "viewer")
    store.remove_member(owner.id, p.id, pat.id)
    s = store.sign_in("Pat", "a good password")
    store.sign_out(s.refresh_token)
    inv, _ = store.create_invite(admin.id)
    store.revoke_invite(admin.id, inv.id)
    store.update_account(admin.id, pat.id, disabled=True)
    actions = [e.action for e in store.audit(admin.id, 1000)]
    for a in ("account-created", "invite-created", "account-changed", "project-created", "member-set",
              "member-removed", "signed-in", "signed-out", "invite-revoked", "account-disabled"):
        assert a in actions, a
    with pytest.raises(Forbidden):
        store.audit(owner.id)


def test_an_owner_renames_and_deletes_a_project(store, admin, owner, person):
    p, pat, eve = store.create_project(owner.id, "Avalon"), person("Pat"), person("Eve")
    store.set_member(owner.id, p.id, pat.id, "editor")
    assert store.rename_project(owner.id, p.id, "  Avalon Rising ").name == "Avalon Rising"
    assert store.projects_of(pat.id)[0][0].name == "Avalon Rising"
    assert store.rename_project(owner.id, p.id, "Avalon Rising").name == "Avalon Rising"    # no change, no audit
    with pytest.raises(Forbidden, match="only an owner renames a project"):
        store.rename_project(pat.id, p.id, "Mine")
    with pytest.raises(Forbidden, match="only an owner deletes a project"):
        store.delete_project(pat.id, p.id)
    for who in (eve.id, admin.id):                                              # not a member: it isn't there
        with pytest.raises(NotFound):
            store.rename_project(who, p.id, "Theirs")
        with pytest.raises(NotFound):
            store.rename_project(who, p.id, "   ")                              # who may, before what they sent
        with pytest.raises(NotFound):
            store.delete_project(who, p.id)
    with pytest.raises(Forbidden):
        store.rename_project(pat.id, p.id, "   ")
    with pytest.raises(InvalidInput):
        store.rename_project(owner.id, p.id, "   ")
    with pytest.raises(NotFound):
        store.rename_project(owner.id, "no-such-project", "x")

    import sqlalchemy as sa                                                     # no store method makes keys yet
    from bifrost.auth.store.db import api_keys
    with store.db.tx() as c:
        c.execute(sa.insert(api_keys).values(id="k1", hash="h1", project_id=p.id, created_by=owner.id))
        c.execute(sa.insert(api_keys).values(id="k2", hash="h2", project_id=p.id, created_by=owner.id,
                                             revoked_at=sa.func.now()))
    store.delete_project(owner.id, p.id)
    with store.db.tx() as c:
        assert c.scalar(sa.select(sa.func.count()).select_from(api_keys)) == 0
    assert store.projects_of(owner.id) == [] and store.projects_of(pat.id) == []
    assert store.project_role(pat.id, p.id) is None and store.project_role(owner.id, p.id) is None
    with pytest.raises(NotFound):
        store.delete_project(owner.id, p.id)
    entries = store.audit(admin.id, 50)
    gone = next(e for e in entries if e.action == "project-deleted")
    assert gone.detail == {"name": "Avalon Rising", "members": sorted([owner.id, pat.id]), "api_keys": ["k1"]}
    actions = [(e.action, e.subject) for e in entries]
    assert ("project-renamed", p.id) in actions and ("project-deleted", p.id) in actions
    assert sum(a == ("project-renamed", p.id) for a in actions) == 1


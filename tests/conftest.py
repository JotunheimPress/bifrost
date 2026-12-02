import pytest


@pytest.fixture
def scratch():
    from tests import pgtest
    s = pgtest.Scratch()
    yield s
    s.close()


@pytest.fixture
def store(scratch):
    from bifrost.auth.store import AccountStore
    return AccountStore(scratch.engine)


@pytest.fixture
def admin(store):
    return store.create_admin("Root Admin", "admin password 1")


@pytest.fixture
def person(store, admin):
    """make("Name") -> an account made through an invite."""
    def make(name, password="a good password"):
        _, code = store.create_invite(admin.id)
        return store.create_account(code, name, password)
    return make

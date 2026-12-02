"""npc_maker's accounts into the store (plan-account-store.md S-5)."""
from __future__ import annotations

import pytest

from bifrost.auth.store import ImportConflict
from tests import pgtest
from tests.test_store_accounts import npc_maker_hash

pytestmark = pgtest.live
SALT = "00112233445566778899aabbccddeeff"


def test_an_imported_account_signs_in_with_its_old_password(store):
    h = npc_maker_hash("old password!", SALT)
    assert store.import_account("4d7c-old-id", "Brian", SALT, h, True, "2026-10-01T12:00:00.5")
    s = store.sign_in("brian", "old password!")
    assert (s.account.id, s.account.is_admin, s.account.created_at.year) == ("4d7c-old-id", True, 2026)
    assert not store.import_account("4d7c-old-id", "Brian", SALT, h, True, "2026-10-01T12:00:00.5")   # same: nothing
    for other in (("4d7c-old-id", "Brian", SALT, h, False), ("4d7c-old-id", "Brianna", SALT, h, True),
                  ("another-id", "BRIAN", SALT, h, False), ("bad/id", "X", SALT, h), ("x", "X", "zz", h),
                  ("x", "X", SALT, "abcd")):
        with pytest.raises(ImportConflict):
            store.import_account(*other)

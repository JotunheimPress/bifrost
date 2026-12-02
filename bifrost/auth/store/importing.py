"""npc_maker's file accounts into the store, keeping ids and password hashes (spec D-13; plan S-5)."""
from __future__ import annotations

from datetime import datetime
from typing import Union

import sqlalchemy as sa

from . import passwords
from .base import StoreBase, clean_name
from .db import accounts
from .errors import ImportConflict, NameTaken


class ImportMixin(StoreBase):
    def import_account(self, account_id: str, name: str, salt: str, password_hash: str, is_admin: bool = False,
                       created_at: Union[str, datetime, None] = None) -> bool:
        """True if imported, False if it was already there the same. Anything else already there is refused."""
        if not isinstance(account_id, str) or not 1 <= len(account_id) <= 128 or "/" in account_id or not account_id.isprintable():
            raise ImportConflict(f"bad id {account_id!r}")
        key = clean_name(name)
        try:
            stored = passwords.from_npc_maker(salt, password_hash)
        except (ValueError, TypeError) as exc:
            raise ImportConflict(f"{account_id}: {exc}") from None
        if isinstance(created_at, str):
            created_at = datetime.fromisoformat(created_at)
        if isinstance(created_at, datetime) and created_at.tzinfo is None:
            created_at = created_at.astimezone()              # npc_maker wrote local time
        with self.db.tx() as c:
            old = c.execute(sa.select(accounts).where(accounts.c.id == account_id)).first()
            if old is not None:
                if (old.name_key, old.password, old.is_admin) == (key[1], stored, bool(is_admin)):
                    return False
                raise ImportConflict(f"{account_id} is already there with other content")
            try:
                with c.begin_nested():
                    self._insert_account(c, key, stored, is_admin=bool(is_admin), account_id=account_id,
                                         created_at=created_at)
            except NameTaken:
                raise ImportConflict(f"{account_id}: the name {key[0]!r} is another account's") from None
            self._audit(c, None, "account-imported", account_id, admin=bool(is_admin))
            return True

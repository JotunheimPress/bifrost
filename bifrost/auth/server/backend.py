"""The account store as the service reaches it: opened lazily, migrated once, and a 503 while it can't be
reached rather than a crash (plan D-3)."""
from __future__ import annotations

import logging
import threading
from typing import Optional

import sqlalchemy as sa

from ..store import AccountStore, SchemaTooNew, StoreUnavailable, migrate, open_engine
from .settings import Settings

log = logging.getLogger("bifrost.auth.server")

DOWN = ("the account database can't be reached. Check that PostgreSQL is running; if its password was "
        "changed (stack db rotate jp_auth), restart jp-auth so it reads the new one")
TOO_NEW = "the account database is newer than this jp-auth: update jp-auth"
REFUSED = ("the account database refused jp-auth's setup (see jp-auth's log): check that the jp_auth login "
           "owns its schema")


class Unavailable(Exception):
    """The store can't be used right now; the message says what to check."""


class Backend:
    def __init__(self, settings: Settings):
        self.engine = open_engine(settings.database_url, settings.schema)
        self._store: Optional[AccountStore] = None
        self._lock = threading.Lock()

    def store(self) -> AccountStore:
        if self._store is not None:
            return self._store
        with self._lock:
            if self._store is None:
                try:
                    migrate(self.engine)
                except StoreUnavailable:
                    raise Unavailable(DOWN) from None
                except SchemaTooNew:
                    log.error(TOO_NEW)
                    raise Unavailable(TOO_NEW) from None
                except Exception:                    # a permission or migration error: 503, not a crash (D-3)
                    log.exception("account database setup failed")
                    raise Unavailable(REFUSED) from None
                self._store = AccountStore(self.engine)
            return self._store

    def health(self) -> str:
        """"up", "down" or "too-new"."""
        try:
            store = self.store()
            with store.db.tx() as c:
                c.exec_driver_sql("select 1")
            return "up"
        except Unavailable as exc:
            return "too-new" if str(exc) == TOO_NEW else "down"
        except (StoreUnavailable, sa.exc.SQLAlchemyError):
            return "down"

    def close(self) -> None:
        self.engine.dispose()

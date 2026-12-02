"""The account store: accounts, sessions, invitations, projects and their members in the `jp_auth` schema
(jp-parent docs/spec-shared-auth.md; docs/plan-account-store.md). Needs `bifrost[store]`.

    engine = open_engine(url); migrate(engine); store = AccountStore(engine)
"""
from .accounts import AccountsMixin, Invite
from .base import Account, Session
from .db import migrate, open_engine
from .errors import (BadCredentials, Disabled, Forbidden, ImportConflict, InvalidInput, InviteInvalid, LastOwner,
                     NameTaken, NotFound, SchemaTooNew, SessionInvalid, StoreError, StoreUnavailable, TooManyAttempts)
from .importing import ImportMixin
from .projects import ROLES, AuditEntry, Member, Project, ProjectsMixin
from .sessions import SessionsMixin


class AccountStore(AccountsMixin, SessionsMixin, ProjectsMixin, ImportMixin):
    """Every call that changes something takes the acting account and checks it (plan D-2)."""


__all__ = ["AccountStore", "Account", "Session", "Invite", "Project", "Member", "AuditEntry", "ROLES", "open_engine",
           "migrate", "StoreError", "BadCredentials", "Disabled", "TooManyAttempts", "NameTaken", "InviteInvalid",
           "SessionInvalid", "Forbidden", "NotFound", "InvalidInput", "LastOwner", "ImportConflict", "StoreUnavailable",
           "SchemaTooNew"]

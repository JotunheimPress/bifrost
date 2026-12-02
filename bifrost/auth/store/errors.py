"""What the account store refuses. Each has a stable `code`; S-3's routes turn them into problem types."""
from __future__ import annotations


class StoreError(Exception):
    code = "refused"

    def __init__(self, detail: str = ""):
        super().__init__(detail)
        self.detail = detail


class BadCredentials(StoreError):
    """A wrong name or password, or a disabled account's wrong password: one answer for all three."""
    code = "bad-credentials"


class Disabled(StoreError):
    """Said only to someone who gave the right password."""
    code = "disabled"


class TooManyAttempts(StoreError):
    code = "too-many-attempts"

    def __init__(self, retry_after: int):
        super().__init__(f"try again in {retry_after} s")
        self.retry_after = retry_after


class NameTaken(StoreError):
    code = "name-taken"


class InviteInvalid(StoreError):
    """Unknown, used, revoked or expired: one answer."""
    code = "invite-invalid"


class SessionInvalid(StoreError):
    code = "unauthenticated"


class Forbidden(StoreError):
    code = "forbidden"


class NotFound(StoreError):
    code = "not-found"


class InvalidInput(StoreError):
    code = "invalid-request"


class LastOwner(StoreError):
    code = "last-owner"


class ImportConflict(StoreError):
    code = "import-conflict"


class StoreUnavailable(Exception):
    """The database can't be reached. Not a StoreError: nothing is wrong with the request."""


class SchemaTooNew(Exception):
    """The database is at a migration this version doesn't know."""

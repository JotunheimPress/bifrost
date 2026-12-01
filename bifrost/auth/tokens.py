"""Claims, sign and verify. EdDSA (Ed25519) only, whatever a token's header says.

Verifying answers "who is this, and for which project"; what they may do is each service's to decide.
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from typing import Any, Mapping, Optional

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ISSUER = "urn:jotunheim:auth"
AUDIENCE = "urn:jotunheim:services"
LIFETIME = 15 * 60
LEEWAY = 30
MAX_TOKEN = 8192
KINDS = frozenset({"user", "key", "service"})
ROLES = frozenset({"owner", "editor", "tester", "viewer"})


class AuthError(Exception):
    """`code` is the problem type: unauthenticated, auth-unavailable or not-found."""

    def __init__(self, detail: str = "", code: str = "unauthenticated"):
        super().__init__(detail)
        self.code = code


class UnknownKey(AuthError):
    """Signed with a key we don't have: perhaps a new one."""

    def __init__(self) -> None:
        super().__init__("signed with an unknown key")


@dataclass(frozen=True)
class Claims:
    sub: str
    kind: str
    iat: int
    exp: int
    jti: str
    project_id: Optional[str] = None      # absent: account routes only
    role: Optional[str] = None            # absent: no project role (a player has none)
    world_id: Optional[str] = None        # keys only

    def __post_init__(self) -> None:
        for name in ("sub", "jti"):
            if not isinstance(getattr(self, name), str) or not getattr(self, name):
                raise AuthError(f"bad {name}")
        for name in ("project_id", "world_id"):
            v = getattr(self, name)
            if v is not None and (not isinstance(v, str) or not v):
                raise AuthError(f"bad {name}")
        for name in ("iat", "exp"):
            if type(getattr(self, name)) is not int:
                raise AuthError(f"bad {name}")
        if not isinstance(self.kind, str) or self.kind not in KINDS:
            raise AuthError("bad kind")
        if self.role is not None and (not isinstance(self.role, str) or self.role not in ROLES):
            raise AuthError("bad role")
        if self.role is not None and self.project_id is None:
            raise AuthError("a role needs a project")
        if self.world_id is not None and (self.kind != "key" or self.project_id is None):
            raise AuthError("only a key in a project can name a world")
        if not 0 < self.exp - self.iat <= LIFETIME:
            raise AuthError("bad lifetime")

    @classmethod
    def new(cls, sub: str, kind: str = "user", *, project_id: Optional[str] = None, role: Optional[str] = None,
            world_id: Optional[str] = None, now: Optional[float] = None, lifetime: int = LIFETIME) -> "Claims":
        iat = int(time.time() if now is None else now)
        return cls(sub, kind, iat, iat + lifetime, uuid.uuid4().hex, project_id, role, world_id)


_FIELDS = tuple(Claims.__dataclass_fields__)


def sign(claims: Claims, key: Ed25519PrivateKey, kid: str) -> str:
    body: dict[str, Any] = {f: getattr(claims, f) for f in _FIELDS if getattr(claims, f) is not None}
    return jwt.encode({**body, "iss": ISSUER, "aud": AUDIENCE}, key, algorithm="EdDSA", headers={"kid": kid})


def key_id(token: str) -> str:
    """The key a token says it was signed with. Not verified."""
    if not isinstance(token, str) or not token or len(token) > MAX_TOKEN:
        raise AuthError("not a token")
    try:
        header = jwt.get_unverified_header(token)
    except (jwt.PyJWTError, ValueError):
        raise AuthError("not a token") from None
    kid = header.get("kid")
    if header.get("alg") != "EdDSA" or not isinstance(kid, str) or not kid:
        raise AuthError("not a token of ours")
    return kid


def verify(token: str, keys: Mapping[str, Ed25519PublicKey]) -> Claims:
    key = keys.get(key_id(token))
    if key is None:
        raise UnknownKey()
    try:
        body = jwt.decode(token, key, algorithms=["EdDSA"], issuer=ISSUER, audience=AUDIENCE, leeway=LEEWAY,
                          options={"require": ["iss", "aud", "sub", "kind", "iat", "exp", "jti"]})
    except jwt.ExpiredSignatureError:
        raise AuthError("the token has expired") from None
    except jwt.ImmatureSignatureError:
        raise AuthError("the token is from the future: check the clocks") from None
    except (jwt.PyJWTError, ValueError, TypeError):
        raise AuthError("the token is not valid") from None
    if body["aud"] != AUDIENCE:                      # a list naming us among others is not ours
        raise AuthError("the token is not valid")
    return Claims(**{f: body[f] for f in _FIELDS if f in body})

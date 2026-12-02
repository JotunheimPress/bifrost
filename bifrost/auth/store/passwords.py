"""Password hashes: `scrypt$N$r$p$<salt hex>$<hash hex>` (plan D-4). npc_maker's hashes are this with N=2^14, r=8, p=1."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import threading

N, R, P, DKLEN = 2 ** 14, 8, 1, 32
MAXMEM = 64 * 1024 * 1024
MIN_LEN, MAX_LEN = 10, 256
_slots = threading.BoundedSemaphore(2)          # at most 2 scrypt runs at once per process: 16 MB and a core each
_dummy: list = []


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    with _slots:
        return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=DKLEN, maxmem=MAXMEM)


def acceptable(password: object) -> bool:
    return isinstance(password, str) and MIN_LEN <= len(password) <= MAX_LEN


def make(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"scrypt${N}${R}${P}${salt.hex()}${_scrypt(password, salt, N, R, P).hex()}"


def from_npc_maker(salt_hex: str, hash_hex: str) -> str:
    """npc_maker's `salt` and `password_hash` (services/auth.py) as a stored hash. Raises ValueError if malformed."""
    salt, digest = bytes.fromhex(salt_hex), bytes.fromhex(hash_hex)
    if not salt or len(digest) != DKLEN:
        raise ValueError("not an npc_maker scrypt hash")
    return f"scrypt${N}${R}${P}${salt.hex()}${digest.hex()}"


def check(password: str, stored: str) -> bool:
    """Whether `password` matches `stored`. Always costs one scrypt, even for junk."""
    try:
        algo, n, r, p, salt, digest = stored.split("$")
        if algo != "scrypt":
            raise ValueError
        n, r, p, salt, digest = int(n), int(r), int(p), bytes.fromhex(salt), bytes.fromhex(digest)
    except (ValueError, AttributeError):
        waste()
        return False
    if not isinstance(password, str):
        password = ""
    return hmac.compare_digest(_scrypt(password, salt, n, r, p), digest)


def waste() -> None:
    """One scrypt for nothing, so a refusal without a real check costs the same as one with it."""
    if not _dummy:
        _dummy.append(secrets.token_bytes(16))
    _scrypt("not a password at all", _dummy[0], N, R, P)

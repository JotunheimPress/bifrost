"""The issuer's signing key on disk, and public keys as JWKS."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any, Callable, Dict, Tuple

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .tokens import LEEWAY, LIFETIME

RETIRED_FOR = LIFETIME + 2 * LEEWAY      # the last token of a retired key has expired everywhere by then


class KeyStoreError(Exception):
    pass


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def public_jwk(key: Ed25519PublicKey) -> Dict[str, str]:
    x = _b64(key.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw))
    thumb = hashlib.sha256(f'{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}'.encode()).digest()   # RFC 7638
    return {"kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": _b64(thumb), "x": x}


def keys_from_jwks(doc: Any) -> Dict[str, Ed25519PublicKey]:
    """The Ed25519 keys in a JWKS document; anything else in it is ignored. Empty if there are none."""
    out: Dict[str, Ed25519PublicKey] = {}
    items = doc.get("keys") if isinstance(doc, dict) else None
    for j in items if isinstance(items, list) else []:
        try:
            if j["kty"] == "OKP" and j["crv"] == "Ed25519" and isinstance(j["kid"], str) and j["kid"]:
                raw = base64.urlsafe_b64decode(j["x"] + "=" * (-len(j["x"]) % 4))
                out[j["kid"]] = Ed25519PublicKey.from_public_bytes(raw)
        except (KeyError, TypeError, ValueError):
            continue
    return out


class KeyStore:
    """`signing.pem` (private, 600) and `retired.json` (public) in a folder only its owner can open.

    A file that is there but wrong stops the service; it is never replaced by a new key.
    """

    def __init__(self, folder: Path | str, clock: Callable[[], float] = time.time):
        self.folder, self.clock = Path(folder), clock
        self.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._pem, self._retired = self.folder / "signing.pem", self.folder / "retired.json"
        if not os.path.lexists(self._pem):
            tmp = self._write_tmp(self._fresh())
            try:
                os.link(tmp, self._pem)          # fails if another process got there first
            except FileExistsError:
                pass
            finally:
                tmp.unlink()
        self._key = self._load()

    def current(self) -> Tuple[Ed25519PrivateKey, str]:
        return self._key, public_jwk(self._key.public_key())["kid"]

    def jwks(self) -> Dict[str, Any]:
        now, old = public_jwk(self._key.public_key()), self._old()
        return {"keys": [now] + ([old["jwk"]] if old and old["jwk"]["kid"] != now["kid"] else [])}

    def rotate(self) -> str:
        """Sign with a new key; the old public key stays published until its tokens have expired."""
        if self._old():
            raise KeyStoreError(f"rotated less than {RETIRED_FOR // 60 + 1} minutes ago: the key before is still in use")
        fresh = self._fresh()
        old = {"jwk": public_jwk(self._key.public_key()), "until": self.clock() + RETIRED_FOR}
        os.replace(self._write_tmp(json.dumps(old).encode()), self._retired)   # first: a crash here loses nothing
        os.replace(self._write_tmp(fresh), self._pem)
        self._key = self._load()
        return self.current()[1]

    @staticmethod
    def _fresh() -> bytes:
        return Ed25519PrivateKey.generate().private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())

    def _write_tmp(self, data: bytes) -> Path:
        tmp = self.folder / f".tmp-{secrets.token_hex(8)}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        return tmp

    def _load(self) -> Ed25519PrivateKey:
        try:
            if self._pem.stat().st_mode & 0o077:
                raise KeyStoreError(f"{self._pem} can be read by others: chmod 600, or delete it if it may have leaked")
            key = ser.load_pem_private_key(self._pem.read_bytes(), password=None)
        except (OSError, ValueError, TypeError) as exc:
            raise KeyStoreError(f"cannot use {self._pem}: {exc}") from None
        if not isinstance(key, Ed25519PrivateKey):
            raise KeyStoreError(f"{self._pem} is not an Ed25519 key")
        return key

    def _old(self) -> Dict[str, Any] | None:
        try:
            old = json.loads(self._retired.read_bytes())
            return old if float(old["until"]) > self.clock() and keys_from_jwks({"keys": [old["jwk"]]}) else None
        except FileNotFoundError:
            return None
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise KeyStoreError(f"cannot read {self._retired}: {exc}") from None

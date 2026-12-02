"""The issuer's public keys, fetched once and kept while it is down."""
from __future__ import annotations

import asyncio
import logging
import time
from typing import Callable, Dict, Optional

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .keys import keys_from_jwks
from .tokens import AuthError, Claims, UnknownKey, key_id, verify

log = logging.getLogger(__name__)
REFETCH = 60.0        # for a key we don't know
RETRY = 5.0           # while we have no keys at all
TIMEOUT = 3.0


class JwksCache:
    def __init__(self, url: str, client: httpx.AsyncClient, clock: Callable[[], float] = time.monotonic):
        self.url, self.client, self.clock = url, client, clock
        self._keys: Dict[str, Ed25519PublicKey] = {}
        self._tried: Optional[float] = None
        self._failed = False
        self._task: Optional[asyncio.Task] = None

    async def keys_for(self, kid: str) -> Dict[str, Ed25519PublicKey]:
        if kid not in self._keys:
            wait = REFETCH if self._keys else RETRY
            if self._task is None and (self._tried is None or self.clock() - self._tried >= wait):
                self._task = asyncio.ensure_future(self._fetch())
            if self._task is not None:
                await asyncio.shield(self._task)      # one fetch for all, whoever hangs up meanwhile
        if kid in self._keys:
            return self._keys
        if not self._keys or self._failed:            # we can't tell a bad key from a new one
            raise AuthError("sign-in keys can't be fetched", "auth-unavailable")
        raise UnknownKey()

    async def verify(self, token: str) -> Claims:
        return verify(token, await self.keys_for(key_id(token)))

    async def _fetch(self) -> None:
        self._tried = self.clock()
        try:
            r = await self.client.get(self.url, timeout=TIMEOUT)
            keys = keys_from_jwks(r.json()) if r.status_code == 200 else {}
            if keys:
                self._keys = keys
            self._failed = not keys
        except (httpx.HTTPError, ValueError):
            self._failed = True
        finally:
            self._task = None
        if self._failed:
            log.warning("no usable keys from %s", self.url)

import asyncio

import httpx
import pytest

from bifrost.auth import AuthError, Claims, UnknownKey, sign
from bifrost.auth.jwks import JwksCache
from bifrost.auth.keys import KeyStore


class Issuer:
    def __init__(self, store):
        self.store, self.hits, self.answer, self.now, self.gate = store, 0, None, 0.0, None
        self.cache = JwksCache("http://issuer/jwks", httpx.AsyncClient(transport=httpx.MockTransport(self.serve)),
                               clock=lambda: self.now)

    async def serve(self, request):
        self.hits += 1
        if self.gate:
            await self.gate.wait()
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer or httpx.Response(200, json=self.store.jwks())

    def token(self):
        return sign(Claims.new("u"), *self.store.current())


@pytest.fixture()
def iss(tmp_path):
    return Issuer(KeyStore(tmp_path / "j"))


BROKEN = [httpx.Response(500), httpx.Response(200, text="<html>"), httpx.Response(200, json={"keys": []}),
          httpx.Response(302, headers={"location": "/x"}), httpx.ConnectError("down"), httpx.ReadTimeout("slow")]


def test_fetched_once(iss):
    async def go():
        for _ in range(3):
            assert (await iss.cache.verify(iss.token())).sub == "u"
        assert iss.hits == 1
    asyncio.run(go())


def test_a_flood_of_unknown_keys_is_one_fetch_a_minute(iss):
    async def go():
        await iss.cache.verify(iss.token())
        iss.now += 61
        for _ in range(50):
            with pytest.raises(UnknownKey):
                await iss.cache.keys_for("nope")
        assert iss.hits == 2
        iss.now += 61
        with pytest.raises(UnknownKey):
            await iss.cache.keys_for("nope")
        assert iss.hits == 3
    asyncio.run(go())


def test_rotation_is_picked_up(iss):
    async def go():
        old = iss.token()
        await iss.cache.verify(old)
        iss.store.rotate()
        iss.now += 61
        assert (await iss.cache.verify(iss.token())).sub == "u" and (await iss.cache.verify(old)).sub == "u"
        assert iss.hits == 2
    asyncio.run(go())


@pytest.mark.parametrize("answer", BROKEN)
def test_never_fetched_is_unavailable_then_recovers(iss, answer):
    async def go():
        iss.answer = answer
        for _ in range(5):
            with pytest.raises(AuthError) as e:
                await iss.cache.verify(iss.token())
            assert e.value.code == "auth-unavailable"
        assert iss.hits == 1
        iss.answer, iss.now = None, iss.now + 5
        assert (await iss.cache.verify(iss.token())).sub == "u"
    asyncio.run(go())


@pytest.mark.parametrize("answer", BROKEN)
def test_old_keys_stay_while_the_issuer_is_broken(iss, answer):
    async def go():
        await iss.cache.verify(iss.token())
        iss.answer, iss.now = answer, iss.now + 61
        with pytest.raises(AuthError) as e:
            await iss.cache.keys_for("new")
        assert e.value.code == "auth-unavailable"
        assert (await iss.cache.verify(iss.token())).sub == "u"
    asyncio.run(go())


def test_many_at_once_share_one_fetch_even_if_the_first_hangs_up(iss):
    async def go():
        iss.gate = asyncio.Event()
        tasks = [asyncio.create_task(iss.cache.verify(iss.token())) for _ in range(20)]
        await asyncio.sleep(0.01)
        tasks[0].cancel()
        await asyncio.sleep(0)
        iss.gate.set()
        done = await asyncio.gather(*tasks, return_exceptions=True)
        assert isinstance(done[0], asyncio.CancelledError) and all(d.sub == "u" for d in done[1:])
        assert iss.hits == 1
    asyncio.run(go())

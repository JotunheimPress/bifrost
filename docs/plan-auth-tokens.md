# bifrost, part 1: tokens

Status: approved 2026-12-01

The shared JotunheimPress Python package (#9, D-14). This part is S-1 of the shared auth spec
(jp-parent `docs/spec-shared-auth.md`): services sign and check tokens the same way. S-2, the
account store, is the next part.

## Today
No repo. muninn is the pattern: pip-installed from a pinned commit (`MUNINN_REF` in both Containerfiles),
overridable from a sibling checkout. Services run Python 3.12 (narrative_engine's image).

## Decisions
- **D-1: The import name is `bifrost`, one package with `bifrost.auth` first.** Cards, the KoboldCPP client
  and the rest of #9 come when something needs them. (Claude)
- **D-2: FastAPI is an extra (`bifrost[fastapi]`).** A test harness can verify tokens without a web
  framework. (Claude)
- **D-3: Verifying is synchronous; only the JWKS fetch is async,** and one fetch at a time. (Claude)
- **D-4: Tests use keys made at test time.** No key is ever in the repo. (Claude)

## Open questions
- ~~Q-1: create `JotunheimPress/bifrost`, private.~~ Answered 2026-12-01 (user): yes.

## Steps
### [x] S-1: Claims, sign and verify
- Files: `pyproject.toml`, `bifrost/auth/tokens.py`, `tests/test_tokens.py`
- Interfaces: `Claims` (frozen; the spec's table), `sign(claims, key, kid) -> str`,
  `verify(token, keys) -> Claims`, `AuthError` with `.code`
- Values: the spec's `iss`, `aud`, 15 minutes, 30 s leeway, `EdDSA` only; unknown claims are ignored
- Check: `pytest` → expired, future, wrong `iss`/`aud`, missing claim, `alg: none`, HS256 signed with the
  public key, tampered body: all refused; a good token round-trips
- Needs: Q-1
- Done 2026-12-01: `pytest tests/test_tokens.py` passes: every case listed, plus malformed claims and junk.
### [x] S-2: Keys on disk
- Interfaces: `KeyStore(folder)`: `current()`, `jwks()`, `rotate()`
- Values: private file 600, folder 700, written atomically; refuses to start on a looser private file
- Check: created once; a second start keeps it; after `rotate()` old tokens verify until they expire
- Needs: S-1
- Done 2026-12-01: `tests/test_keys.py` passes; also a crash between the two writes, and corrupt files are never replaced.
### [x] S-3: JWKS cache
- Interfaces: `JwksCache(url, client)`: `keys_for(kid)`
- Values: refetch on an unknown `kid` at most once a minute; 3 s timeout; keys kept while the issuer is down
- Check: fake issuer → a flood of unknown `kid`s makes one fetch; none ever fetched raises `auth-unavailable`
- Needs: S-1
- Done 2026-12-01: `tests/test_jwks.py` passes: a flood is one fetch a minute.
### [x] S-4: The FastAPI dependency
- Interfaces: `caller() -> Claims`; `problem+json` handlers for `unauthenticated` and `auth-unavailable`
- Check: no, malformed, expired and good Bearer headers; a token for another project than the path's → 404
- Needs: S-3
- Done 2026-12-01: `tests/test_fastapi.py` passes.
### [x] S-5: Used like muninn
- README: pinning and the sibling override. Check: `pip install` from a clean clone in `python:3.12-slim`,
  import, sign and verify
- Needs: S-4
- Done 2026-12-01: installed in `python:3.12-slim` from a clean copy of the tree: signed and verified. Whole suite 73 passed; 6 of 7 deliberate breakages caught, the 7th is a second layer.

## Likely failures
1. Two services restart together and ask for keys at once → one fetch each → S-3
2. The issuer answers with HTML or an empty set → old keys stay → S-3
3. A token is signed with a key rotated out long ago → `unauthenticated`, no fetch loop → S-3

## Not doing
Accounts and the database (part 2) · API keys · characters, cards, clients · CI (no repo has any yet)

## Decided while building

- **D-5: Problem types start `urn:jotunheim:problem:`.** The spec named the codes, not the prefix;
  narrative_engine's own stay as they are. (Claude)
- **D-6: `caller` is always required.** The spec's `caller(required=…)` has no user: an open route just
  doesn't ask. (Claude)
- **D-7: While we have no keys, a fetch is tried every 5 s,** not once a minute, so a service that starts
  before npc_maker recovers quickly. An unknown key while the last fetch failed is 503, not 401. (Claude)
- **D-8: A second rotation within 16 minutes is refused,** since only two keys are published. (Claude)
- **D-9: A token that lasts over 15 minutes is refused even if well signed.** (Claude)

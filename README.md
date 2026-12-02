# bifrost

The shared Python package for the JotunheimPress services (jp-parent #9). It starts with `bifrost.auth`:
signing and checking the tokens described in jp-parent `docs/spec-shared-auth.md`, and the account store
behind them.

## Using it

Like muninn: each service's Containerfile installs it from a pinned commit, or from a sibling checkout when
there is one.

```dockerfile
ARG BIFROST_REF=<commit>
RUN pip install --no-cache-dir "/tmp/bifrost[fastapi]"
```

A service that checks tokens:

```python
cache = JwksCache("http://npc_maker:7865/api/v1/auth/jwks", httpx.AsyncClient())
install(app)                                       # problem+json answers
@app.get("/api/v1/projects/{project_id}/things")
async def things(project_id: str, who: Claims = Depends(caller(cache))): ...
```

`Claims` says who is calling and for which project; what they may do is the service's to decide. Only the
issuer (npc_maker) has a `KeyStore`.

## The account store (`bifrost[store]`)

Accounts, sign-in sessions, invitations and project roles in the `jp_auth` schema of PostgreSQL. Only the
issuer (npc_maker) uses it, with the `jp_auth` login from `stack db add jp_auth --in jotunheim`.

```python
from bifrost.auth.store import AccountStore, migrate, open_engine
engine = open_engine(url); migrate(engine)         # at startup; one service at a time, a newer schema refused
store = AccountStore(engine)
session = store.sign_in(name, password)            # .account, .refresh_token (shown once), .family
session = store.refresh(session.refresh_token)     # rotates; within 30 s an old one works once more
store.project_role(session.account.id, project_id) # what goes in an access token's `role`
```

Every call that changes something takes the acting account (`by`) and checks it; refusals are
`StoreError`s with a stable `code`, and an outage is `StoreUnavailable`. Calls are synchronous: from an
async server, run them in a thread. Only hashes of passwords, refresh tokens and invite codes are stored.
Decisions and limits: `docs/plan-account-store.md`.

## Tests

`pip install -e ".[test]" && pytest`. With `BIFROST_PG_LIVE=1` the store's tests also run, on a scratch
Postgres they start in podman (its own container, stopped by the tests; nothing else is touched).

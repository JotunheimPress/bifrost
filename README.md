# bifrost

The shared Python package for the JotunheimPress services (jp-parent #9). It starts with `bifrost.auth`:
signing and checking the tokens described in jp-parent `docs/spec-shared-auth.md`, the account store
behind them, and `jp-auth`, the sign-in service that serves them.

## Using it

Like muninn: each service's Containerfile installs it from a pinned commit, or from a sibling checkout when
there is one.

```dockerfile
ARG BIFROST_REF=<commit>
RUN pip install --no-cache-dir "/tmp/bifrost[fastapi]"
```

A service that checks tokens:

```python
cache = JwksCache("http://jp-auth:8080/api/v1/auth/jwks", httpx.AsyncClient())
install(app)                                       # problem+json answers
@app.get("/api/v1/projects/{project_id}/things")
async def things(project_id: str, who: Claims = Depends(caller(cache))): ...
```

`Claims` says who is calling and for which project; what they may do is the service's to decide. Only the
issuer (jp-auth) has a `KeyStore`.

## The account store (`bifrost[store]`)

Accounts, sign-in sessions, invitations and project roles in the `jp_auth` schema of PostgreSQL. Only the
issuer (jp-auth) uses it, with the `jp_auth` login from `stack db add jp_auth --in jotunheim`.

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

## The sign-in service, jp-auth (`bifrost[server]`)

`/api/v1/auth` over the account store: sign-in, tokens, sign-out, invites, accounts, projects and their
members. The contract is `openapi/v1.json`; decisions and limits are in `docs/plan-auth-server.md`.

```bash
stack install postgres && stack db add jp_auth --in jotunheim   # its database login, once
./run-podman.sh                     # container jp-auth on ai-net: http://jp-auth:8080, no host port
./run-podman.sh --publish 8090      # also http://127.0.0.1:8090 on this machine (development)
podman exec -it jp-auth python -m bifrost.auth.server create-admin NAME     # the first admin; may create projects
podman exec -it jp-auth python -m bifrost.auth.server reset-password NAME   # a forgotten password
```

Passwords are asked for hidden, or read from stdin; never an argument. The signing key is made in
`data/jwt/` (git-ignored, mode 600) on the first start; keep it out of shared backups. While PostgreSQL
can't be reached, `/api/health` and the auth routes answer 503 and the service recovers by itself; after
`stack db rotate jp_auth`, restart it. Secrets travel in request bodies only, and every answer is
`Cache-Control: no-store`.

After changing a route: `python -m bifrost.auth.server openapi > openapi/v1.json` (a test fails until
the file matches).

## Content hub items (`bifrost.hub`)

Settings, world eras, characters and portrait styles as files to share, one zip per item version. The format is
in [content-hub](https://github.com/JotunheimPress/content-hub/blob/main/FORMAT.md).

```python
from bifrost.hub import HubError, Item, Manifest, mint, read, write
data = write(Item(Manifest(kind="era", id=mint("Harbour"), version=1, name="Harbour", by="Someone",
                           basis="original", licence="CC BY 4.0", rating="teen"), content))
item = read(data)                                  # HubError.code says why a file is refused
```

`read` treats a file as untrusted and writes nothing. It checks what every hub relies on; the service that adds an
item still checks its own model. It needs only the standard library.

Hubs are folders or `https` addresses, named in a service's settings (`bifrost[hub]` for addresses):

```python
from bifrost.hub import Hub, sources_from
hub = Hub(sources_from(os.environ.get("HUB_SOURCES")))
# [{"name": "Halo", "path": "/hub"}, {"name": "Public", "url": "https://…/index.json"}]
hub.list()                                         # .items, the newest of each; .problems, sources that can't be read
hub.get("era", "harbour-3fa9c210", source="Halo")  # fetched, and checked against what the hub lists
Folder("Halo", "/hub").add(data)                   # a version that is there is never replaced
```

These calls wait for disk or network: from an async server, run them in a thread. An address's index is read again
after 10 minutes. For a folder that is published at an address:

```bash
python -m bifrost.hub check items/era/harbour-3fa9c210/1.zip
python -m bifrost.hub index DIR --name "My hub"    # writes DIR/index.json; --public refuses fan works
python -m bifrost.hub index DIR --public --check   # fails if it is out of date
```

## Tests

`pip install -e ".[test]" && pytest`. With `BIFROST_PG_LIVE=1` the store's tests also run, on a scratch
Postgres they start in podman (its own container, stopped by the tests; nothing else is touched).
`BIFROST_IMAGE=1` also builds the jp-auth image and runs it against its own Postgres on a scratch
network (never ai-net), then removes all three.

## License

MIT, see [LICENSE](LICENSE).

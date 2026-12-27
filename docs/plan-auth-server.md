# bifrost, part 3: the auth service

Status: approved 2026-12-02

People sign in once for the JotunheimPress services. The auth service (`jp-auth`) serves `/api/v1/auth`
over the account store of part 2 and signs the tokens of part 1. Mythwarden, narrative_engine and
npc_maker are its clients. This is S-3 of the shared auth spec (jp-parent `docs/spec-shared-auth.md`, "The
contract"; D-15 and D-16 put it here). The spec's decisions hold.

## Today
- bifrost `60046b0`: tokens (`bifrost/auth/tokens.py`: `Claims.new`, `sign`, `verify`; `keys.py`: `KeyStore`,
  `public_jwk`), FastAPI helpers (`fastapi.py`: `caller`, `install` and its problem answers), and
  `bifrost.auth.store.AccountStore` behind `[store]` with every rule of the contract, the audit log and
  migrations run under an advisory lock (`store/db.py:132`).
- No server, no Containerfile, no command line. The README still names npc_maker as the issuer.
- `stack db add OWNER --in DATABASE` (AI Ecosystem) writes `postgres/clients/OWNER.env` with
  `DATABASE_URL`, `PGSCHEMA` and the `PG*` variables. There is no `jp_auth` owner on this machine yet
  (spec S-7).
- Live tests start their own scratch Postgres in podman (`tests/pgtest.py`, `BIFROST_PG_LIVE=1`).
- narrative_engine commits `openapi/v1.json` and fails a test when it drifts
  (`campaign/tests/test_api.py:230`).

Not touched: the store's rules and schema (a gap found here is its own commit, with its test); the tokens;
npc_maker, narrative_engine, Mythwarden; AI Ecosystem; anything running on this machine (spec S-7).

## Decisions
- **D-1: `bifrost.auth.server`, behind an extra `[server]`** (FastAPI, uvicorn, and the store's
  dependencies). `create_app(settings_file, data_dir)` builds the app; `python -m bifrost.auth.server`
  runs it or the command line (D-10). Plain `def` routes, so the synchronous store runs in FastAPI's
  thread pool. (Claude)
- **D-2: Settings come from one mounted file,** `JP_AUTH_SETTINGS` (default `/run/jp-auth/jp_auth.env`),
  parsed for `DATABASE_URL` and `PGSCHEMA`, never sourced or put in the environment (spec D-6). A missing
  file or a missing `DATABASE_URL` stops the service at start with a message naming the file: unlike
  npc_maker, it has nothing else to do. (Claude)
- **D-3: A database that can't be reached is a 503 `auth-unavailable`,** not a crash. The service
  starts, `/api/health` says the database is down, and it recovers by itself once the database answers
  (migrations then run, under bifrost's lock). A schema newer than the code also answers 503 and is
  logged. The detail says what to check, including that a rotated password needs a restart. (Claude)
- **D-4: The signing key is a `KeyStore` in `<data>/jwt/`,** made on first start, mode 600, outside the
  database and its backups. The service checks its own access tokens against its own public keys. No
  route rotates the key. (Claude)
- **D-5: A project token carries the caller's role there, or none.** `POST /token` with a `project_id`
  gives any signed-in account a token for it; `role` is set only if they are a member (spec D-2). A
  project that doesn't exist gets a token with no role, which opens nothing. (Claude)
- **D-6: Routes that take an access token re-read the account** and refuse a disabled one with 401 at
  once. Other services accept up to 15 minutes (spec Q-4). (Claude)
- **D-7: Secrets travel in bodies only.** Passwords, invite codes and refresh tokens are JSON fields,
  never in a path or query string, so they can't reach an access log. A body that doesn't validate gets a
  400 `invalid-request` naming the field, without FastAPI's echo of the input, which would return a
  password. Every answer has `Cache-Control: no-store`. (Claude)
- **D-8: Problems, by store error:** `BadCredentials`, `SessionInvalid` → 401 `unauthenticated`;
  `Disabled` → 403 `account-disabled`; `TooManyAttempts` → 429 `too-many-attempts` with `Retry-After`;
  `Forbidden` → 403 `forbidden`; `NotFound` → 404 `not-found`; `NameTaken`, `LastOwner` → 409 `conflict`;
  `InviteInvalid`, `InvalidInput` → 400 `invalid-request`; `StoreUnavailable` → 503 `auth-unavailable`.
  `account-disabled`, `conflict` and `invalid-request` join the spec's list through `fastapi.py`'s
  handler. (Claude)
- **D-9: The container is `jp-auth` on ai-net, port 8080, no host port.** Clients reach
  `http://jp-auth:8080`. `run-podman.sh --publish PORT` adds `127.0.0.1:PORT` for development on the
  host. Its data is `data/` in the checkout (git-ignored), mounted at `/data`. Python 3.12-slim, like
  narrative_engine. It is not a frontend: no `frontend.json`, so AI Ecosystem's dashboard doesn't offer
  to open it. (Claude)
- **D-10: The command line covers what has to work before any admin exists:**
  `python -m bifrost.auth.server create-admin NAME` and `reset-password NAME`, passwords read from stdin
  or asked for hidden, never an argument. The importer for npc_maker's accounts is spec S-4, a later plan.
  (Claude)
- **D-11: The contract tests run on the scratch Postgres** (`BIFROST_PG_LIVE=1`). Without it they're
  skipped, and the rest still runs: settings parsing, the database down, error mapping, the OpenAPI
  drift. (Claude)

## Open questions
None.

## Routes (all under `/api/v1/auth`, plus `GET /api/health`)
| Route | Takes | Answers |
|---|---|---|
| `POST /sign-in` | `name`, `password` | `refresh_token`, `access_token`, `expires_in`, `account`, `password_reset_notice` |
| `POST /token` | `refresh_token`, `project_id?` | `refresh_token`, `access_token`, `expires_in` |
| `POST /sign-out` | `refresh_token`, `all?` | 204 |
| `GET /jwks` | – | the public keys |
| `GET /me` | access token | `account` |
| `POST /me/password` | access token; `old`, `new`, `refresh_token?` (the session to keep) | 204 |
| `POST /invites` | admin | `id`, `code`, `expires_at` (201) |
| `DELETE /invites/{id}` | admin | 204 |
| `POST /accounts` | `code`, `name`, `password` | `account` (201) |
| `POST /accounts/new` | admin; `name`, `password`, `can_create_projects?` | `account` (201) |
| `GET /accounts` | admin | `accounts` |
| `DELETE /accounts/{id}` | admin | 204; 409 `conflict` for the only owner of a shared project |
| `PATCH /accounts/{id}` | admin; `name?`, `disabled?`, `can_create_projects?`, `new_password?` | `account` |
| `POST /projects` | `can_create_projects`; `name` | `project` (201); the caller is `owner` |
| `GET /projects` | access token | `projects`, each with `role` (spec D-15) |
| `GET /projects/{id}/members` | owner | `members` |
| `PUT /projects/{id}/members/{account_id}` | owner; `role` | 204 |
| `DELETE /projects/{id}/members/{account_id}` | owner | 204 |

An access token is `Authorization: Bearer …`. Account routes take one without a project. `account` is
`id`, `name`, `is_admin`, `can_create_projects`, `created_at`, `disabled`.

## Steps
### [x] S-1: The frame: settings, key, health, JWKS
- Files: `bifrost/auth/server/{__init__,__main__,app,settings}.py`, `pyproject.toml` (`[server]`, packages),
  `tests/test_server.py`
- Interfaces: `settings.read(path) -> Settings`, `create_app(settings_file, data_dir)`, `GET /api/health`,
  `GET /api/v1/auth/jwks`
- Values: D-2, D-3, D-4
- Check: a file with comments, quotes and other keys parses; no file or no `DATABASE_URL` stops at start
  naming the file; database down → health says so and auth routes answer 503 with the detail, then up →
  200 without a restart (live); `/jwks` matches the key; the key file is mode 600
- Needs: nothing
- Done 2026-12-02: `pytest tests/test_server.py` → 10 passed; with `BIFROST_PG_LIVE=1`, health goes down and comes back
  without a restart. The 503 of an auth route is checked in S-2, the first route that needs the database.

### [x] S-2: Sign-in and sessions
- Files: `bifrost/auth/server/routes.py`, `bifrost/auth/fastapi.py` (D-8's types), `tests/test_server.py`
- Interfaces: `/sign-in`, `/token`, `/sign-out`, `/me`, `/me/password`; D-7's validation handler
- Values: access tokens from `Claims.new`, 15 minutes; D-5, D-6
- Check (live): sign-in gives tokens that `bifrost.auth.verify` accepts with `/jwks`; wrong password,
  unknown name, disabled, the 6th failure with `Retry-After`; `/token` with and without a project, member
  and not; two `/token` calls with one refresh token at once both succeed; sign-out and sign-out all; a
  disabled account's access token refused on `/me`; a password change keeps only the given session; a bad
  body is a 400 whose text doesn't contain the password sent
- Needs: S-1
- Done 2026-12-02: `BIFROST_PG_LIVE=1 pytest tests/test_server.py` → 24 passed (each case above, an auth route's 503
  with what to check, a token in the query string not read). Removing the disabled check, the project role or the
  validation handler each made a test fail.

### [x] S-3: Invitations, accounts, projects
- Files: `bifrost/auth/server/routes.py`, `tests/test_server.py`
- Interfaces: `/invites…`, `/accounts…`, `/projects…`
- Check (live): only an admin invites, lists, disables, resets; a code works once, a revoked or used one is
  a 400; a taken name is a 409; an admin's reset makes the next sign-in return `password_reset_notice`;
  only `can_create_projects` creates; only an owner manages members; a non-member gets 404, a member who
  isn't owner 403; the last owner can't leave (409); an admin opens no project; a new member's next
  `/token` carries the role
- Needs: S-2
- Done 2026-12-02: `BIFROST_PG_LIVE=1 pytest tests/test_server.py` → 28 passed, through HTTP only (each rule above,
  a role that isn't one refused without echoing it, a removed member's next token without a role).

### [x] S-4: The command line, the container, the record
- Files: `bifrost/auth/server/__main__.py`, `Containerfile`, `run-podman.sh`, `.containerignore`,
  `.gitignore` (`data/`), `openapi/v1.json`, `README.md`, `tests/test_server.py`
- Interfaces: `python -m bifrost.auth.server [serve|create-admin NAME|reset-password NAME]`;
  `run-podman.sh [--rebuild] [--publish PORT]`
- Values: D-9, D-10
- Check: `create-admin` from stdin, then sign-in works (live); the drift test fails when a route changes
  and `openapi/v1.json` doesn't; every route above is in the file and nothing else; the image builds and,
  run against a scratch Postgres on a scratch network (never `ai-net` or the real database), answers
  `/api/health` and signs in an admin made with `podman exec … create-admin`; with
  `BIFROST_PG_LIVE=1` the whole suite passes while every log record is captured, and none contains a
  password, code or token used in it
- Needs: S-3
- Done 2026-12-02: `BIFROST_PG_LIVE=1 BIFROST_IMAGE=1 pytest tests/` → 135 passed (87 offline). The log check
  caught an access log that printed the query string; the drift test caught a changed route summary. The image
  test found the `[server]` extra missing `httpx` (added). `tests/test_tokens.py::test_times` read the clock at
  import and failed once the suite ran past 10 s; it now reads it in the test.

## Likely failures
1. FastAPI's 422 echoes the request, password included → D-7's handler → S-2
2. Postgres isn't up when the service starts, or `stack db rotate jp_auth` ran → 503 with the reason,
   recovery without a restart once it answers (a rotation needs one; the detail says so) → S-1
3. A token or password in a log line (uvicorn's access log, an exception's text) → S-4's capture
4. `data/jwt` can't be written (a read-only or wrongly owned mount) → the service stops at start and says
   which folder → S-1
5. A client sends a token in the query string → never read from there, so it is a 401, not a sign-in →
   S-2

## Not doing
The importer for npc_maker's accounts (spec S-4) · npc_maker, narrative_engine and Mythwarden as clients ·
API keys and `/key-token` (spec D-11) · key rotation by route · an audit route · limits per address (each
UI's job) · running it on this machine (spec S-7) · HTTPS

## Decided while building

- **D-12: The store gets `reset_password(name, password)`** for the command line, like `create_admin`: `update_account`
  needs an acting admin, and resetting a forgotten admin password is when there may be none. It ends the account's
  sessions, lifts any sign-in wait, sets the notice, and is audited as by "command line". (Claude)
- **D-13: The container runs as root, like narrative_engine's and Whimsy's.** Rootless podman maps it to the
  user, and a non-root user inside couldn't write the bind-mounted `data/` without `--userns=keep-id`. If it
  ever runs under rootful podman or Docker, add a user and own `/data`. (Claude)
- **D-14: The access log is the service's own** (`bifrost.auth.server.access`: method, path, status, time),
  uvicorn's is off: uvicorn's prints the query string. (Claude)
- **D-15: `python -m bifrost.auth.server openapi`** prints the contract, so `openapi/v1.json` is regenerated
  with no server running. (Claude)

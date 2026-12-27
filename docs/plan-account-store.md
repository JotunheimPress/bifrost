# bifrost, part 2: the account store

Status: approved 2026-12-02

Accounts, sign-in sessions, invitations and project roles are kept in the shared PostgreSQL. npc_maker will
serve them as `/api/v1/auth` (spec S-3) and sign the tokens. This part is S-2 of the shared auth spec
(jp-parent `docs/spec-shared-auth.md`): the `jp_auth` schema, its migrations, and a store that enforces the
contract's rules, so no route can forget one.

## Today
- bifrost has tokens only (`bifrost/auth/tokens.py`, `keys.py`, `jwks.py`, `fastapi.py`; part 1,
  `docs/plan-auth-tokens.md`). No database code.
- npc_maker (`b84af5f`) keeps accounts as JSON files (`models/schema.py:103` `User`: `id`, `username`, `role`
  admin|user, `salt`, `password_hash`, `created_at`). Passwords are scrypt N=2^14, r=8, p=1, 32 bytes, with a
  16-byte salt, both hex (`services/auth.py`). Libraries are keyed by the user id.
- narrative_engine#27 set the pattern for Postgres: SQLAlchemy Core + psycopg 3 + Alembic, migrations run by
  the service at startup under an advisory lock, a newer schema refused, live tests on a scratch Postgres
  started in podman (`NE_PG_LIVE=1`), `StoreUnavailable` for an outage.

Not touched here: npc_maker and narrative_engine (S-3 to S-6), the tokens of part 1, AI Ecosystem.

## Decisions
- **D-1: `bifrost.auth.store`, behind an extra, `bifrost[store]`** (SQLAlchemy, Alembic, psycopg). Services
  that only verify tokens don't install a database driver. The migrations ship inside the package. (Claude)
- **D-2: The store checks who may act.** Every call that changes something takes the acting account (`by`),
  checks it (admin, project owner, `can_create_projects`), and writes the audit row in the same transaction.
  S-3's routes only translate. Cost: the store knows the contract's permission rules; they belong to it anyway. (Claude)
- **D-3: Synchronous, like narrative_engine's store;** npc_maker calls it from a thread. scrypt is CPU work
  that would block an event loop anyway. (Claude)
- **D-4: Password hashes are stored as one string, `scrypt$16384$8$1$<salt hex>$<hash hex>`.** npc_maker's
  hashes import as they are, under the same parameters, and stronger ones can come later without a
  migration. (Claude)
- **D-5: Time comes from the database (`now()`),** never the service's clock, for expiry, idle limits and
  the sign-in wait. One clock, whoever runs the store. (Claude)
- **D-6: Two refreshes of the same token within 30 s both succeed,** each with its own new token in the same
  family. Replaced tokens can't be returned again (only hashes are kept), and the spec allows the second
  one. After 30 s, a replaced token ends its whole family. (Claude)
- **D-7: Names are compared by their NFKC case-folded form,** kept in a unique column. A name is 1–64
  characters, trimmed, with no control characters. So `Ægir` and `ægir` are one name, and two creations
  of the same name at once can't both succeed. (Claude)
- **D-8: "Disabled" is said only after the right password.** Otherwise a disabled account answers exactly
  as a wrong password, and an unknown name costs one scrypt too, against a fixed dummy hash. (Claude)
- **D-9: The sign-in wait is kept in the account's row,** so a restart doesn't reset it. During a wait, an
  attempt is refused before any hashing, with the seconds left. (Claude)
- **D-10: Ids are text** (npc_maker's existing ids are kept, D-13 of the spec); new ones are UUID4. (Claude)
- **D-11: `api_keys` is created now and stays unused** (spec D-11), so adding keys later needs no schema
  change to a table others already read. (Claude)

## Open questions
None.

## Schema (`jp_auth` in database `jotunheim`)

| Table | Key | Columns |
|---|---|---|
| `accounts` | `id` | `name`, `name_key` unique, `password` (D-4), `is_admin`, `can_create_projects`, `created_at`, `disabled_at`, `password_reset_notice`, `failed_signins`, `wait_until` |
| `refresh_tokens` | `hash` (SHA-256) | `account_id`, `family`, `created_at`, `last_used_at`, `family_expires_at`, `replaced_at`, `revoked_at`; index on `family` |
| `invites` | `id` | `hash` unique, `created_by`, `created_at`, `expires_at`, `used_by`, `used_at`, `revoked_at` |
| `projects` | `id` | `name`, `created_by`, `created_at` |
| `project_members` | `project_id, account_id` | `role` (owner, editor, tester, viewer) |
| `api_keys` | `id` | `hash` unique, `project_id`, `world_id`, `created_by`, `created_at`, `revoked_at` |
| `audit` | `id` | `at`, `actor`, `action`, `subject`, `detail json` (never a secret or a hash) |

Accounts are never deleted (disable instead), so audit rows and libraries keep their owner. *(Changed by the user,
2026-12-26: an admin adds, renames and deletes accounts. `AccountsMixin.delete_account` says what goes with one.)*

## Steps
### [x] S-1: Schema and migrations
- Files: `bifrost/auth/store/db.py`, `bifrost/auth/store/migrations/`, `pyproject.toml` (the extra, package
  data), `tests/pgtest.py` (scratch Postgres, `BIFROST_PG_LIVE=1`)
- Interfaces: `open_engine(url)`, `migrate(engine)`, `SchemaTooNew`, `StoreUnavailable`
- Check: from empty; twice; four at once; a newer version refused; the migrations match the tables in code
- Needs: nothing
- Done 2026-12-02: `BIFROST_PG_LIVE=1 pytest tests/test_store_schema.py` → 4 passed (from empty, twice and four at once, tables match the code, newer refused, down said quickly).

### [x] S-2: Accounts, invitations and sign-in
- Files: `bifrost/auth/store/passwords.py`, `bifrost/auth/store/accounts.py`
- Interfaces: `AccountStore(engine)`: `create_admin(name, password)`, `create_invite(by) -> (Invite, code)`,
  `revoke_invite(by, id)`, `create_account(code, name, password)`, `sign_in(name, password) -> Session`,
  `account(id)`, `accounts(by)`, `update_account(by, id, *, disabled, can_create_projects, new_password)`,
  `change_password(id, old, new, keep=refresh token)`. Errors: `BadCredentials`, `Disabled`,
  `TooManyAttempts(retry_after)`, `NameTaken`, `InviteInvalid`, `Forbidden`, `NotFound`
- Values: passwords 10–256 characters; invite and refresh tokens 256 random bits, URL-safe; invites 7 days,
  single use; waits from the 5th failure, 1 s doubling to 60 s, reset by a success; at most 2 scrypt checks
  at once per process; an admin's reset sets `password_reset_notice`, which the next sign-in returns and clears
- Check: a hash made by npc_maker's `hash_password` verifies; each error case; the 6th wrong attempt waits;
  an unknown name, a wrong password and a disabled account's wrong password take the same time within 20 %;
  two creations of one name at once give one account; no password, code or token in any table or audit row
- Needs: S-1
- Done 2026-12-02: `tests/test_store_accounts.py` passes, including an npc_maker hash, the waits from the 5th failure, the three refusals within 20 % of each other, one name made six times at once, and no secret in any table.

### [x] S-3: Sessions
- Files: `bifrost/auth/store/sessions.py`
- Interfaces: `refresh(token) -> Session` (account, new token, family), `sign_out(token, all=False)`
- Values: 30 days idle, 90 days per family; D-6's 30 s grace; disabling an account or changing its
  password ends its sessions (a change keeps the caller's own)
- Check: rotation; reuse after 30 s ends the family; within 30 s both work; 20 refreshes of one token at once →
  all within the grace succeed and the family survives; idle and maximum limits by moving the database's
  clock (`set local` in tests, never the server's); sign-out, sign-out all; refresh after disable refused
- Needs: S-2
- Done 2026-12-02: `tests/test_store_sessions.py` passes: rotation, the grace, 20 refreshes of one token at once, idle and maximum limits, sign-out and sign-out everywhere.

### [x] S-4: Projects and members
- Files: `bifrost/auth/store/projects.py`
- Interfaces: `create_project(by, name)`, `project_role(account_id, project_id)`,
  `set_member(by, project_id, account_id, role)`, `remove_member(by, project_id, account_id)`,
  `members(by, project_id)`, `audit(by, limit)`
- Values: only `can_create_projects` creates; only `owner` manages members; the last owner can't be removed
  or demoted; admin opens no project (spec D-4). Since
  2026-12-20 `create_admin` gives the account `can_create_projects`, so a new install's first admin can play
- Check: each rule, including an admin refused; an audit row for every change in S-2 to S-4
- Needs: S-2
- Done 2026-12-02: `tests/test_store_projects.py` passes: each rule, two last owners leaving at once, an audit row for every kind of change.

### [x] S-5: Import, and the package as installed
- Files: `bifrost/auth/store/importing.py`: `import_account(id, name, salt, hash, is_admin, created_at)`
- Values: keeps id and hash; `role: admin` → `is_admin`; an id or name already there with other content is
  refused; the same content twice is nothing to do
- Check: installed from a clean copy in `python:3.12-slim` with `[store]`, migrations run against a scratch
  Postgres and an imported npc_maker-style account signs in; the whole suite with `BIFROST_PG_LIVE=1`
- Needs: S-3, S-4
- Done 2026-12-02: installed from a clean copy in `python:3.12-slim` with `[store]`: its own migrations ran against a scratch Postgres, an npc_maker-style account was imported, signed in with its old password and refreshed. `BIFROST_PG_LIVE=1 pytest` → 101 passed. 18 deliberate breakages: 14 caught at first, 3 more now have tests, the 4th is D-13.

## Likely failures
1. The migrations aren't in the installed package → S-5 runs them from the installed copy only
2. Two tabs refresh at once → D-6's grace → S-3's 20-at-once check
3. The service's clock and the database's differ → D-5; S-3 moves the database's clock only
4. scrypt under load: 64 MB each → at most 2 at once per process → S-2
5. An account name typed with another case or composed form → D-7 → S-2

## Not doing
The `/api/v1/auth` routes and token minting (S-3 of the spec, in npc_maker) · npc_maker's own sign-in and the
importer command (spec S-4) · API keys beyond their table · per-address limits (each UI's job) · email and
password recovery · deleting accounts

## Decided while building

- **D-12: Tests move time by ageing rows** (`last_used_at`, `replaced_at`, `family_expires_at`, `wait_until`), not by
  `set local`: Postgres has no setting that moves `now()`. The store still reads only the database's clock (D-5). (Claude)
- **D-13: The row lock in `refresh` has no test of its own.** Without it, two refreshes at once each still give a
  correct answer; it only puts them in order. Kept as a second layer. (Claude)
- **D-14: Someone outside a project gets `NotFound` for it; a member who isn't owner gets `Forbidden`.** Same rule
  as narrative_engine's: ids can't be probed. (Claude)
- **D-15: Added `projects_of(account_id)`,** which S-3's token route needs to offer a choice of project. (Claude)
- **D-16: An admin can't disable their own account,** so the last admin can't lock everyone out by mistake. (Claude)
- **D-17: Failed sign-ins are in the audit log** (the account, never the password tried). (Claude)
- **D-18: An unknown name also writes a `sign-in-failed` audit row** (with no subject). A wrong password writes one,
  and the extra write was measurable (~4 ms of ~20 ms), enough to tell names that exist; the timing test caught it
  in 1 run of 7. Since then: 15 of 15. (Claude)

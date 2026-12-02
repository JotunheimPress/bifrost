# bifrost, part 4: renaming and deleting a project

Status: approved 2026-12-02

A project's owner can rename it and delete it. npc_maker's project picker (npc_maker `N2_PLAN.md`, where
projects become jp-auth's) offers both, as N1's did, and Mythwarden will too. The shared auth spec's
contract (jp-parent `docs/spec-shared-auth.md`) gains two routes; nothing else in it changes.

## Today
- bifrost `f47c4d3`: `ProjectsMixin` (`bifrost/auth/store/projects.py`) creates projects, lists an
  account's projects with roles, and manages members; `_owner()` checks the caller owns the project and
  holds its row. Routes in `bifrost/auth/server/routes.py:220-250`; `openapi/v1.json` is committed with a
  drift test.
- Schema `0001_jp_auth.py`: `project_members` and `api_keys` reference `projects` `on delete cascade`;
  `audit` keeps the project id as text, so it outlives the project.
- No route renames or deletes a project.

Not touched: tokens, sessions, accounts, the schema (no migration), anything running.

## Decisions
- **D-1: `PATCH /projects/{id}` renames, `DELETE /projects/{id}` deletes; both owner only** (the user, on
  npc_maker N2's plan, 2026-12-02). A member who isn't an owner gets 403 `forbidden`; anyone else, or a
  project that isn't there, 404 `not-found`, as for members. (Claude)
- **D-2: A name follows `create_project`'s rule** (`clean_name(name, 100)`), and a rename to the same
  name is a 200 that changes nothing and isn't audited. (Claude)
- **D-3: Deleting is the project row; its members and keys go by the cascade.** The answer is 204. The
  audit gets `project-deleted` with the name it had, and stays. (Claude)
- **D-4: Tokens already issued for a deleted project stay valid until they expire** (15 minutes): a
  token is never looked up. Each service that keeps data by project must refuse a deleted project's
  writes itself; npc_maker keeps a tombstone (its D-9). A new `POST /token` for it gets no role (part 3's
  D-5). Costs at most 15 minutes in which a service without a tombstone accepts writes. (Claude)

## Open questions
None.

## Steps
### [x] S-1: The store renames and deletes projects
- Files: `bifrost/auth/store/projects.py`, `tests/test_store_projects.py`
- Interfaces: `rename_project(by, project_id, name) -> Project`, `delete_project(by, project_id) -> None`,
  both through `_owner()`
- Check: `BIFROST_PG_LIVE=1 .venv/bin/python -m pytest -q tests/test_store_projects.py`: owner renames and
  deletes; editor → `Forbidden`; stranger and unknown id → `NotFound`; after a delete the members are gone,
  `projects_of` no longer lists it and `project_role` is None; the audit keeps both entries
- Needs: nothing
- Done 2026-12-02: `BIFROST_PG_LIVE=1 .venv/bin/python -m pytest -q tests/test_store_projects.py` → 5 passed

### [x] S-2: The routes, the contract and the OpenAPI file
- Files: `bifrost/auth/server/routes.py`, `openapi/v1.json`, `tests/test_server.py`, `README.md`
- Interfaces: `PATCH /api/v1/auth/projects/{project_id}` `{name}` → `{project}`;
  `DELETE /api/v1/auth/projects/{project_id}` → 204
- Check: `.venv/bin/python -m pytest -q` (drift test passes with the regenerated file) and
  `BIFROST_PG_LIVE=1 .venv/bin/python -m pytest -q tests/test_server.py`: each route as owner, editor,
  stranger and unknown id; a blank name → 400 `invalid-request`
- Needs: S-1
- Done 2026-12-02: `.venv/bin/python -m pytest -q` → 89 passed, 52 skipped; `BIFROST_PG_LIVE=1` → 140 passed,
  1 skipped (the image build, `BIFROST_IMAGE=1`, skipped before too). `openapi/v1.json` regenerated with
  `python -m bifrost.auth.server openapi`. The README lists no routes, so it didn't change.

## Likely failures
1. Two owners: one deletes while the other renames → `_owner()` holds the row; the rename then gets 404 → S-1
2. A deleted project's token is used at once at npc_maker → npc_maker's tombstone refuses it (npc_maker N2 S-4)

## Not doing
Restoring a deleted project · moving a project between accounts · deleting other services' data (each
service does its own) · a migration.

## Decided while building
- **D-5: The `project-deleted` audit entry also lists the member account ids and the unrevoked API key ids
  that went with it**, and the route's summary names the keys (review). Otherwise the log can't say which
  keys stopped working. Costs a larger audit row.
- **D-6: Ownership is checked before the name** in a rename, so a stranger gets 404 and an editor 403
  whatever they sent, as for members (review). Costs nothing.

"""jp-auth's command line (plan D-10).

    python -m bifrost.auth.server [serve]            # :8080 (JP_AUTH_PORT), all interfaces (JP_AUTH_BIND)
    python -m bifrost.auth.server create-admin NAME  # the password from stdin, or asked for twice, hidden
    python -m bifrost.auth.server reset-password NAME
    python -m bifrost.auth.server openapi            # the contract, as openapi/v1.json holds it

Settings: JP_AUTH_SETTINGS (the database's settings file), JP_AUTH_DATA (the signing key's folder's parent).
A password is never an argument, so it can't land in shell history or a process list.
"""
from __future__ import annotations

import getpass
import json
import logging
import os
import sys

USAGE = __doc__.split("\n\n")[1]


def openapi() -> str:
    from .app import build
    return json.dumps(build(None, None).openapi(), indent=2, sort_keys=True) + "\n"


def _password() -> str:
    if not sys.stdin.isatty():
        return sys.stdin.readline().rstrip("\r\n")
    first = getpass.getpass("New password: ")
    if getpass.getpass("Again: ") != first:
        raise SystemExit("the two passwords differ: nothing changed")
    return first


def _store():
    from .backend import Backend, Unavailable
    from .settings import read, settings_file
    try:
        return Backend(read(settings_file())).store()
    except Unavailable as exc:
        raise SystemExit(str(exc)) from None


def main(argv: list[str]) -> int:
    from ..store import StoreError, StoreUnavailable
    from .backend import DOWN
    from .settings import SettingsError
    cmd, args = (argv[0], argv[1:]) if argv else ("serve", [])
    try:
        if cmd == "serve" and not args:
            import uvicorn

            from .app import create_app
            logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
            app = create_app()
            uvicorn.run(app, host=os.environ.get("JP_AUTH_BIND", "0.0.0.0"),
                        port=int(os.environ.get("JP_AUTH_PORT", "8080")), access_log=False, log_config=None)
            return 0
        if cmd == "openapi" and not args:
            sys.stdout.write(openapi())
            return 0
        if cmd in ("create-admin", "reset-password") and len(args) == 1:
            password = _password()
            store = _store()
            if cmd == "create-admin":
                acct = store.create_admin(args[0], password)
                print(f"admin {acct.name} created ({acct.id})")
            else:
                acct = store.reset_password(args[0], password)
                print(f"password of {acct.name} reset; they are told at their next sign-in")
            return 0
    except SettingsError as exc:
        print(f"jp-auth: {exc}", file=sys.stderr)
        return 2
    except StoreError as exc:
        print(f"jp-auth: {exc.detail}", file=sys.stderr)
        return 1
    except StoreUnavailable:
        print(f"jp-auth: {DOWN}", file=sys.stderr)
        return 1
    print(USAGE, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

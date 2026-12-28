"""python -m bifrost.hub check FILE...
python -m bifrost.hub index DIR [--name NAME] [--public] [--check]

`check` says whether each file is a good item. `index` writes DIR/index.json from the items in DIR; with --check it
writes nothing and fails if the one there is out of date. --public says so in the index."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .item import MAX_ITEM, HubError, read
from .sources import INDEX, make_index


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="bifrost.hub", description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("file", nargs="+", type=Path)
    i = sub.add_parser("index")
    i.add_argument("dir", type=Path)
    i.add_argument("--name", help="the hub's name (default: the one its index has)")
    i.add_argument("--public", action="store_true")
    i.add_argument("--check", action="store_true")
    a = p.parse_args(argv)
    return check(a.file) if a.cmd == "check" else index(a)


def check(files: list[Path]) -> int:
    bad = 0
    for path in files:
        try:
            with open(path, "rb") as f:
                m = read(f.read(MAX_ITEM + 1)).manifest
            print(f"{path}: {m.kind} {m.id} version {m.version}, {m.basis}{f', {m.licence!r}' if m.licence else ''}")
        except (HubError, OSError) as exc:
            bad += 1
            print(f"{path}: refused: {exc}", file=sys.stderr)
    return 1 if bad else 0


def index(a: argparse.Namespace) -> int:
    to = a.dir / INDEX
    try:
        old = to.read_text("utf-8") if to.exists() else ""
        name = a.name
        if not name:
            try:
                name = json.loads(old)["name"]
            except (ValueError, KeyError, TypeError):
                raise HubError("bad-source", "it has no index with a name yet: give --name") from None
        made = make_index(a.dir, name, a.public)
        new = json.dumps(made, ensure_ascii=False, indent=2) + "\n"
        if a.check:
            if new != old:
                raise HubError("bad-source", f"{to} is out of date: run `python -m bifrost.hub index`")
        elif new != old:
            tmp = to.with_name(f".{INDEX}.tmp")
            tmp.write_text(new, "utf-8")
            os.replace(tmp, to)
    except (HubError, OSError, UnicodeDecodeError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    print(f"{to}: {len(made['items'])} item files" + (", up to date" if new == old else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

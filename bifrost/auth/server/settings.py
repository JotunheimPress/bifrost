"""The service's database settings: one mounted file, parsed, never sourced (plan D-2, spec D-6).

The file is what `stack db add jp_auth --in jotunheim` writes: `KEY=value` lines. Only `DATABASE_URL`
(required) and `PGSCHEMA` are read. The values never go into the environment.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

DEFAULT_FILE = "/run/jp-auth/jp_auth.env"
_LINE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")


class SettingsError(Exception):
    """The service can't start: the message names the file and what is wrong."""


@dataclass(frozen=True)
class Settings:
    database_url: str = field(repr=False)            # holds the password
    schema: Optional[str] = None


def settings_file() -> Path:
    return Path(os.environ.get("JP_AUTH_SETTINGS") or DEFAULT_FILE)


def _value(raw: str) -> str:
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        return raw[1:-1]
    return raw


def read(path: Path | str) -> Settings:
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise SettingsError(f"{path} is missing: it holds the account database's settings "
                            "(stack db add jp_auth --in jotunheim writes it)") from None
    except OSError as exc:
        raise SettingsError(f"{path} can't be read: {exc.strerror}") from None
    found: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = _LINE.match(line)
        if m:
            found[m[1]] = _value(m[2])
    url = found.get("DATABASE_URL", "")
    if not url:
        raise SettingsError(f"{path} has no DATABASE_URL")
    if not url.startswith(("postgresql://", "postgres://", "postgresql+psycopg://")):
        raise SettingsError(f"{path}: DATABASE_URL is not a PostgreSQL address")
    try:
        from sqlalchemy.engine import make_url
        make_url(url).port
    except Exception:
        raise SettingsError(f"{path}: DATABASE_URL can't be read as an address") from None
    schema = found.get("PGSCHEMA") or None
    if schema is not None and not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", schema):
        raise SettingsError(f"{path}: PGSCHEMA is not a plain schema name")
    return Settings(url, schema)

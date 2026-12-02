"""A scratch Postgres in podman for the live tests, started once: BIFROST_PG_LIVE=1. Nothing outside it is touched."""
from __future__ import annotations

import atexit
import os
import socket
import subprocess
import time
import uuid

import pytest

IMAGE = "docker.io/pgvector/pgvector@sha256:38681dc6eaf55308e2a4c6de392d131652dcfac70e1263e35cd9b5ea3fe39782"
LIVE = os.environ.get("BIFROST_PG_LIVE") == "1"
live = pytest.mark.skipif(not LIVE, reason="BIFROST_PG_LIVE=1 to run")
_name = f"bifrost-pgtest-{uuid.uuid4().hex[:8]}"
_port: list = []


def podman(*a, check=True):
    return subprocess.run(["podman", *a], check=check, capture_output=True, text=True).stdout.strip()


def _ready():
    for _ in range(120):
        if subprocess.run(["podman", "exec", _name, "pg_isready", "-qh", "127.0.0.1", "-U", "postgres"],
                          capture_output=True).returncode == 0:
            return
        time.sleep(0.5)
    raise RuntimeError("scratch Postgres did not start")


def url() -> str:
    if not _port:
        with socket.socket() as s:                       # fixed, so it survives a restart
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        atexit.register(lambda: podman("rm", "-fv", "-t", "5", _name, check=False))
        podman("run", "-d", "--name", _name, "-p", f"127.0.0.1:{port}:5432", "-e", "POSTGRES_PASSWORD=t", IMAGE)
        _port.append(port)
        _ready()
    return f"postgresql://postgres:t@127.0.0.1:{_port[0]}/postgres"


def stop():
    podman("stop", "-t", "20", _name)


def start():
    for _ in range(40):                                  # podman's port forwarder outlives the container a moment
        r = subprocess.run(["podman", "start", _name], capture_output=True, text=True)
        if r.returncode == 0 or "Address already in use" not in r.stderr:
            break
        time.sleep(0.25)
    if r.returncode:
        raise RuntimeError(r.stderr)
    _ready()


class Scratch:
    """A schema of its own, migrated unless asked not to."""

    def __init__(self, migrated=True):
        import sqlalchemy as sa

        from bifrost.auth.store import db
        self.schema = "t_" + uuid.uuid4().hex[:12]
        root = db.open_engine(url())
        with root.begin() as c:
            c.execute(sa.text(f"create schema {self.schema}"))
        root.dispose()
        self.engine = db.open_engine(url(), self.schema)
        if migrated:
            db.migrate(self.engine)

    def sql(self, text, **params):
        import sqlalchemy as sa
        with self.engine.begin() as c:
            r = c.execute(sa.text(text), params)
            return r.all() if r.returns_rows else r.rowcount

    def close(self):
        self.engine.dispose()

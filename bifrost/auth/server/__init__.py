"""The auth service, `jp-auth` (docs/plan-auth-server.md). Needs `bifrost[server]`.

    python -m bifrost.auth.server              # serve on :8080
    python -m bifrost.auth.server create-admin NAME
"""
from .app import build, create_app
from .settings import Settings, SettingsError, read

__all__ = ["create_app", "build", "read", "Settings", "SettingsError"]

"""Small shared helpers."""

from __future__ import annotations

import os

# Programs under test get only what they need to start. Tokens, cloud keys and proxies stay behind.
_KEEP = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "VIRTUAL_ENV",
)


def safe_env(extra: tuple[str, ...] = ()) -> dict[str, str]:
    return {name: os.environ[name] for name in (*_KEEP, *extra) if name in os.environ}

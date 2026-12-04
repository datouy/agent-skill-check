from __future__ import annotations

import os
from pathlib import Path

FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_SYSTEM_LINK_ALIASES = frozenset(
    {Path("/etc"), Path("/tmp"), Path("/var")}
)


def is_link_like(path: str | Path) -> bool:
    """Reject symlinks, junctions, and other Windows reparse points."""
    candidate = Path(path)
    if candidate.is_symlink():
        return True
    is_junction = getattr(candidate, "is_junction", None)
    if is_junction is not None and is_junction():
        return True
    if os.name != "nt":
        return False
    try:
        attributes = getattr(candidate.lstat(), "st_file_attributes", 0)
    except OSError:
        return False
    return bool(attributes & FILE_ATTRIBUTE_REPARSE_POINT)


def find_link_component(path: str | Path) -> Path | None:
    """Return the first link-like path component, including nonexistent leaves."""
    try:
        raw = Path(path).expanduser()
        candidate = raw if raw.is_absolute() else Path.cwd() / raw
    except (OSError, RuntimeError):
        return None
    for current in (candidate, *candidate.parents):
        if current in _SYSTEM_LINK_ALIASES:
            continue
        if is_link_like(current):
            return current
    return None

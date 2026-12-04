from __future__ import annotations

import os
import subprocess
from pathlib import Path

from .fs import is_link_like

MAX_CHANGED_OUTPUT = 2 * 1024 * 1024


def _git_environment() -> dict[str, str]:
    environment = {
        key: value for key, value in os.environ.items() if not key.startswith("GIT_")
    }
    # A scanned repository must not be able to inject Git environment options.
    environment["GIT_OPTIONAL_LOCKS"] = "0"
    environment["GIT_TERMINAL_PROMPT"] = "0"
    return environment


def _git_paths(root: Path, args: list[str], allow_failure: bool = False) -> list[str]:
    result = subprocess.run(
        [
            "git", "--no-pager", "-c", "core.fsmonitor=false",
            "-C", str(root), *args,
        ],
        capture_output=True,
        timeout=15,
        env=_git_environment(),
    )
    if result.returncode != 0:
        if allow_failure:
            return []
        output = result.stderr or result.stdout
        message = output.decode("utf-8", errors="replace").strip()
        raise ValueError(message or "git command failed")
    if len(result.stdout) > MAX_CHANGED_OUTPUT:
        raise ValueError("git change list exceeds the output limit")
    return [os.fsdecode(item) for item in result.stdout.split(b"\0") if item]


def changed_paths(root: str | Path) -> list[Path]:
    requested = Path(root).expanduser()
    if is_link_like(requested):
        raise ValueError(f"changed scan root is a symlink or junction: {requested}")
    root = requested.resolve()
    if not root.is_dir():
        raise ValueError(f"changed scan requires a directory: {root}")
    try:
        _git_paths(root, ["rev-parse", "--show-toplevel"])
        has_head = bool(
            _git_paths(root, ["rev-parse", "--verify", "HEAD"], allow_failure=True)
        )
        if has_head:
            tracked = _git_paths(
                root,
                [
                    "diff", "--name-only", "-z", "--relative",
                    "--no-ext-diff", "--diff-filter=ACMRTUXB", "HEAD", "--", ".",
                ],
            )
        else:
            tracked = _git_paths(
                root,
                [
                    "diff", "--cached", "--name-only", "-z", "--relative",
                    "--no-ext-diff", "--", ".",
                ],
            )
        untracked = _git_paths(
            root,
            ["ls-files", "--others", "--exclude-standard", "-z", "--", "."],
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(f"cannot determine changed files: {exc}") from exc

    selected = []
    seen = set()
    for relative in (*tracked, *untracked):
        if relative in seen:
            continue
        seen.add(relative)
        relative_path = Path(relative)
        if relative_path.is_absolute() or any(
            part in {"", ".."} for part in relative_path.parts
        ):
            raise ValueError(f"changed path escapes the repository: {relative}")
        candidate = root.joinpath(*relative_path.parts)
        current = root
        for part in relative_path.parts[:-1]:
            current = current / part
            if is_link_like(current):
                raise ValueError(
                    f"changed path contains a symlink or junction: {relative}"
                )
        try:
            resolved = candidate.resolve()
            resolved.relative_to(root)
        except (OSError, ValueError) as exc:
            raise ValueError(
                f"changed path escapes the repository: {relative}"
            ) from exc
        if is_link_like(candidate) or not resolved.is_file():
            raise ValueError(
                f"changed path cannot be scanned safely as a regular file: {relative}"
            )
        selected.append(resolved)
    return selected

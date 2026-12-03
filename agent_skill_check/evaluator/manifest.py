from __future__ import annotations

import json
import re
from pathlib import Path

MANIFEST_NAME = "skill.tests.json"
MAX_MANIFEST_BYTES = 1_000_000
MAX_TESTS = 100
MAX_COMMAND_CHARS = 20_000
MAX_NAME_CHARS = 200
MAX_CONTAINS_ITEMS = 32
MAX_CONTAINS_CHARS = 4_096
MAX_REGEX_CHARS = 512
TOP_LEVEL_KEYS = {"name", "description", "tests"}
TEST_KEYS = {"name", "type", "command", "expect"}
EXPECT_KEYS = {"exit", "stdout_contains", "stdout_regex", "stderr_empty"}


def _is_link_like(path):
    is_junction = getattr(path, "is_junction", None)
    return path.is_symlink() or bool(is_junction and is_junction())


def load_manifest(skill_dir):
    p = Path(skill_dir) / MANIFEST_NAME
    if not p.exists():
        if _is_link_like(p):
            raise ValueError(f"{p} must not be a dangling symbolic link or junction")
        return None
    if _is_link_like(p):
        raise ValueError(f"{p} must not be a symbolic link or junction")
    try:
        if p.stat().st_size > MAX_MANIFEST_BYTES:
            raise ValueError(f"{p} exceeds {MAX_MANIFEST_BYTES} bytes")
        data = json.loads(p.read_text(encoding="utf-8"))
    except OSError as e:
        raise ValueError(f"cannot read {p}: {e}") from e
    except json.JSONDecodeError as e:
        raise ValueError(f"{p} is not valid JSON: {e}") from e
    if not isinstance(data, dict):
        raise ValueError(f"{p} must contain a JSON object")
    unknown = sorted(set(data) - TOP_LEVEL_KEYS)
    if unknown:
        raise ValueError(f"{p}: unknown top-level key(s): {', '.join(unknown)}")
    tests = data.get("tests", [])
    if not isinstance(tests, list):
        raise ValueError(f"{p}: 'tests' must be a list")
    if len(tests) > MAX_TESTS:
        raise ValueError(f"{p} defines more than {MAX_TESTS} tests")
    seen_names = set()
    for index, test in enumerate(tests, start=1):
        if not isinstance(test, dict):
            raise ValueError(f"{p}: test {index} must be an object")
        unknown = sorted(set(test) - TEST_KEYS)
        if unknown:
            raise ValueError(
                f"{p}: test {index} has unknown key(s): {', '.join(unknown)}"
            )
        name = test.get("name", f"test-{index}")
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"{p}: test {index} name must be a non-empty string")
        if len(name) > MAX_NAME_CHARS:
            raise ValueError(f"{p}: test {index} name exceeds {MAX_NAME_CHARS} characters")
        if name in seen_names:
            raise ValueError(f"{p}: duplicate test name {name!r}")
        seen_names.add(name)
        if test.get("type") != "script":
            continue
        command = test.get("command")
        if not isinstance(command, str) or not command.strip():
            raise ValueError(f"{p}: test {index} must define a non-empty command")
        if len(command) > MAX_COMMAND_CHARS:
            raise ValueError(f"{p}: test {index} command exceeds {MAX_COMMAND_CHARS} characters")
        expect = test.get("expect", {})
        if not isinstance(expect, dict):
            raise ValueError(f"{p}: test {index} expect must be an object")
        unknown = sorted(set(expect) - EXPECT_KEYS)
        if unknown:
            raise ValueError(
                f"{p}: test {index} expect has unknown key(s): {', '.join(unknown)}"
            )
        if "exit" in expect and (
            isinstance(expect["exit"], bool) or not isinstance(expect["exit"], int)
        ):
            raise ValueError(f"{p}: test {index} expect.exit must be an integer")
        contains = expect.get("stdout_contains", [])
        if not isinstance(contains, list) or not all(
            isinstance(item, str) for item in contains
        ):
            raise ValueError(
                f"{p}: test {index} expect.stdout_contains must be an array of strings"
            )
        if len(contains) > MAX_CONTAINS_ITEMS:
            raise ValueError(
                f"{p}: test {index} defines more than "
                f"{MAX_CONTAINS_ITEMS} stdout_contains entries"
            )
        if any(len(item) > MAX_CONTAINS_CHARS for item in contains):
            raise ValueError(
                f"{p}: test {index} stdout_contains entry exceeds "
                f"{MAX_CONTAINS_CHARS} characters"
            )
        pattern = expect.get("stdout_regex")
        if pattern is not None:
            if not isinstance(pattern, str) or not pattern:
                raise ValueError(
                    f"{p}: test {index} expect.stdout_regex must be a non-empty string"
                )
            if len(pattern) > MAX_REGEX_CHARS:
                raise ValueError(
                    f"{p}: test {index} stdout_regex exceeds "
                    f"{MAX_REGEX_CHARS} characters"
                )
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(
                    f"{p}: test {index} expect.stdout_regex is invalid: {exc}"
                ) from exc
        if "stderr_empty" in expect and not isinstance(expect["stderr_empty"], bool):
            raise ValueError(
                f"{p}: test {index} expect.stderr_empty must be true or false"
            )
    return data

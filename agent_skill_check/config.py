from __future__ import annotations

import tomllib
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from .evaluator.runner import DEFAULT_DOCKER_IMAGE, SANDBOX_MODES
from .scanner.finding import Severity

CONFIG_NAME = "agent-skill-check.toml"
SEVERITIES = tuple(item.value for item in Severity)
MAX_CONFIG_BYTES = 256 * 1024


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Policy:
    pass_score: float = 70.0
    fail_on: str = "HIGH"
    require_structure: bool = True
    require_tests: bool = True
    max_files: int = 500
    max_file_size: int = 1_000_000
    ignore: tuple[str, ...] = ()
    sandbox: str = "docker"
    timeout_seconds: int = 15
    docker_image: str = DEFAULT_DOCKER_IMAGE

    def to_dict(self, source: str | None = None) -> dict[str, Any]:
        return {
            "source": source,
            "pass_score": self.pass_score,
            "fail_on": self.fail_on,
            "require_structure": self.require_structure,
            "require_tests": self.require_tests,
            "max_files": self.max_files,
            "max_file_size": self.max_file_size,
            "ignore": list(self.ignore),
            "sandbox": {
                "backend": self.sandbox,
                "timeout_seconds": self.timeout_seconds,
                "docker_image": self.docker_image,
            },
        }


@dataclass(frozen=True)
class LoadedPolicy:
    policy: Policy
    source: Path | None

    def with_overrides(self, **changes) -> "LoadedPolicy":
        return replace(self, policy=replace(self.policy, **changes))


def find_policy(target: str | Path, explicit: str | Path | None = None) -> Path | None:
    if explicit is not None:
        path = Path(explicit).expanduser().resolve()
        if not path.is_file():
            raise PolicyError(f"policy file not found: {path}")
        return path

    start = Path(target).expanduser()
    try:
        start = start.resolve()
    except OSError:
        start = start.absolute()
    if start.is_file():
        start = start.parent
    for directory in (start, *start.parents):
        candidate = directory / CONFIG_NAME
        if candidate.is_file():
            return candidate
    return None


def _expect_table(value: Any, name: str, allowed: set[str]) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise PolicyError(f"{name} must be a TOML table")
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise PolicyError(f"unknown key(s) in [{name}]: {', '.join(unknown)}")
    return value


def _number(table: dict[str, Any], key: str) -> float | None:
    if key not in table:
        return None
    value = table[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PolicyError(f"{key} must be a number")
    return float(value)


def _integer(table: dict[str, Any], key: str) -> int | None:
    if key not in table:
        return None
    value = table[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise PolicyError(f"{key} must be an integer")
    return value


def _boolean(table: dict[str, Any], key: str) -> bool | None:
    if key not in table:
        return None
    value = table[key]
    if not isinstance(value, bool):
        raise PolicyError(f"{key} must be true or false")
    return value


def load_policy(target: str | Path, explicit: str | Path | None = None) -> LoadedPolicy:
    source = find_policy(target, explicit)
    if source is None:
        return LoadedPolicy(Policy(), None)
    try:
        if source.stat().st_size > MAX_CONFIG_BYTES:
            raise PolicyError(f"policy file exceeds {MAX_CONFIG_BYTES} bytes: {source}")
        with source.open("rb") as handle:
            data = tomllib.load(handle)
    except PolicyError:
        raise
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise PolicyError(f"cannot load policy {source}: {exc}") from exc

    unknown_top = sorted(set(data) - {"policy", "scan", "sandbox"})
    if unknown_top:
        raise PolicyError(f"unknown TOML section(s): {', '.join(unknown_top)}")
    policy_table = _expect_table(data.get("policy"), "policy", {
        "pass_score", "fail_on", "require_structure", "require_tests",
    })
    scan_table = _expect_table(data.get("scan"), "scan", {
        "max_files", "max_file_size", "ignore",
    })
    sandbox_table = _expect_table(data.get("sandbox"), "sandbox", {
        "backend", "timeout_seconds", "docker_image",
    })

    policy = Policy()
    pass_score = _number(policy_table, "pass_score")
    if pass_score is not None:
        if not 0 <= pass_score <= 100:
            raise PolicyError("pass_score must be between 0 and 100")
        policy = replace(policy, pass_score=pass_score)

    if "fail_on" in policy_table:
        fail_on = policy_table["fail_on"]
        if fail_on not in SEVERITIES:
            raise PolicyError(f"fail_on must be one of: {', '.join(SEVERITIES)}")
        policy = replace(policy, fail_on=fail_on)

    for key in ("require_structure", "require_tests"):
        value = _boolean(policy_table, key)
        if value is not None:
            policy = replace(policy, **{key: value})

    max_files = _integer(scan_table, "max_files")
    if max_files is not None:
        if not 1 <= max_files <= 10_000:
            raise PolicyError("max_files must be between 1 and 10000")
        policy = replace(policy, max_files=max_files)

    max_file_size = _integer(scan_table, "max_file_size")
    if max_file_size is not None:
        if not 1 <= max_file_size <= 100_000_000:
            raise PolicyError("max_file_size must be between 1 and 100000000")
        policy = replace(policy, max_file_size=max_file_size)

    if "ignore" in scan_table:
        ignore = scan_table["ignore"]
        if not isinstance(ignore, list) or not all(isinstance(x, str) and x for x in ignore):
            raise PolicyError("scan.ignore must be an array of rule-id strings")
        policy = replace(policy, ignore=tuple(sorted(set(ignore))))

    if "backend" in sandbox_table:
        backend = sandbox_table["backend"]
        if backend not in SANDBOX_MODES:
            raise PolicyError(f"sandbox.backend must be one of: {', '.join(SANDBOX_MODES)}")
        policy = replace(policy, sandbox=backend)

    timeout = _integer(sandbox_table, "timeout_seconds")
    if timeout is not None:
        if not 1 <= timeout <= 300:
            raise PolicyError("sandbox.timeout_seconds must be between 1 and 300")
        policy = replace(policy, timeout_seconds=timeout)

    if "docker_image" in sandbox_table:
        image = sandbox_table["docker_image"]
        if not isinstance(image, str) or not image.strip():
            raise PolicyError("sandbox.docker_image must be a non-empty string")
        policy = replace(policy, docker_image=image.strip())

    return LoadedPolicy(policy, source)

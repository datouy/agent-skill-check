from __future__ import annotations

import hashlib
import json
import re
import tomllib
from dataclasses import dataclass, replace
from datetime import date
from pathlib import Path, PurePosixPath
from typing import Any

from .evaluator.runner import DEFAULT_DOCKER_IMAGE, SANDBOX_MODES
from .scanner.finding import Severity

CONFIG_NAME = "agent-skill-check.toml"
SEVERITIES = tuple(item.value for item in Severity)
MAX_CONFIG_BYTES = 256 * 1024
MAX_EXCEPTIONS = 100
MAX_EXCEPTION_REASON_CHARS = 500
MAX_NETWORK_ALLOWLIST = 100
_FINGERPRINT_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class PolicyException:
    rule: str
    owner: str
    reason: str
    expires: str
    path: str | None = None
    fingerprint: str | None = None

    def to_dict(self) -> dict[str, str]:
        data = {
            "rule": self.rule,
            "owner": self.owner,
            "reason": self.reason,
            "expires": self.expires,
        }
        if self.path is not None:
            data["path"] = self.path
        if self.fingerprint is not None:
            data["fingerprint"] = self.fingerprint
        return data


@dataclass(frozen=True)
class Policy:
    pass_score: float = 70.0
    fail_on: str = "HIGH"
    require_structure: bool = True
    require_tests: bool = True
    max_files: int = 500
    max_file_size: int = 1_000_000
    ignore: tuple[str, ...] = ()
    exceptions: tuple[PolicyException, ...] = ()
    sandbox: str = "docker"
    timeout_seconds: int = 15
    docker_image: str = DEFAULT_DOCKER_IMAGE
    network_allowlist: tuple[str, ...] = ()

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
            "exceptions": [item.to_dict() for item in self.exceptions],
            "sandbox": {
                "backend": self.sandbox,
                "timeout_seconds": self.timeout_seconds,
                "docker_image": self.docker_image,
                "network_allowlist": list(self.network_allowlist),
            },
        }


@dataclass(frozen=True)
class LoadedPolicy:
    policy: Policy
    source: Path | None
    source_trust: str = "builtin"
    source_reason: str = "built-in defaults"

    def with_overrides(self, **changes) -> LoadedPolicy:
        return replace(self, policy=replace(self.policy, **changes))


def policy_digest(policy: Policy) -> str:
    data = policy.to_dict()
    data.pop("source", None)
    return hashlib.sha256(
        json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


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


def find_skill_root(target: str | Path) -> Path | None:
    """Return the nearest directory containing SKILL.md for a target."""
    path = Path(target).expanduser()
    try:
        path = path.resolve()
    except OSError:
        path = path.absolute()
    if path.is_file():
        path = path.parent
    for directory in (path, *path.parents):
        if (directory / "SKILL.md").is_file():
            return directory
    return None


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


def _find_trusted_policy(target: str | Path) -> Path | None:
    """Discover policy without allowing a Skill directory to govern itself."""
    skill_root = find_skill_root(target)
    start = Path(target).expanduser()
    try:
        start = start.resolve()
    except OSError:
        start = start.absolute()
    if start.is_file():
        start = start.parent
    search_start = skill_root.parent if skill_root is not None else start
    for directory in (search_start, *search_start.parents):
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


def load_policy(
    target: str | Path,
    explicit: str | Path | None = None,
    *,
    allow_local_policy: bool = False,
) -> LoadedPolicy:
    source = (
        find_policy(target, explicit)
        if explicit is not None or allow_local_policy
        else _find_trusted_policy(target)
    )
    if source is None:
        return LoadedPolicy(Policy(), None)
    skill_root = find_skill_root(target)
    local_policy = skill_root is not None and _is_within(source, skill_root)
    if local_policy and not allow_local_policy:
        raise PolicyError(
            f"policy inside the untrusted Skill is not authoritative: {source}; "
            "place the policy above the Skill, pass an external --config, or use "
            "--allow-local-policy only for trusted local development"
        )
    source_trust = "local-development" if local_policy else "external"
    source_reason = (
        "explicit or workspace policy outside the Skill"
        if not local_policy
        else "explicit local-development override"
    )
    try:
        if source.stat().st_size > MAX_CONFIG_BYTES:
            raise PolicyError(f"policy file exceeds {MAX_CONFIG_BYTES} bytes: {source}")
        with source.open("rb") as handle:
            data = tomllib.load(handle)
    except PolicyError:
        raise
    except (OSError, RecursionError, tomllib.TOMLDecodeError) as exc:
        raise PolicyError(f"cannot load policy {source}: {exc}") from exc

    unknown_top = sorted(set(data) - {"policy", "scan", "sandbox"})
    if unknown_top:
        raise PolicyError(f"unknown TOML section(s): {', '.join(unknown_top)}")
    policy_table = _expect_table(data.get("policy"), "policy", {
        "pass_score", "fail_on", "require_structure", "require_tests",
    })
    scan_table = _expect_table(data.get("scan"), "scan", {
        "max_files", "max_file_size", "ignore", "exceptions",
    })
    sandbox_table = _expect_table(data.get("sandbox"), "sandbox", {
        "backend", "timeout_seconds", "docker_image", "network_allowlist",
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

    require_structure = _boolean(policy_table, "require_structure")
    if require_structure is not None:
        policy = replace(policy, require_structure=require_structure)
    require_tests = _boolean(policy_table, "require_tests")
    if require_tests is not None:
        policy = replace(policy, require_tests=require_tests)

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

    if "exceptions" in scan_table:
        entries = scan_table["exceptions"]
        if not isinstance(entries, list):
            raise PolicyError("scan.exceptions must be an array of tables")
        if len(entries) > MAX_EXCEPTIONS:
            raise PolicyError(
                f"scan.exceptions must contain no more than {MAX_EXCEPTIONS} entries"
            )
        parsed: list[PolicyException] = []
        seen: set[tuple[str, str | None, str | None, str, str, str]] = set()
        allowed = {"rule", "owner", "reason", "expires", "path", "fingerprint"}
        for index, entry in enumerate(entries, start=1):
            if not isinstance(entry, dict):
                raise PolicyError(f"scan.exceptions[{index}] must be a table")
            unknown = sorted(set(entry) - allowed)
            if unknown:
                raise PolicyError(
                    f"unknown key(s) in scan.exceptions[{index}]: {', '.join(unknown)}"
                )
            for key in ("rule", "owner", "reason", "expires"):
                value = entry.get(key)
                if not isinstance(value, str) or not value.strip():
                    raise PolicyError(
                        f"scan.exceptions[{index}].{key} must be a non-empty string"
                    )
            reason = entry["reason"].strip()
            if len(reason) > MAX_EXCEPTION_REASON_CHARS:
                raise PolicyError(
                    f"scan.exceptions[{index}].reason exceeds "
                    f"{MAX_EXCEPTION_REASON_CHARS} characters"
                )
            try:
                expires = date.fromisoformat(entry["expires"].strip()).isoformat()
            except ValueError as exc:
                raise PolicyError(
                    f"scan.exceptions[{index}].expires must be an ISO date"
                ) from exc

            path = entry.get("path")
            if path is not None:
                if not isinstance(path, str) or not path.strip():
                    raise PolicyError(
                        f"scan.exceptions[{index}].path must be a non-empty string"
                    )
                path = path.strip().replace("\\", "/")
                pure = PurePosixPath(path)
                if (
                    pure.is_absolute()
                    or ".." in pure.parts
                    or re.match(r"^[A-Za-z]:/", path)
                ):
                    raise PolicyError(
                        f"scan.exceptions[{index}].path must stay inside the skill"
                    )

            fingerprint = entry.get("fingerprint")
            if fingerprint is not None:
                if not isinstance(fingerprint, str):
                    raise PolicyError(
                        f"scan.exceptions[{index}].fingerprint must be a string"
                    )
                fingerprint = fingerprint.strip().lower()
                if not _FINGERPRINT_RE.fullmatch(fingerprint):
                    raise PolicyError(
                        f"scan.exceptions[{index}].fingerprint must use "
                        "the form sha256:<64 lowercase hex characters>"
                    )
            if path is None and fingerprint is None:
                raise PolicyError(
                    f"scan.exceptions[{index}] must scope by path or fingerprint"
                )
            item = PolicyException(
                rule=entry["rule"].strip(),
                owner=entry["owner"].strip(),
                reason=reason,
                expires=expires,
                path=path,
                fingerprint=fingerprint,
            )
            entry_key = (
                item.rule,
                item.path,
                item.fingerprint,
                item.owner,
                item.reason,
                item.expires,
            )
            if entry_key in seen:
                raise PolicyError(f"duplicate scan.exceptions entry: {item.rule}")
            seen.add(entry_key)
            parsed.append(item)
        policy = replace(policy, exceptions=tuple(parsed))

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

    if "network_allowlist" in sandbox_table:
        allowlist = sandbox_table["network_allowlist"]
        if not isinstance(allowlist, list):
            raise PolicyError("sandbox.network_allowlist must be an array of host names")
        if len(allowlist) > MAX_NETWORK_ALLOWLIST:
            raise PolicyError(
                f"sandbox.network_allowlist must contain no more than {MAX_NETWORK_ALLOWLIST} hosts"
            )
        hosts = []
        for item in allowlist:
            if not isinstance(item, str):
                raise PolicyError("sandbox.network_allowlist entries must be strings")
            host = item.strip().lower().rstrip(".")
            if not host or "://" in host or "/" in host or " " in host or ":" in host:
                raise PolicyError(
                    "sandbox.network_allowlist entries must be bare host names without schemes, ports, or paths"
                )
            hosts.append(host)
        policy = replace(policy, network_allowlist=tuple(sorted(set(hosts))))

    return LoadedPolicy(policy, source, source_trust, source_reason)

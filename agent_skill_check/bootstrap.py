from __future__ import annotations

import json
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from .evaluator.audit import DEFAULT_CAPABILITIES
from .evaluator.runner import DEFAULT_DOCKER_IMAGE
from .fs import find_link_component, is_link_like
from .jsonutil import loads_bounded_json

DEFAULT_POLICY = f"""[policy]
pass_score = 70
fail_on = "HIGH"
require_structure = true
require_tests = true

[scan]
max_files = 500
max_file_size = 1000000
ignore = []

[sandbox]
backend = "docker"
timeout_seconds = 15
docker_image = "{DEFAULT_DOCKER_IMAGE}"
network_allowlist = []
"""


def _skill_name(path: Path) -> str:
    value = re.sub(r"[^a-z0-9]+", "-", path.name.lower()).strip("-")
    return value or "my-skill"


def initialise_skill(path: str | Path) -> dict[str, Any]:
    requested = Path(path).expanduser()
    linked = find_link_component(requested)
    if linked is not None:
        raise ValueError(
            f"skill path contains a symlink or junction: {linked}"
        )
    root = requested.resolve()
    try:
        root.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ValueError(f"cannot create skill directory {root}: {exc}") from exc
    linked = find_link_component(root)
    if linked is not None:
        raise ValueError(
            f"skill path contains a symlink or junction: {linked}"
        )
    if not root.is_dir():
        raise ValueError(f"skill path is not a directory: {root}")
    policy = root / "agent-skill-check.toml"
    manifest = root / "skill.tests.json"
    created: list[str] = []
    skipped: list[str] = []

    if policy.exists() or is_link_like(policy):
        skipped.append(str(policy))
    else:
        policy.write_text(DEFAULT_POLICY, encoding="utf-8")
        created.append(str(policy))

    if manifest.exists() or is_link_like(manifest):
        skipped.append(str(manifest))
    else:
        data: dict[str, Any] = {
            "name": _skill_name(root),
            "description": "Describe the observable behavior this skill provides.",
            "capabilities": dict(DEFAULT_CAPABILITIES),
            "tests": [],
        }
        manifest.write_text(
            json.dumps(data, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        created.append(str(manifest))

    return {
        "status": "PASS",
        "root": str(root),
        "created": created,
        "skipped": skipped,
        "next": [
            "Replace the generated description and capability declarations.",
            "Add at least one script test to skill.tests.json.",
            "Run: agent-skill-check verify . --allow-exec",
        ],
    }


def _command_version(command: list[str], timeout: int = 8) -> dict[str, Any]:
    executable = command[0]
    path = shutil.which(executable)
    if path is None:
        return {"available": False, "version": None}
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"available": True, "version": None, "error": str(exc)}
    output = (result.stdout or result.stderr).strip().splitlines()
    return {
        "available": result.returncode == 0,
        "version": output[0][:300] if output else None,
        "path": path,
    }


def run_doctor(check_docker: bool = True) -> dict[str, Any]:
    python_supported = sys.version_info >= (3, 11)
    result: dict[str, Any] = {
        "status": "PASS" if python_supported else "FAIL",
        "python": {
            "version": platform.python_version(),
            "executable": sys.executable,
            "supported": python_supported,
        },
        "git": _command_version(["git", "--version"]),
        "docker": {
            "client": _command_version(["docker", "--version"]),
            "server": None,
            "runtimes": {},
            "image": {
                "reference": DEFAULT_DOCKER_IMAGE,
                "present": None,
            },
        },
        "warnings": [],
    }
    if not check_docker:
        result["docker"]["checked"] = False
        return result

    result["docker"]["checked"] = True
    server = subprocess.run(
        ["docker", "version", "--format", "{{.Server.Version}}"],
        capture_output=True,
        text=True,
        timeout=8,
    ) if result["docker"]["client"]["available"] else None
    if server is None:
        result["warnings"].append("Docker client is not installed or unavailable.")
    elif server.returncode != 0 or not server.stdout.strip():
        result["docker"]["server"] = {"available": False}
        result["warnings"].append(
            "Docker daemon is not reachable; static scan works, behavior verification will be incomplete."
        )
    else:
        version = server.stdout.strip().splitlines()[0]
        result["docker"]["server"] = {"available": True, "version": version}
        runtimes = subprocess.run(
            ["docker", "info", "--format", "{{json .Runtimes}}"],
            capture_output=True,
            text=True,
            timeout=8,
        )
        if runtimes.returncode == 0:
            try:
                parsed = loads_bounded_json(runtimes.stdout or "{}")
            except json.JSONDecodeError:
                parsed = {}
            if isinstance(parsed, dict):
                result["docker"]["runtimes"] = {
                    str(name): bool(value is not None)
                    for name, value in parsed.items()
                }
        if "runsc" not in result["docker"]["runtimes"]:
            result["warnings"].append(
                "The gVisor runsc runtime is unavailable; sandbox.backend='gvisor' cannot run."
            )
        image = subprocess.run(
            ["docker", "image", "inspect", DEFAULT_DOCKER_IMAGE],
            capture_output=True,
            text=True,
            timeout=8,
        )
        present = image.returncode == 0
        result["docker"]["image"]["present"] = present
        if not present:
            result["warnings"].append(
                "The pinned sandbox image is not present locally; the first verification may need to pull it."
            )
    if not result["git"]["available"]:
        result["warnings"].append(
            "Git is unavailable; changed-only scans cannot be used."
        )
    return result


def render_doctor_text(result: dict) -> str:
    python = result["python"]
    git = result["git"]
    docker = result["docker"]
    lines = [
        f"Doctor: {result['status']}",
        f"Python: {python['version']} ({'supported' if python['supported'] else 'unsupported'})",
        f"Git: {git.get('version') or 'unavailable'}",
    ]
    client = docker["client"]
    server = docker.get("server")
    lines.append(f"Docker client: {client.get('version') or 'unavailable'}")
    lines.append(
        "Docker server: "
        + (server.get("version") if server and server.get("available") else "unavailable")
    )
    runtimes = docker.get("runtimes") or {}
    if runtimes:
        lines.append(
            "Container runtimes: " + ", ".join(sorted(runtimes))
        )
    present = docker.get("image", {}).get("present")
    if present is not None:
        lines.append(
            "Pinned image: " + ("present" if present else "not present locally")
        )
    for warning in result.get("warnings", []):
        lines.append(f"WARNING: {warning}")
    return "\n".join(lines)

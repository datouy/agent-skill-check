from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

from ..fs import is_link_like
from . import egress_proxy
from .audit import (
    AUDIT_COLLECTOR_PORT,
    prepare_audit_collector,
    prepare_audit_runtime,
    read_audit_events,
)
from .process import _run_bounded

DEFAULT_DOCKER_IMAGE = (
    "python:3.13-slim@"
    "sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"
)
MAX_COPY_FILES = 1000
MAX_COPY_BYTES = 20 * 1024 * 1024


def _docker_available() -> bool:
    try:
        result = subprocess.run(
            ["docker", "info", "--format", "{{.OSType}}"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return result.returncode == 0 and result.stdout.strip().lower() == "linux"
    except Exception:
        return False


def _runtime_available(runtime: str | None) -> bool:
    if runtime is None:
        return True
    try:
        result = subprocess.run(
            ["docker", "info", "--format", "{{json .Runtimes}}"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return result.returncode == 0 and f'"{runtime}"' in result.stdout
    except Exception:
        return False


def _runtime_args(runtime: str | None) -> list[str]:
    return [f"--runtime={runtime}"] if runtime else []


def _remove_container(name: str) -> None:
    try:
        subprocess.run(
            ["docker", "rm", "-f", name],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except Exception:
        pass


def _remove_network(name: str) -> None:
    try:
        subprocess.run(
            ["docker", "network", "rm", name],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except Exception:
        pass


def _stop_container(name: str) -> None:
    try:
        subprocess.run(
            ["docker", "stop", "--time", "2", name],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except Exception:
        pass


def _container_running(name: str) -> bool:
    try:
        result = subprocess.run(
            ["docker", "inspect", "--format", "{{.State.Running}}", name],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return result.returncode == 0 and result.stdout.strip().lower() == "true"
    except Exception:
        return False


def _create_internal_network(name: str) -> None:
    result = subprocess.run(
        ["docker", "network", "create", "--internal", name],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    if result.returncode != 0:
        raise OSError(
            (result.stderr or result.stdout).strip()
            or "audit network creation failed"
        )


def _prepare_egress_proxy(base: Path) -> Path:
    root = Path(base)
    root.mkdir(parents=True, exist_ok=False)
    source = Path(egress_proxy.__file__).resolve()
    target = root / "egress_proxy.py"
    shutil.copy2(source, target)
    return root


def _start_egress_proxy(
    root, name, network, image, allowlist, container_user, runtime=None
):
    proxy_name = name + "-proxy"
    created = False
    try:
        result = subprocess.run(
            ["docker", "network", "create", "--internal", network],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if result.returncode != 0:
            raise OSError((result.stderr or result.stdout).strip() or "docker network create failed")
        created = True
        proxy_host = root.resolve().as_posix()
        command = [
            "docker", "run", "-d", "--rm", "--name", proxy_name,
            *_runtime_args(runtime),
            "--init", "--network", "bridge", "--log-driver", "none",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--read-only", "--user", container_user,
            "--pids-limit", "64", "--memory", "128m", "--memory-swap", "128m",
            "--cpus", "0.5", "--tmpfs", "/tmp:rw,nosuid,nodev,size=16m",
            "--mount", f"type=bind,source={proxy_host},target=/opt/agent-skill-check-egress,readonly",
            "-e", "AGENT_SKILL_CHECK_EGRESS_ALLOWLIST=" + ",".join(allowlist),
            image, "python", "/opt/agent-skill-check-egress/egress_proxy.py",
        ]
        result = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)
        if result.returncode != 0:
            raise OSError((result.stderr or result.stdout).strip() or "egress proxy failed to start")
        result = subprocess.run(
            ["docker", "network", "connect", network, proxy_name],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if result.returncode != 0:
            raise OSError((result.stderr or result.stdout).strip() or "egress proxy network attach failed")
        for _ in range(30):
            probe = subprocess.run(
                [
                    "docker", "exec", proxy_name, "python", "-c",
                    "import socket; socket.create_connection(('127.0.0.1',8080),0.2).close()",
                ],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if probe.returncode == 0:
                return proxy_name
            time.sleep(0.1)
        raise OSError("egress proxy did not become ready")
    except Exception:
        _remove_container(proxy_name)
        if created:
            _remove_network(network)
        raise


def _start_audit_collector(
    root, events_path, name, network, image, container_user, runtime=None
):
    collector_name = name + "-audit"
    try:
        script_host = Path(root).resolve().as_posix()
        events_host = Path(events_path).parent.resolve().as_posix()
        command = [
            "docker", "run", "-d", "--rm", "--name", collector_name,
            *_runtime_args(runtime),
            "--init", "--network", network, "--log-driver", "none",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--read-only", "--user", container_user,
            "--pids-limit", "64", "--memory", "128m", "--memory-swap", "128m",
            "--cpus", "0.5", "--tmpfs", "/tmp:rw,nosuid,nodev,size=16m",
            "--mount", (
                f"type=bind,source={script_host},"
                "target=/opt/agent-skill-check-audit,readonly"
            ),
            "--mount", (
                f"type=bind,source={events_host},target=/events"
            ),
            "-e", "AGENT_SKILL_CHECK_EVENTS_PATH=/events/events.jsonl",
            image, "python", "/opt/agent-skill-check-audit/audit_collector.py",
        ]
        result = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)
        if result.returncode != 0:
            raise OSError(
                (result.stderr or result.stdout).strip()
                or "audit collector failed to start"
            )
        for _ in range(30):
            probe = subprocess.run(
                [
                    "docker", "exec", collector_name, "python", "-c",
                    (
                        "import socket; "
                        f"socket.create_connection(('127.0.0.1',{AUDIT_COLLECTOR_PORT}),"
                        "0.2).close()"
                    ),
                ],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if probe.returncode == 0:
                return collector_name
            time.sleep(0.1)
        raise OSError("audit collector did not become ready")
    except Exception:
        _remove_container(collector_name)
        raise


def _container_user() -> str:
    """Use an unprivileged host-matching UID on POSIX."""
    getuid = getattr(os, "getuid", None)
    getgid = getattr(os, "getgid", None)
    if getuid is not None and getgid is not None and getuid() != 0:
        return f"{getuid()}:{getgid()}"
    return "65534:65534"


def _make_tree_readable(root) -> None:
    for current, _, files in os.walk(root):
        os.chmod(current, os.stat(current).st_mode | 0o555)
        for name in files:
            path = Path(current) / name
            os.chmod(path, path.stat().st_mode | 0o444)


def _copy_skill(skill_dir, destination) -> None:
    source = Path(skill_dir)
    if is_link_like(source):
        raise ValueError(f"skill root is a symlink or junction: {source}")
    files = 0
    total = 0
    destination.mkdir(parents=True, exist_ok=False)

    def raise_walk_error(error) -> None:
        raise error

    for current, dirs, names in os.walk(source, followlinks=False, onerror=raise_walk_error):
        current_path = Path(current)
        traversable = []
        for name in sorted(dirs):
            item = current_path / name
            if is_link_like(item):
                raise ValueError(f"skill contains a symlink or junction: {item}")
            target_dir = destination / item.relative_to(source)
            target_dir.mkdir()
            traversable.append(name)
        dirs[:] = traversable
        for name in sorted(names):
            item = current_path / name
            if is_link_like(item):
                raise ValueError(f"skill contains a symlink: {item}")
            if not item.is_file():
                raise ValueError(f"skill contains a non-regular file: {item}")
            files += 1
            total += item.stat().st_size
            if files > MAX_COPY_FILES:
                raise ValueError(f"skill contains more than {MAX_COPY_FILES} files")
            if total > MAX_COPY_BYTES:
                raise ValueError(f"skill content exceeds {MAX_COPY_BYTES} bytes")
            target = destination / item.relative_to(source)
            shutil.copy2(item, target)


def _run_in_docker(
    command, skill_dir, timeout, image, network_allowlist=(), runtime=None
):
    if not _docker_available():
        return None
    if not _runtime_available(runtime):
        return None
    with tempfile.TemporaryDirectory(prefix="agent_skill_check_docker_") as td:
        temp_root = Path(td)
        work = temp_root / "work"
        _copy_skill(skill_dir, work)
        hook_dir, events_path = prepare_audit_runtime(temp_root / "audit")
        collector_dir = prepare_audit_collector(temp_root / "audit-collector")
        host = work.resolve().as_posix()
        hook_host = hook_dir.resolve().as_posix()
        container_user = _container_user()
        if os.name == "posix" and container_user == "65534:65534":
            _make_tree_readable(temp_root)
        name = "agent-skill-check-" + uuid.uuid4().hex
        network_name = name + "-network"
        proxy_name = None
        collector_name = None
        proxy_environment = []
        try:
            if network_allowlist:
                proxy_dir = _prepare_egress_proxy(temp_root / "egress")
                if os.name == "posix" and container_user == "65534:65534":
                    _make_tree_readable(proxy_dir)
                proxy_name = _start_egress_proxy(
                    proxy_dir,
                    name,
                    network_name,
                    DEFAULT_DOCKER_IMAGE,
                    network_allowlist,
                    container_user,
                    runtime,
                )
                proxy_environment = [
                    "-e", "HTTP_PROXY=http://" + proxy_name + ":8080",
                    "-e", "HTTPS_PROXY=http://" + proxy_name + ":8080",
                    "-e", "ALL_PROXY=http://" + proxy_name + ":8080",
                    "-e", "NO_PROXY=localhost,127.0.0.1," + name + "-audit",
                ]
            else:
                _create_internal_network(network_name)
            collector_name = _start_audit_collector(
                collector_dir,
                events_path,
                name,
                network_name,
                DEFAULT_DOCKER_IMAGE,
                container_user,
                runtime,
            )
            command_args = [
                "docker", "run", "--rm", "--name", name,
                *_runtime_args(runtime),
                "--init", "--log-driver", "none", "--network", network_name,
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--read-only", "--user", container_user,
                "--pids-limit", "128", "--memory", "512m", "--memory-swap", "512m",
                "--cpus", "1", "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m",
                "--tmpfs", "/work:rw,nosuid,nodev,exec,size=128m,mode=1777",
                "--mount", f"type=bind,source={host},target=/skill,readonly",
                "--mount", (
                    f"type=bind,source={hook_host},"
                    "target=/opt/agent-skill-check,readonly"
                ),
                "--workdir", "/work",
                "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "HOME=/tmp",
                "-e", "TMPDIR=/tmp", "-e", "PYTHONPATH=/opt/agent-skill-check",
                "-e", (
                    "AGENT_SKILL_CHECK_AUDIT_ENDPOINT="
                    + name + "-audit:" + str(AUDIT_COLLECTOR_PORT)
                ),
                "-e", f"AGENT_SKILL_CHECK_COMMAND={command}",
                *proxy_environment,
                image, "sh", "-c",
                (
                    "cp -R /skill/. /work/ && exec timeout --signal TERM --kill-after 1s "
                    f"{timeout}s sh -c \"$AGENT_SKILL_CHECK_COMMAND\""
                ),
            ]
            rc, stdout, stderr, timed_out, output_limited = _run_bounded(
                command_args, timeout + 15, start_new_session=os.name != "nt"
            )
            collector_running = _container_running(collector_name)
            if collector_running:
                _stop_container(collector_name)
            events = read_audit_events(events_path)
            if not collector_running:
                events.append({
                    "kind": "audit_collector_failed",
                    "target": collector_name,
                    "action": "audit collector stopped unexpectedly",
                })
            return (
                rc,
                stdout,
                stderr,
                timed_out or rc == 124,
                output_limited,
                events,
            )
        except OSError:
            _remove_container(name)
            raise
        finally:
            _remove_container(name)
            if collector_name:
                _remove_container(collector_name)
            if proxy_name:
                _remove_container(proxy_name)
            _remove_network(network_name)

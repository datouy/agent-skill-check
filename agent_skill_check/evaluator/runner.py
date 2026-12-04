from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from ..redact import redact_secrets
from .audit import (
    capability_violations,
    manifest_capabilities,
    normalize_capabilities,
    prepare_audit_runtime,
    read_audit_events,
)
from .docker_sandbox import (
    DEFAULT_DOCKER_IMAGE,
    _copy_skill,
    _run_in_docker,
)
from .process import (
    MAX_CAPTURE_BYTES,
    _audit_environment,
    _run_with_tree_kill,
)
from .trace import run_trace_test

SANDBOX_MODES = ("gvisor", "docker", "tempdir", "none")
REGEX_TIMEOUT_SECONDS = 1.0

_REGEX_HELPER = """
import json
import re
import sys

payload = json.load(sys.stdin)
matched = re.search(payload["pattern"], payload["text"]) is not None
sys.stdout.write("1" if matched else "0")
"""


def np_result_skip():
    return None


def _regex_matches(pattern, text, timeout=REGEX_TIMEOUT_SECONDS):
    payload = json.dumps({"pattern": pattern, "text": text}).encode("utf-8")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
    try:
        result = subprocess.run(
            [sys.executable, "-I", "-c", _REGEX_HELPER],
            input=payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            creationflags=flags,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False, f"matching exceeded {timeout:g}s"
    except OSError as exc:
        return False, f"matching helper could not start: {exc}"
    if result.returncode == 0 and result.stdout == b"1":
        return True, None
    if result.returncode == 0 and result.stdout == b"0":
        return False, None
    return False, "matching helper failed"


def _check_expect(rc, stdout, stderr, expect):
    checks = []
    if "exit" in expect:
        checks.append(("exit == " + str(expect["exit"]), rc == expect["exit"]))
    for value in expect.get("stdout_contains", []):
        checks.append((f"stdout contains {value!r}", value in stdout))
    if "stdout_regex" in expect:
        matched, error = _regex_matches(expect["stdout_regex"], stdout)
        label = "stdout matches regex"
        if error:
            label += f" ({error})"
        checks.append((label, matched))
    if expect.get("stderr_empty"):
        checks.append(("stderr is empty", stderr.strip() == ""))
    return checks


def _audit_payload(events, violations) -> dict[str, Any]:
    counts: dict[str, int] = {}
    for event in events:
        kind = event.get("kind", "unknown")
        counts[kind] = counts.get(kind, 0) + 1
    return {
        "coverage": "python-audit-hook",
        "events": events,
        "event_counts": counts,
        "violations": violations,
    }


def _violation_reason(violations) -> str:
    labels = []
    for item in violations[:4]:
        labels.append(f"{item['capability']}:{item.get('target', '')}")
    suffix = "" if len(violations) <= 4 else f" (+{len(violations) - 4} more)"
    return "capability policy violated by " + ", ".join(labels) + suffix


def run_script_test(
    test,
    skill_dir,
    timeout=15,
    sandbox="docker",
    docker_image=DEFAULT_DOCKER_IMAGE,
    capabilities=None,
    network_allowlist=(),
):
    name = test.get("name", "unnamed")
    command = test.get("command")
    capabilities = normalize_capabilities(capabilities)
    if not command:
        return {
            "name": name,
            "passed": False,
            "reason": "no command",
            "checks": [],
            "capabilities": capabilities,
        }

    sandbox = sandbox if sandbox in SANDBOX_MODES else "docker"
    timed_out = False
    events: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []

    if sandbox in {"docker", "gvisor"}:
        runtime = "runsc" if sandbox == "gvisor" else None
        try:
            result = _run_in_docker(
                command,
                skill_dir,
                timeout,
                docker_image,
                network_allowlist if capabilities.get("network") else (),
                runtime,
            )
        except (OSError, ValueError) as exc:
            return {
                "name": name,
                "passed": False,
                "reason": f"sandbox setup failed: {exc}",
                "checks": [],
                "sandbox": sandbox,
                "capabilities": capabilities,
            }
        if result is None:
            return {
                "name": name,
                "passed": False,
                "skipped": True,
                "reason": "docker daemon not available; start Docker and retry",
                "checks": [],
                "sandbox": sandbox,
                "capabilities": capabilities,
            }
        if len(result) == 5:
            rc, stdout, stderr, timed_out, output_limited = result
        else:
            rc, stdout, stderr, timed_out, output_limited, events = result
        violations = capability_violations(
            events,
            capabilities,
            ["/work", "/tmp"],
            ["/agent-skill-check-events", "/opt/agent-skill-check"],
        )
        if rc == 125:
            return {
                "name": name,
                "passed": False,
                "skipped": True,
                "reason": (
                    f"{sandbox} could not start the sandbox; check the daemon, "
                    "runtime, image, and registry access"
                ),
                "checks": [],
                "sandbox": sandbox,
                "stderr": stderr[:300],
                "capabilities": capabilities,
            }
        if output_limited and not timed_out:
            return {
                "name": name,
                "passed": False,
                "reason": f"output exceeded {MAX_CAPTURE_BYTES} bytes and was stopped",
                "checks": [],
                "sandbox": sandbox,
                "capabilities": capabilities,
            }
    elif sandbox == "none":
        with tempfile.TemporaryDirectory(prefix="agent_skill_check_audit_") as td:
            temp_root = Path(td)
            hook_dir, events_path = prepare_audit_runtime(temp_root / "runtime")
            home = temp_root / "home"
            home.mkdir()
            rc, stdout, stderr, timed_out, output_limited = _run_with_tree_kill(
                command,
                skill_dir,
                timeout,
                _audit_environment(hook_dir, events_path, home),
            )
            events = read_audit_events(events_path)
            violations = capability_violations(
                events,
                capabilities,
                [Path(skill_dir), home],
                [temp_root / "runtime"],
            )
    else:
        with tempfile.TemporaryDirectory(prefix="agent_skill_check_") as td:
            temp_root = Path(td)
            work = temp_root / "work"
            try:
                _copy_skill(skill_dir, work)
            except (OSError, ValueError) as exc:
                return {
                    "name": name,
                    "passed": False,
                    "reason": f"sandbox setup failed: {exc}",
                    "checks": [],
                    "sandbox": "tempdir",
                    "capabilities": capabilities,
                }
            hook_dir, events_path = prepare_audit_runtime(temp_root / "runtime")
            home = temp_root / "home"
            home.mkdir()
            rc, stdout, stderr, timed_out, output_limited = _run_with_tree_kill(
                command,
                work,
                timeout,
                _audit_environment(hook_dir, events_path, home),
            )
            events = read_audit_events(events_path)
            violations = capability_violations(
                events,
                capabilities,
                [work, home],
                [temp_root / "runtime"],
            )

    audit = _audit_payload(events, violations)
    if timed_out:
        return {
            "name": name,
            "passed": False,
            "reason": f"timeout after {timeout}s (killed)",
            "checks": [],
            "sandbox": sandbox,
            "capabilities": capabilities,
            "audit": audit,
        }
    if output_limited:
        return {
            "name": name,
            "passed": False,
            "reason": f"output exceeded {MAX_CAPTURE_BYTES} bytes and was stopped",
            "checks": [],
            "sandbox": sandbox,
            "capabilities": capabilities,
            "audit": audit,
        }

    expect = test.get("expect", {})
    checks = _check_expect(rc, stdout, stderr, expect)
    expectations_passed = all(ok for _, ok in checks) if checks else (rc == 0)
    passed = expectations_passed and not violations
    return {
        "name": name,
        "passed": passed,
        "sandbox": sandbox,
        "checks": [{"label": label, "ok": ok} for label, ok in checks],
        "exit": rc,
        "stdout": redact_secrets(stdout)[:300],
        "stderr": redact_secrets(stderr)[:300],
        "capabilities": capabilities,
        "audit": audit,
        "reason": _violation_reason(violations) if violations else None,
    }


def run_tests(
    skill_dir,
    manifest,
    timeout=15,
    allow_exec=False,
    sandbox="docker",
    docker_image=DEFAULT_DOCKER_IMAGE,
    network_allowlist=(),
):
    tests = manifest.get("tests", []) if manifest else []
    capabilities = manifest_capabilities(manifest)
    results = []
    for test in tests:
        test_type = test.get("type")
        if test_type == "script":
            if not allow_exec:
                results.append(
                    {
                        "name": test.get("name", "unnamed"),
                        "passed": False,
                        "skipped": True,
                        "reason": "execution disabled (pass --allow-exec to run)",
                        "checks": [],
                        "capabilities": capabilities,
                    }
                )
                continue
            if capabilities.get("network") and not network_allowlist:
                results.append(
                    {
                        "name": test.get("name", "unnamed"),
                        "passed": False,
                        "skipped": True,
                        "reason": (
                            "network capability is declared but "
                            "sandbox.network_allowlist is empty"
                        ),
                        "checks": [],
                        "sandbox": sandbox,
                        "capabilities": capabilities,
                    }
                )
                continue
            if capabilities.get("network") and sandbox not in {"docker", "gvisor"}:
                results.append(
                    {
                        "name": test.get("name", "unnamed"),
                        "passed": False,
                        "skipped": True,
                        "reason": (
                            "declared network capability requires the Docker "
                            "egress proxy"
                        ),
                        "checks": [],
                        "sandbox": sandbox,
                        "capabilities": capabilities,
                    }
                )
                continue
            results.append(
                run_script_test(
                    test,
                    skill_dir,
                    timeout=timeout,
                    sandbox=sandbox,
                    docker_image=docker_image,
                    capabilities=capabilities,
                    network_allowlist=network_allowlist,
                )
            )
        elif test_type == "trace":
            results.append(run_trace_test(test, Path(skill_dir)))
        else:
            results.append(
                {
                    "name": test.get("name", "unnamed"),
                    "passed": False,
                    "skipped": True,
                    "reason": f"unsupported test type: {test_type!r}",
                    "checks": [],
                }
            )
    return results

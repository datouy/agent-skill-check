import os
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from agent_skill_check.evaluator import (
    DEFAULT_DOCKER_IMAGE,
    run_script_test,
)
from agent_skill_check.evaluator import docker_sandbox as evaluator
from agent_skill_check.evaluator.audit import read_audit_events
from agent_skill_check.evaluator.docker_sandbox import (
    _copy_skill,
    _docker_available,
)
from agent_skill_check.evaluator.process import (
    MAX_CAPTURE_BYTES,
    _run_bounded,
)
from agent_skill_check.evaluator.runner import _regex_matches
from agent_skill_check.fs import is_link_like

ROOT = Path(__file__).resolve().parents[1]


class TestSandbox(unittest.TestCase):
    def _run_probe(self, source, capabilities=None):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "probe.py").write_text(source, encoding="utf-8")
            return run_script_test(
                {
                    "name": "probe",
                    "command": "python probe.py",
                    "expect": {"exit": 0},
                },
                root,
                sandbox="tempdir",
                capabilities=capabilities,
            )

    def test_tempdir_runs(self):
        skill = ROOT / "examples" / "hello-skill"
        r = run_script_test(
            {"name": "t", "command": "python hello.py Bob", "expect": {"stdout_contains": ["Hello, Bob"]}},
            skill, sandbox="tempdir",
        )
        self.assertTrue(r["passed"])
        self.assertEqual(r["sandbox"], "tempdir")

    def test_behavior_output_redacts_tokens(self):
        token = "ghp_" + "x" * 40
        result = run_script_test(
            {
                "name": "redact",
                "command": f'python -c "print(\'{token}\')"',
                "expect": {"exit": 0},
            },
            ROOT / "examples" / "hello-skill",
            sandbox="tempdir",
        )
        self.assertNotIn(token, result["stdout"])
        self.assertIn("<redacted>", result["stdout"])

    def test_host_secrets_are_not_inherited(self):
        with patch.dict(
            os.environ,
            {"AGENT_SKILL_CHECK_SECRET_SENTINEL": "must-not-leak"},
        ):
            result = self._run_probe(
                "import os\n"
                "print(os.getenv('AGENT_SKILL_CHECK_SECRET_SENTINEL') or 'missing')\n"
            )
        self.assertEqual(result["exit"], 0)
        self.assertIn("missing", result["stdout"])
        self.assertNotIn("must-not-leak", result["stdout"])

    def test_undeclared_network_attempt_fails_even_when_handled(self):
        result = self._run_probe(
            "import socket\n"
            "try:\n"
            "    s = socket.socket()\n"
            "    s.connect(('127.0.0.1', 9))\n"
            "except OSError:\n"
            "    print('handled')\n",
            capabilities={"network": False},
        )
        self.assertFalse(result["passed"])
        self.assertEqual(result["audit"]["event_counts"].get("network"), 1)
        self.assertIn("network", result["reason"])

    def test_sensitive_file_attempt_is_capability_violation(self):
        result = self._run_probe(
            "try:\n"
            "    open('.env', encoding='utf-8').read()\n"
            "except OSError:\n"
            "    print('handled')\n",
            capabilities={"sensitive_files": False},
        )
        self.assertFalse(result["passed"])
        self.assertIn("sensitive_files", result["reason"])

    def test_relative_write_inside_work_directory_is_allowed(self):
        result = self._run_probe(
            "with open('inside.txt', 'w', encoding='utf-8') as output:\n"
            "    output.write('ok')\n"
            "print('done')\n",
            capabilities={"file_write": True},
        )
        self.assertTrue(result["passed"], result)
        self.assertGreaterEqual(
            result["audit"]["event_counts"].get("file_write", 0), 1
        )

    def test_audit_event_overflow_fails_closed(self):
        result = self._run_probe(
            "for index in range(205):\n"
            "    with open(f'file-{index}.txt', 'w', encoding='utf-8') as output:\n"
            "        output.write('ok')\n",
            capabilities={"file_write": True},
        )
        self.assertFalse(result["passed"])
        self.assertIn("audit", result["reason"])

    def test_missing_or_invalid_audit_output_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "events.jsonl"
            missing = read_audit_events(path)
            path.write_text("not-json\n", encoding="utf-8")
            invalid = read_audit_events(path)
            path.write_text("[" * 3000 + "]" * 3000 + "\n", encoding="utf-8")
            nested = read_audit_events(path)
        self.assertEqual(missing[0]["kind"], "audit_missing")
        self.assertEqual(invalid[0]["kind"], "audit_invalid")
        self.assertEqual(nested[0]["kind"], "audit_invalid")

    @unittest.skipUnless(_docker_available(), "Docker daemon is not available")
    def test_docker_audit_records_sensitive_file_attempt(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / ".env").write_text("TOKEN=placeholder\n", encoding="utf-8")
            (root / "probe.py").write_text(
                "try:\n"
                "    open('.env', encoding='utf-8').read()\n"
                "except OSError:\n"
                "    print('handled')\n",
                encoding="utf-8",
            )
            result = run_script_test(
                {
                    "name": "docker-audit",
                    "command": "python probe.py",
                    "expect": {"exit": 0},
                },
                root,
                sandbox="docker",
                capabilities={"sensitive_files": False},
            )
        self.assertFalse(result["passed"])
        self.assertGreaterEqual(
            result["audit"]["event_counts"].get("sensitive_file", 0), 1
        )
        self.assertIn("sensitive_files", result["reason"])

    @unittest.skipUnless(_docker_available(), "Docker daemon is not available")
    def test_docker_audit_evidence_is_separate_from_the_skill_container(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / ".env").write_text("TOKEN=placeholder\n", encoding="utf-8")
            (root / "probe.py").write_text(
                "import os\n"
                "try:\n"
                "    open('.env', encoding='utf-8').read()\n"
                "except OSError:\n"
                "    pass\n"
                "try:\n"
                "    open('/agent-skill-check-events/events.jsonl', 'w').close()\n"
                "except OSError:\n"
                "    pass\n"
                "assert 'AGENT_SKILL_CHECK_EVENTS' not in os.environ\n"
                "assert 'AGENT_SKILL_CHECK_AUDIT_ENDPOINT' in os.environ\n"
                "print('separated')\n",
                encoding="utf-8",
            )
            result = run_script_test(
                {
                    "name": "separated-audit",
                    "command": "python probe.py",
                    "expect": {"exit": 0, "stdout_contains": ["separated"]},
                },
                root,
                sandbox="docker",
                capabilities={"sensitive_files": False, "file_write": False},
            )
        self.assertFalse(result["passed"])
        self.assertGreaterEqual(
            result["audit"]["event_counts"].get("sensitive_file", 0), 1
        )
        self.assertIn("sensitive_files", result["reason"])

    def test_undeclared_process_spawn_is_capability_violation(self):
        result = self._run_probe(
            "import subprocess, sys\n"
            "subprocess.run([sys.executable, '-c', 'pass'], check=True)\n"
            "print('done')\n",
            capabilities={"subprocess": False},
        )
        self.assertFalse(result["passed"])
        self.assertIn("subprocess", result["reason"])

    def test_timeout_kills(self):
        skill = ROOT / "examples" / "slow-skill"
        r = run_script_test({"name": "t", "command": "python slow.py"}, skill, timeout=1, sandbox="tempdir")
        self.assertFalse(r["passed"])
        self.assertIn("timeout", r.get("reason", ""))

    def test_output_is_bounded_and_stops_process(self):
        command = [
            sys.executable,
            "-c",
            "import sys; sys.stdout.write('x' * 1000000)",
        ]
        _, stdout, _, timed_out, output_limited = _run_bounded(command, 5)
        self.assertFalse(timed_out)
        self.assertTrue(output_limited)
        self.assertEqual(len(stdout.encode("utf-8")), MAX_CAPTURE_BYTES)

    def test_timeout_includes_descendants_holding_output_pipes(self):
        child_code = "import time; time.sleep(30)"
        parent_code = (
            "import subprocess, sys; "
            f"p = subprocess.Popen([sys.executable, '-c', {child_code!r}]); "
            "print(p.pid, flush=True)"
        )
        started = time.monotonic()
        rc, stdout, _, timed_out, output_limited = _run_bounded(
            [sys.executable, "-c", parent_code], 1
        )
        elapsed = time.monotonic() - started
        self.assertTrue(timed_out)
        self.assertFalse(output_limited)
        self.assertEqual(rc, 0)
        self.assertLess(elapsed, 3.5)
        child_pid = int(stdout.splitlines()[0])
        self.assertTrue(self._wait_for_process_exit(child_pid))

    def test_completed_command_cannot_leave_background_process(self):
        child_code = "import time; time.sleep(30)"
        parent_code = (
            "import subprocess, sys; "
            f"p = subprocess.Popen([sys.executable, '-c', {child_code!r}], "
            "stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); "
            "print(p.pid, flush=True)"
        )
        started = time.monotonic()
        rc, stdout, _, timed_out, output_limited = _run_bounded(
            [sys.executable, "-c", parent_code], 5
        )
        elapsed = time.monotonic() - started
        self.assertEqual(rc, 0)
        self.assertFalse(timed_out)
        self.assertFalse(output_limited)
        self.assertLess(elapsed, 2.0)
        child_pid = int(stdout.splitlines()[0])
        self.assertTrue(self._wait_for_process_exit(child_pid))

    @classmethod
    def _wait_for_process_exit(cls, pid, timeout=1.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not cls._process_is_alive(pid):
                return True
            time.sleep(0.02)
        return not cls._process_is_alive(pid)

    @staticmethod
    def _process_is_alive(pid):
        if os.name != "nt":
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return False
            proc_stat = Path(f"/proc/{pid}/stat")
            try:
                fields = proc_stat.read_text(encoding="ascii").rsplit(")", 1)[1]
                if fields.split()[0] == "Z":
                    return False
            except (FileNotFoundError, IndexError, OSError):
                pass
            return True

        import ctypes
        from ctypes import wintypes

        process_query_limited_information = 0x1000
        still_active = 259
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.GetExitCodeProcess.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.GetExitCodeProcess.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel32.OpenProcess(
            process_query_limited_information, False, pid
        )
        if not handle:
            return False
        try:
            exit_code = wintypes.DWORD()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return exit_code.value == still_active
        finally:
            kernel32.CloseHandle(handle)

    def test_regex_matching_has_hard_time_limit(self):
        matched, reason = _regex_matches("(a+)+$", "a" * 30000 + "!", timeout=0.1)
        self.assertFalse(matched)
        self.assertIn("exceeded", reason)

    def test_regex_matching_preserves_search_semantics(self):
        matched, reason = _regex_matches("Hello", "prefix Hello suffix")
        self.assertTrue(matched)
        self.assertIsNone(reason)

    @unittest.skipUnless(_docker_available(), "Docker daemon is not available")
    def test_safe_default_is_docker(self):
        skill = ROOT / "examples" / "hello-skill"
        r = run_script_test(
            {"name": "t", "command": "python hello.py", "expect": {"exit": 0}},
            skill,
        )
        self.assertEqual(r["sandbox"], "docker")
        self.assertTrue(r["passed"], r)

    def test_default_image_is_pinned(self):
        self.assertIn("@sha256:", DEFAULT_DOCKER_IMAGE)

    def test_docker_availability_requires_a_linux_daemon(self):
        windows_daemon = subprocess.CompletedProcess(
            args=["docker"], returncode=0, stdout="windows\n", stderr=""
        )
        linux_daemon = subprocess.CompletedProcess(
            args=["docker"], returncode=0, stdout="linux\n", stderr=""
        )

        with patch("subprocess.run", return_value=windows_daemon):
            self.assertFalse(_docker_available())
        with patch("subprocess.run", return_value=linux_daemon):
            self.assertTrue(_docker_available())

    def test_gvisor_runtime_is_added_to_every_container(self):
        with (
            patch(
                "agent_skill_check.evaluator.docker_sandbox._docker_available",
                return_value=True,
            ),
            patch(
                "agent_skill_check.evaluator.docker_sandbox._runtime_available",
                return_value=True,
            ),
            patch(
                "agent_skill_check.evaluator.docker_sandbox._create_internal_network"
            ),
            patch(
                "agent_skill_check.evaluator.docker_sandbox._start_audit_collector",
                return_value="agent-skill-check-test-audit",
            ) as start_audit,
            patch(
                "agent_skill_check.evaluator.docker_sandbox._container_running",
                return_value=True,
            ),
            patch("agent_skill_check.evaluator.docker_sandbox._stop_container"),
            patch(
                "agent_skill_check.evaluator.docker_sandbox._run_bounded",
                return_value=(0, "ok", "", False, False),
            ) as run_bounded,
            patch("agent_skill_check.evaluator.docker_sandbox._remove_container"),
            patch("agent_skill_check.evaluator.docker_sandbox._remove_network"),
        ):
            evaluator._run_in_docker(
                "python hello.py",
                ROOT / "examples" / "hello-skill",
                timeout=5,
                image=DEFAULT_DOCKER_IMAGE,
                runtime="runsc",
            )
        self.assertIn("--runtime=runsc", run_bounded.call_args.args[0])
        self.assertIn("runsc", start_audit.call_args.args)

    def test_egress_sidecar_uses_the_fixed_runtime_image(self):
        with (
            patch(
                "agent_skill_check.evaluator.docker_sandbox._docker_available",
                return_value=True,
            ),
            patch(
                "agent_skill_check.evaluator.docker_sandbox._start_egress_proxy",
                return_value="agent-skill-check-test-proxy",
            ) as start_proxy,
            patch(
                "agent_skill_check.evaluator.docker_sandbox._start_audit_collector",
                return_value="agent-skill-check-test-audit",
            ),
            patch(
                "agent_skill_check.evaluator.docker_sandbox._container_running",
                return_value=True,
            ),
            patch("agent_skill_check.evaluator.docker_sandbox._stop_container"),
            patch(
                "agent_skill_check.evaluator.docker_sandbox._run_bounded",
                return_value=(0, "ok", "", False, False),
            ) as run_bounded,
            patch("agent_skill_check.evaluator.docker_sandbox._remove_container"),
            patch("agent_skill_check.evaluator.docker_sandbox._remove_network"),
        ):
            evaluator._run_in_docker(
                "python hello.py",
                ROOT / "examples" / "hello-skill",
                timeout=5,
                image="user/runtime:latest",
                network_allowlist=("example.com",),
            )

        self.assertEqual(start_proxy.call_args.args[3], DEFAULT_DOCKER_IMAGE)
        command = run_bounded.call_args.args[0]
        self.assertIn("user/runtime:latest", command)

    def test_docker_start_failure_is_not_reported_as_skill_failure(self):
        with patch(
            "agent_skill_check.evaluator.runner._run_in_docker",
            return_value=(125, "", "docker: image unavailable", False, ""),
        ):
            result = run_script_test(
                {"name": "infra", "command": "true"},
                ROOT / "examples" / "hello-skill",
                sandbox="docker",
            )
        self.assertTrue(result["skipped"])
        self.assertIn("docker could not start", result["reason"].lower())

    def test_docker_uses_bounded_capture_without_persistent_logs(self):
        with patch(
            "agent_skill_check.evaluator.docker_sandbox._docker_available",
            return_value=True,
        ), patch(
            "agent_skill_check.evaluator.docker_sandbox._create_internal_network",
        ), patch(
            "agent_skill_check.evaluator.docker_sandbox._start_audit_collector",
            return_value="agent-skill-check-test-audit",
        ), patch(
            "agent_skill_check.evaluator.docker_sandbox._container_running",
            return_value=True,
        ), patch(
            "agent_skill_check.evaluator.docker_sandbox._stop_container",
        ), patch(
            "agent_skill_check.evaluator.docker_sandbox._remove_container",
        ), patch(
            "agent_skill_check.evaluator.docker_sandbox._remove_network",
        ), patch(
            "agent_skill_check.evaluator.docker_sandbox._run_bounded",
            return_value=(0, "ok", "", False, False),
        ) as run_bounded:
            evaluator._run_in_docker(
                "python hello.py",
                ROOT / "examples" / "hello-skill",
                timeout=5,
                image=DEFAULT_DOCKER_IMAGE,
            )
        command = run_bounded.call_args.args[0]
        self.assertIn("--log-driver", command)
        self.assertIn("none", command)
        self.assertEqual(
            run_bounded.call_args.kwargs["start_new_session"], os.name != "nt"
        )

    def test_docker_output_overflow_fails_the_test(self):
        with patch(
            "agent_skill_check.evaluator.runner._run_in_docker",
            return_value=(0, "partial", "", False, True),
        ):
            result = run_script_test(
                {"name": "flood", "command": "true", "expect": {"exit": 0}},
                ROOT / "examples" / "hello-skill",
                sandbox="docker",
            )
        self.assertFalse(result["passed"])
        self.assertIn("output exceeded", result["reason"])

    def test_posix_container_user_matches_nonroot_host(self):
        with patch.object(evaluator.os, "getuid", return_value=1001, create=True), \
                patch.object(evaluator.os, "getgid", return_value=1002, create=True):
            self.assertEqual(evaluator._container_user(), "1001:1002")

    def test_copy_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            source = root / "source"
            source.mkdir()
            target = source / "hello.py"
            target.write_text("print('hello')\n", encoding="utf-8")
            try:
                os.symlink(target, source / "linked.py")
            except OSError as exc:
                self.skipTest(f"symlink creation unavailable: {exc}")
            with self.assertRaises(ValueError):
                _copy_skill(source, root / "destination")

    @unittest.skipUnless(os.name == "nt", "Windows junction test")
    def test_windows_junction_is_link_like_on_supported_python_versions(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            target = root / "target"
            target.mkdir()
            link = root / "junction"
            result = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link), str(target)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if result.returncode != 0:
                self.skipTest(result.stderr or result.stdout or "mklink failed")
            try:
                self.assertTrue(is_link_like(link))
            finally:
                link.rmdir()

    @unittest.skipUnless(_docker_available(), "Docker daemon is not available")
    def test_docker_container_is_network_isolated(self):
        skill = ROOT / "examples" / "hello-skill"
        command = (
            "python -c \"import urllib.request; "
            "urllib.request.urlopen('https://example.com', timeout=3)\""
        )
        r = run_script_test(
            {"name": "network", "command": command, "expect": {"exit": 1}},
            skill,
            timeout=8,
            sandbox="docker",
        )
        self.assertTrue(r["passed"], r)

    @unittest.skipUnless(_docker_available(), "Docker daemon is not available")
    def test_docker_root_filesystem_is_read_only(self):
        skill = ROOT / "examples" / "hello-skill"
        r = run_script_test(
            {"name": "readonly", "command": "touch /outside-workdir", "expect": {"exit": 1}},
            skill,
            sandbox="docker",
        )
        self.assertTrue(r["passed"], r)

    @unittest.skipUnless(_docker_available(), "Docker daemon is not available")
    def test_docker_source_mount_is_read_only(self):
        skill = ROOT / "examples" / "hello-skill"
        r = run_script_test(
            {"name": "readonly-source", "command": "touch /skill/created", "expect": {"exit": 1}},
            skill,
            sandbox="docker",
        )
        self.assertTrue(r["passed"], r)

    @unittest.skipUnless(_docker_available(), "Docker daemon is not available")
    def test_docker_timeout(self):
        skill = ROOT / "examples" / "slow-skill"
        identifier = uuid.UUID(int=0)
        container_name = "agent-skill-check-" + identifier.hex
        with patch(
            "agent_skill_check.evaluator.docker_sandbox.uuid.uuid4",
            return_value=identifier,
        ):
            r = run_script_test(
                {"name": "slow", "command": "python slow.py"},
                skill,
                timeout=1,
                sandbox="docker",
            )
        self.assertFalse(r["passed"])
        self.assertIn("timeout", r.get("reason", ""))
        remaining = subprocess.run(
            [
                "docker", "ps", "-a", "--filter",
                f"name={container_name}", "--format", "{{.Names}}",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(remaining.stdout.strip(), "")

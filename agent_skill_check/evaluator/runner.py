from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path

from ..redact import redact_secrets

SANDBOX_MODES = ("docker", "tempdir", "none")
DEFAULT_DOCKER_IMAGE = (
    "python:3.13-slim@"
    "sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"
)
MAX_COPY_FILES = 1000
MAX_COPY_BYTES = 20 * 1024 * 1024
MAX_CAPTURE_BYTES = 128 * 1024
READ_CHUNK_BYTES = 8 * 1024
REGEX_TIMEOUT_SECONDS = 1.0

_REGEX_HELPER = """
import json
import re
import sys

payload = json.load(sys.stdin)
matched = re.search(payload["pattern"], payload["text"]) is not None
sys.stdout.write("1" if matched else "0")
"""


class _WindowsJob:
    """Best-effort kill-on-close job for Windows subprocess trees."""

    def __init__(self, proc):
        self.handle = None
        self.kernel32 = None
        if os.name != "nt":
            return
        try:
            import ctypes
            from ctypes import wintypes

            size_t = ctypes.c_size_t
            ulong_ptr = (
                ctypes.c_ulonglong
                if ctypes.sizeof(ctypes.c_void_p) == 8
                else ctypes.c_ulong
            )

            class BasicLimitInformation(ctypes.Structure):
                _fields_ = [
                    ("PerProcessUserTimeLimit", ctypes.c_longlong),
                    ("PerJobUserTimeLimit", ctypes.c_longlong),
                    ("LimitFlags", wintypes.DWORD),
                    ("MinimumWorkingSetSize", size_t),
                    ("MaximumWorkingSetSize", size_t),
                    ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ulong_ptr),
                    ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD),
                ]

            class IoCounters(ctypes.Structure):
                _fields_ = [
                    ("ReadOperationCount", ctypes.c_ulonglong),
                    ("WriteOperationCount", ctypes.c_ulonglong),
                    ("OtherOperationCount", ctypes.c_ulonglong),
                    ("ReadTransferCount", ctypes.c_ulonglong),
                    ("WriteTransferCount", ctypes.c_ulonglong),
                    ("OtherTransferCount", ctypes.c_ulonglong),
                ]

            class ExtendedLimitInformation(ctypes.Structure):
                _fields_ = [
                    ("BasicLimitInformation", BasicLimitInformation),
                    ("IoInfo", IoCounters),
                    ("ProcessMemoryLimit", size_t),
                    ("JobMemoryLimit", size_t),
                    ("PeakProcessMemoryUsed", size_t),
                    ("PeakJobMemoryUsed", size_t),
                ]

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
            kernel32.CreateJobObjectW.restype = wintypes.HANDLE
            kernel32.SetInformationJobObject.argtypes = [
                wintypes.HANDLE, wintypes.INT, ctypes.c_void_p, wintypes.DWORD
            ]
            kernel32.SetInformationJobObject.restype = wintypes.BOOL
            kernel32.AssignProcessToJobObject.argtypes = [
                wintypes.HANDLE, wintypes.HANDLE
            ]
            kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
            kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
            kernel32.TerminateJobObject.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL

            handle = kernel32.CreateJobObjectW(None, None)
            if not handle:
                return
            limits = ExtendedLimitInformation()
            limits.BasicLimitInformation.LimitFlags = (
                0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            )
            if not kernel32.SetInformationJobObject(
                handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)
            ):
                kernel32.CloseHandle(handle)
                return
            if not kernel32.AssignProcessToJobObject(handle, proc._handle):
                kernel32.CloseHandle(handle)
                return
            self.handle = handle
            self.kernel32 = kernel32
        except (AttributeError, OSError, ValueError):
            if self.handle:
                self.kernel32.CloseHandle(self.handle)
            self.handle = None
            self.kernel32 = None

    def terminate(self):
        if self.handle:
            self.kernel32.TerminateJobObject(self.handle, 1)

    def close(self):
        if self.handle:
            self.kernel32.CloseHandle(self.handle)
            self.handle = None


def _kill_tree(proc, process_group=None, windows_job=None):
    if os.name == "nt":
        if windows_job is not None:
            windows_job.terminate()
        if proc.poll() is None:
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    capture_output=True,
                    text=True,
                    timeout=2,
                )
            except (OSError, subprocess.TimeoutExpired):
                pass
    else:
        import signal
        if process_group is None:
            try:
                proc.kill()
            except Exception:
                pass
        else:
            try:
                os.killpg(process_group, signal.SIGKILL)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
    try:
        proc.wait(timeout=2)
    except Exception:
        pass


def _read_bounded(stream, limit, overflow):
    data = bytearray()
    while True:
        try:
            chunk = stream.read(READ_CHUNK_BYTES)
        except (OSError, ValueError):
            break
        if not chunk:
            break
        remaining = limit - len(data)
        if remaining > 0:
            data.extend(chunk[:remaining])
        if len(chunk) > remaining:
            overflow.set()
    return bytes(data)


def _run_bounded(command, timeout, *, cwd=None, shell=False,
                 creationflags=0, start_new_session=None):
    """Run a command while strictly bounding host-side output capture."""
    if start_new_session is None:
        start_new_session = os.name != "nt"
    proc = subprocess.Popen(
        command,
        cwd=str(cwd) if cwd is not None else None,
        shell=shell,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        creationflags=creationflags,
        start_new_session=start_new_session,
    )
    windows_job = _WindowsJob(proc)
    process_group = proc.pid if os.name != "nt" and start_new_session else None
    overflow = threading.Event()
    captures = {}
    readers_done = [False, False]

    def collect(index, key, stream):
        try:
            captures[key] = _read_bounded(stream, MAX_CAPTURE_BYTES, overflow)
        finally:
            readers_done[index] = True

    readers = [
        threading.Thread(
            target=collect, args=(0, "stdout", proc.stdout), daemon=True
        ),
        threading.Thread(
            target=collect, args=(1, "stderr", proc.stderr), daemon=True
        ),
    ]
    for reader in readers:
        reader.start()

    timed_out = False
    output_limited = False
    completed_normally = False
    deadline = time.monotonic() + timeout
    while True:
        if overflow.is_set():
            output_limited = True
            _kill_tree(proc, process_group, windows_job)
            break
        if proc.poll() is not None and all(readers_done):
            completed_normally = True
            break
        if time.monotonic() >= deadline:
            timed_out = True
            _kill_tree(proc, process_group, windows_job)
            break
        time.sleep(0.02)

    # A command may exit after starting a detached background process. The
    # sandbox owns the process tree, so do not leave descendants running even
    # when the root command completed successfully.
    if completed_normally:
        _kill_tree(proc, process_group, windows_job)
    if overflow.is_set():
        output_limited = True
    if not timed_out and not output_limited and proc.returncode is None:
        try:
            proc.wait(timeout=max(0.1, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_tree(proc, process_group, windows_job)

    reader_deadline = time.monotonic() + 1.0
    for reader in readers:
        reader.join(timeout=max(0.0, reader_deadline - time.monotonic()))
    if overflow.is_set():
        output_limited = True
    for stream in (proc.stdout, proc.stderr):
        if stream is not None and not stream.closed:
            try:
                stream.close()
            except (OSError, ValueError):
                pass
    for reader in readers:
        if reader.is_alive():
            reader.join(timeout=0.1)
    if windows_job is not None:
        windows_job.close()

    stdout = captures.get("stdout", b"").decode("utf-8", errors="replace")
    stderr = captures.get("stderr", b"").decode("utf-8", errors="replace")
    return proc.returncode, stdout, stderr, timed_out, output_limited


def _run_with_tree_kill(command, cwd, timeout):
    if os.name == "nt":
        flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        return _run_bounded(
            command, timeout, cwd=cwd, shell=True, creationflags=flags
        )
    return _run_bounded(
        command, timeout, cwd=cwd, shell=True, start_new_session=True
    )


def _docker_available():
    try:
        r = subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"],
                           capture_output=True, text=True, timeout=10)
        return r.returncode == 0 and bool(r.stdout.strip())
    except Exception:
        return False


def _remove_container(name):
    try:
        subprocess.run(
            ["docker", "rm", "-f", name],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except Exception:
        pass


def _container_user():
    """Use an unprivileged host-matching UID on POSIX so 0700 temp roots are readable."""
    getuid = getattr(os, "getuid", None)
    getgid = getattr(os, "getgid", None)
    if getuid is not None and getgid is not None and getuid() != 0:
        return f"{getuid()}:{getgid()}"
    return "65534:65534"


def _is_link_like(path):
    is_junction = getattr(path, "is_junction", None)
    return path.is_symlink() or bool(is_junction and is_junction())


def _make_tree_readable(root):
    """Make the disposable bind-mount readable without granting write access."""
    for current, dirs, files in os.walk(root):
        os.chmod(current, os.stat(current).st_mode | 0o555)
        for name in files:
            path = Path(current) / name
            os.chmod(path, path.stat().st_mode | 0o444)


def _copy_skill(skill_dir, destination):
    source = Path(skill_dir)
    if _is_link_like(source):
        raise ValueError(f"skill root is a symlink or junction: {source}")
    files = 0
    total = 0
    destination.mkdir(parents=True, exist_ok=False)
    def raise_walk_error(error):
        raise error

    for current, dirs, names in os.walk(
        source, followlinks=False, onerror=raise_walk_error
    ):
        current_path = Path(current)
        traversable = []
        for name in sorted(dirs):
            item = current_path / name
            if _is_link_like(item):
                raise ValueError(f"skill contains a symlink or junction: {item}")
            target_dir = destination / item.relative_to(source)
            target_dir.mkdir()
            traversable.append(name)
        dirs[:] = traversable
        for name in sorted(names):
            item = current_path / name
            if _is_link_like(item):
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


def _run_in_docker(command, skill_dir, timeout, image):
    if not _docker_available():
        return np_result_skip()
    with tempfile.TemporaryDirectory(prefix="agent_skill_check_docker_") as td:
        work = Path(td) / "work"
        _copy_skill(skill_dir, work)
        host = work.resolve().as_posix()
        container_user = _container_user()
        if os.name == "posix" and container_user == "65534:65534":
            _make_tree_readable(Path(td))
        name = "agent-skill-check-" + uuid.uuid4().hex
        cmd = [
            "docker", "run", "--rm", "--name", name,
            "--init",
            "--log-driver", "none",
            "--network", "none",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--read-only",
            "--user", container_user,
            "--pids-limit", "128",
            "--memory", "512m",
            "--memory-swap", "512m",
            "--cpus", "1",
            "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m",
            "--tmpfs", "/work:rw,nosuid,nodev,exec,size=128m,mode=1777",
            "--mount", f"type=bind,source={host},target=/skill,readonly",
            "--workdir", "/work",
            "-e", "PYTHONDONTWRITEBYTECODE=1",
            "-e", "HOME=/tmp",
            "-e", "TMPDIR=/tmp",
            "-e", f"AGENT_SKILL_CHECK_COMMAND={command}",
            image, "sh", "-c",
            (
                "cp -R /skill/. /work/ && exec timeout --signal TERM --kill-after 1s "
                f"{timeout}s sh -c \"$AGENT_SKILL_CHECK_COMMAND\""
            ),
        ]
        try:
            rc, stdout, stderr, timed_out, output_limited = _run_bounded(
                cmd,
                timeout + 15,
                start_new_session=os.name != "nt",
            )
            return rc, stdout, stderr, timed_out or rc == 124, output_limited
        except OSError:
            _remove_container(name)
            raise
        finally:
            _remove_container(name)


def np_result_skip():
    return None


def _regex_matches(pattern, text, timeout=REGEX_TIMEOUT_SECONDS):
    payload = json.dumps({"pattern": pattern, "text": text}).encode("utf-8")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    try:
        result = subprocess.run(
            [sys.executable, "-I", "-c", _REGEX_HELPER],
            input=payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            creationflags=flags,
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
    for s in expect.get("stdout_contains", []):
        checks.append((f"stdout contains {s!r}", s in stdout))
    if "stdout_regex" in expect:
        matched, error = _regex_matches(expect["stdout_regex"], stdout)
        label = "stdout matches regex"
        if error:
            label += f" ({error})"
        checks.append((label, matched))
    if expect.get("stderr_empty"):
        checks.append(("stderr is empty", stderr.strip() == ""))
    return checks


def run_script_test(test, skill_dir, timeout=15, sandbox="docker", docker_image=DEFAULT_DOCKER_IMAGE):
    name = test.get("name", "unnamed")
    command = test.get("command")
    if not command:
        return {"name": name, "passed": False, "reason": "no command", "checks": []}

    sandbox = sandbox if sandbox in SANDBOX_MODES else "docker"
    timed_out = False

    if sandbox == "docker":
        try:
            res = _run_in_docker(command, skill_dir, timeout, docker_image)
        except (OSError, ValueError) as exc:
            return {
                "name": name,
                "passed": False,
                "reason": f"sandbox setup failed: {exc}",
                "checks": [],
                "sandbox": "docker",
            }
        if res is None:
            return {"name": name, "passed": False, "skipped": True,
                    "reason": "docker daemon not available; start Docker and retry",
                    "checks": [], "sandbox": "docker"}
        rc, stdout, stderr, timed_out, output_limited = res
        if rc == 125:
            return {
                "name": name,
                "passed": False,
                "skipped": True,
                "reason": (
                    "Docker could not start the sandbox; check the daemon, image, "
                    "and registry access"
                ),
                "checks": [],
                "sandbox": "docker",
                "stderr": stderr[:300],
            }
        if output_limited and not timed_out:
            return {
                "name": name,
                "passed": False,
                "reason": f"output exceeded {MAX_CAPTURE_BYTES} bytes and was stopped",
                "checks": [],
                "sandbox": "docker",
            }
    elif sandbox == "none":
        rc, stdout, stderr, timed_out, output_limited = _run_with_tree_kill(
            command, skill_dir, timeout
        )
    else:
        with tempfile.TemporaryDirectory(prefix="agent_skill_check_") as td:
            work = Path(td) / "work"
            try:
                _copy_skill(skill_dir, work)
            except (OSError, ValueError) as exc:
                return {
                    "name": name,
                    "passed": False,
                    "reason": f"sandbox setup failed: {exc}",
                    "checks": [],
                    "sandbox": "tempdir",
                }
            rc, stdout, stderr, timed_out, output_limited = _run_with_tree_kill(
                command, work, timeout
            )

    if timed_out:
        return {"name": name, "passed": False, "reason": f"timeout after {timeout}s (killed)",
                "checks": [], "sandbox": sandbox}
    if output_limited:
        return {
            "name": name,
            "passed": False,
            "reason": f"output exceeded {MAX_CAPTURE_BYTES} bytes and was stopped",
            "checks": [],
            "sandbox": sandbox,
        }

    expect = test.get("expect", {})
    checks = _check_expect(rc, stdout, stderr, expect)
    passed = all(ok for _, ok in checks) if checks else (rc == 0)
    return {
        "name": name,
        "passed": passed,
        "sandbox": sandbox,
        "checks": [{"label": l, "ok": o} for l, o in checks],
        "exit": rc,
        "stdout": redact_secrets(stdout)[:300],
        "stderr": redact_secrets(stderr)[:300],
    }


def run_tests(skill_dir, manifest, timeout=15, allow_exec=False,
              sandbox="docker", docker_image=DEFAULT_DOCKER_IMAGE):
    tests = manifest.get("tests", []) if manifest else []
    results = []
    for t in tests:
        ttype = t.get("type")
        if ttype == "script":
            if allow_exec:
                results.append(run_script_test(t, skill_dir, timeout=timeout,
                                               sandbox=sandbox, docker_image=docker_image))
            else:
                results.append(
                    {
                        "name": t.get("name", "unnamed"),
                        "passed": False,
                        "skipped": True,
                        "reason": "execution disabled (pass --allow-exec to run)",
                        "checks": [],
                    }
                )
        else:
            results.append(
                {
                    "name": t.get("name", "unnamed"),
                    "passed": False,
                    "skipped": True,
                    "reason": f"unsupported test type: {ttype!r}",
                    "checks": [],
                }
            )
    return results

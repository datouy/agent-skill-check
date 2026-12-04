from __future__ import annotations

import os
import subprocess
import threading
import time
from typing import Any

MAX_CAPTURE_BYTES = 128 * 1024
READ_CHUNK_BYTES = 8 * 1024
_HOST_ENV_KEYS = (
    "PATH",
    "PATHEXT",
    "COMSPEC",
    "SYSTEMROOT",
    "WINDIR",
    "TMP",
    "TEMP",
    "LANG",
    "LC_ALL",
    "PYTHONUTF8",
)


def _sandbox_environment(extra: dict[str, str] | None = None) -> dict[str, str]:
    environment = {key: os.environ[key] for key in _HOST_ENV_KEYS if key in os.environ}
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment.update(extra or {})
    return environment


def _audit_environment(hook_dir, events_path, home_dir) -> dict[str, str]:
    return _sandbox_environment(
        {
            "HOME": str(home_dir),
            "USERPROFILE": str(home_dir),
            "TMPDIR": str(home_dir),
            "AGENT_SKILL_CHECK_EVENTS": str(events_path),
            "PYTHONPATH": str(hook_dir),
        }
    )


class _WindowsJob:
    """Best-effort kill-on-close job for Windows subprocess trees."""

    def __init__(self, proc):
        self.handle: int | None = None
        self.kernel32: Any | None = None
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

            windll = getattr(ctypes, "WinDLL", None)
            if windll is None:
                return
            kernel32 = windll("kernel32", use_last_error=True)
            kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
            kernel32.CreateJobObjectW.restype = wintypes.HANDLE
            kernel32.SetInformationJobObject.argtypes = [
                wintypes.HANDLE,
                wintypes.INT,
                ctypes.c_void_p,
                wintypes.DWORD,
            ]
            kernel32.SetInformationJobObject.restype = wintypes.BOOL
            kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
            kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
            kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
            kernel32.TerminateJobObject.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL

            handle = kernel32.CreateJobObjectW(None, None)
            if not handle:
                return
            limits = ExtendedLimitInformation()
            limits.BasicLimitInformation.LimitFlags = 0x2000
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
            if self.handle and self.kernel32 is not None:
                self.kernel32.CloseHandle(self.handle)
            self.handle = None
            self.kernel32 = None

    def terminate(self) -> None:
        if self.handle and self.kernel32 is not None:
            self.kernel32.TerminateJobObject(self.handle, 1)

    def close(self) -> None:
        if self.handle and self.kernel32 is not None:
            self.kernel32.CloseHandle(self.handle)
            self.handle = None


def _kill_tree(proc, process_group=None, windows_job=None) -> None:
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
                    check=False,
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
                getattr(os, "killpg")(process_group, getattr(signal, "SIGKILL"))
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
    try:
        proc.wait(timeout=2)
    except Exception:
        pass


def _read_bounded(stream, limit, overflow) -> bytes:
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


def _run_bounded(
    command,
    timeout,
    *,
    cwd=None,
    shell=False,
    creationflags=0,
    start_new_session=None,
    env=None,
):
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
        env=env,
    )
    windows_job = _WindowsJob(proc)
    process_group = proc.pid if os.name != "nt" and start_new_session else None
    overflow = threading.Event()
    captures: dict[str, bytes] = {}
    readers_done = [False, False]

    def collect(index: int, key: str, stream) -> None:
        try:
            captures[key] = _read_bounded(stream, MAX_CAPTURE_BYTES, overflow)
        finally:
            readers_done[index] = True

    readers = [
        threading.Thread(target=collect, args=(0, "stdout", proc.stdout), daemon=True),
        threading.Thread(target=collect, args=(1, "stderr", proc.stderr), daemon=True),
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


def _run_with_tree_kill(command, cwd, timeout, env=None):
    if os.name == "nt":
        flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        return _run_bounded(command, timeout, cwd=cwd, shell=True, creationflags=flags, env=env)
    return _run_bounded(
        command, timeout, cwd=cwd, shell=True, start_new_session=True, env=env
    )

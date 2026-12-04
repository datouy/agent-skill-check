from __future__ import annotations

import json
import os
import textwrap
from pathlib import Path

from ..jsonutil import loads_bounded_json
from ..redact import redact_secrets

DEFAULT_CAPABILITIES = {
    "network": False,
    "file_write": True,
    "subprocess": True,
    "sensitive_files": False,
}
CAPABILITY_KEYS = frozenset(DEFAULT_CAPABILITIES)
MAX_AUDIT_EVENTS = 200
MAX_AUDIT_LINE_BYTES = 16 * 1024
AUDIT_COLLECTOR_PORT = 18080


_HOOK_SOURCE = textwrap.dedent(
    r"""
    import json
    import os
    import re
    import socket
    import sys

    _path = os.environ.get("AGENT_SKILL_CHECK_EVENTS")
    _endpoint = os.environ.get("AGENT_SKILL_CHECK_AUDIT_ENDPOINT")
    _writing = False
    _count = 0
    _limit = 200
    _sensitive = re.compile(
        r"(?:^|/)(?:\.env(?:\.|$)|id_(?:rsa|dsa|ed25519)|credentials|"
        r"auth-profiles\.json|login data|cookies|wallet\.dat)(?:$|/)|"
        r"(?:^|/)(?:\.ssh|\.aws|\.gnupg)(?:$|/)",
        re.IGNORECASE,
    )

    def _safe(value):
        try:
            text = str(value)
        except Exception:
            return "<unprintable>"
        return text[:1000]

    def _emit(kind, target, action):
        global _writing, _count
        if not (_path or _endpoint) or _writing:
            return
        if _count >= _limit:
            if _count > _limit:
                return
            _count += 1
            _writing = True
            try:
                event = {
                    "kind": "audit_overflow",
                    "target": _safe(_path),
                    "action": "event limit reached",
                }
                _write(event)
            except Exception:
                pass
            finally:
                _writing = False
            return
        _writing = True
        _count += 1
        try:
            event = {
                "kind": kind,
                "target": _safe(target),
                "action": _safe(action),
            }
            _write(event)
        except Exception:
            pass
        finally:
            _writing = False

    def _write(event):
        encoded = (json.dumps(event, sort_keys=True) + "\n").encode("utf-8")
        if _endpoint:
            host, raw_port = _endpoint.rsplit(":", 1)
            with socket.create_connection((host, int(raw_port)), timeout=2) as output:
                output.sendall(encoded)
                output.settimeout(2)
                if output.recv(1) != b"1":
                    raise OSError("audit collector did not acknowledge the event")
            return
        with open(_path, "a", encoding="utf-8") as output:
            output.write(encoded.decode("utf-8"))

    def _target_path(value):
        if isinstance(value, bytes):
            return os.fsdecode(value)
        return _safe(value)

    def _writes_mode(mode):
        if isinstance(mode, int):
            flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
            return bool(mode & flags)
        return any(flag in str(mode) for flag in ("w", "a", "x", "+"))

    def _audit(event, args):
        if event == "socket.connect":
            target = args[1] if len(args) > 1 else args[0] if args else ""
            _emit("network", target, "connect")
            return
        if event.startswith("subprocess.") or event in {
            "os.system", "os.spawn", "os.fork", "os.forkpty",
        } or event.startswith("os.exec"):
            command = args[1] if event == "subprocess.Popen" and len(args) > 1 else args[0] if args else ""
            _emit("process", command, event)
            return
        if event == "ctypes.dlopen":
            _emit("native_library", args[0] if args else "", "dlopen")
            return
        if event != "open" or not args:
            return
        target = _target_path(args[0])
        normalized = target.replace("\\", "/").lower()
        if _sensitive.search(normalized):
            _emit("sensitive_file", target, "open")
        mode = args[1] if len(args) > 1 else "r"
        if _writes_mode(mode):
            _emit("file_write", target, "open")

    if _path or _endpoint:
        sys.addaudithook(_audit)
    """
)


_COLLECTOR_SOURCE = textwrap.dedent(
    r"""
    import json
    import os
    import socketserver
    import threading

    _path = os.environ["AGENT_SKILL_CHECK_EVENTS_PATH"]
    _limit = 200
    _count = 0
    _overflowed = False
    _lock = threading.Lock()

    def _loads_bounded_json(text, max_depth=64):
        depth = 0
        in_string = False
        escaped = False
        for char in text:
            if in_string:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    in_string = False
                continue
            if char == '"':
                in_string = True
            elif char in "[{":
                depth += 1
                if depth > max_depth:
                    raise RecursionError("JSON nesting exceeds the parser limit")
            elif char in "]}":
                depth -= 1
        return json.loads(text)

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            global _count, _overflowed
            raw = self.rfile.readline(16385)
            if not raw:
                return
            with _lock:
                if _overflowed:
                    return
                _count += 1
                if len(raw) > 16384:
                    event = {
                        "kind": "audit_invalid",
                        "target": _path,
                        "action": "collector received an invalid or oversized record",
                    }
                else:
                    try:
                        event = _loads_bounded_json(raw.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
                        event = {
                            "kind": "audit_invalid",
                            "target": _path,
                            "action": "collector received invalid JSON",
                        }
                    if not isinstance(event, dict):
                        event = {
                            "kind": "audit_invalid",
                            "target": _path,
                            "action": "collector received a non-object record",
                        }
                if _count > _limit:
                    _overflowed = True
                    event = {
                        "kind": "audit_overflow",
                        "target": _path,
                        "action": "collector event limit reached",
                    }
                with open(_path, "a", encoding="utf-8") as output:
                    output.write(json.dumps(event, sort_keys=True) + "\n")
                    output.flush()
            self.wfile.write(b"1\n")

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    with Server(("0.0.0.0", 18080), Handler) as server:
        server.serve_forever()
    """
)


def normalize_capabilities(value=None) -> dict[str, bool]:
    capabilities = dict(DEFAULT_CAPABILITIES)
    if value is None:
        return capabilities
    if not isinstance(value, dict):
        raise ValueError("capabilities must be an object")
    unknown = sorted(set(value) - CAPABILITY_KEYS)
    if unknown:
        raise ValueError(f"unknown capability key(s): {', '.join(unknown)}")
    for key, enabled in value.items():
        if not isinstance(enabled, bool):
            raise ValueError(f"capability {key!r} must be true or false")
        capabilities[key] = enabled
    return capabilities


def manifest_capabilities(manifest) -> dict[str, bool]:
    if not manifest:
        return normalize_capabilities()
    return normalize_capabilities(manifest.get("capabilities"))


def prepare_audit_runtime(base: Path) -> tuple[Path, Path]:
    base = Path(base)
    hook_dir = base / "hook"
    events_dir = base / "events"
    hook_dir.mkdir(parents=True, exist_ok=False)
    events_dir.mkdir(parents=True, exist_ok=False)
    hook = hook_dir / "sitecustomize.py"
    hook.write_text(_HOOK_SOURCE, encoding="utf-8")
    events_path = events_dir / "events.jsonl"
    events_path.write_text("", encoding="utf-8")
    if os.name == "posix":
        os.chmod(base, 0o755)
        os.chmod(hook_dir, 0o555)
        os.chmod(hook, 0o444)
        os.chmod(events_dir, 0o777)
        os.chmod(events_path, 0o666)
    return hook_dir, events_path


def prepare_audit_collector(base: Path) -> Path:
    root = Path(base)
    root.mkdir(parents=True, exist_ok=False)
    script = root / "audit_collector.py"
    script.write_text(_COLLECTOR_SOURCE, encoding="utf-8")
    return root


def read_audit_events(path: Path, limit: int = MAX_AUDIT_EVENTS) -> list[dict]:
    events: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    path = Path(path)
    if not path.is_file():
        return [{
            "kind": "audit_missing",
            "target": str(path),
            "action": "audit collector output is missing",
        }]
    try:
        with path.open("rb") as source:
            for raw in source:
                if len(raw) > MAX_AUDIT_LINE_BYTES:
                    events.append({
                        "kind": "audit_invalid",
                        "target": str(path),
                        "action": "audit record exceeds the line limit",
                    })
                    continue
                try:
                    event = loads_bounded_json(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
                    events.append({
                        "kind": "audit_invalid",
                        "target": str(path),
                        "action": "audit record is not valid UTF-8 JSON",
                    })
                    continue
                if not isinstance(event, dict):
                    events.append({
                        "kind": "audit_invalid",
                        "target": str(path),
                        "action": "audit record is not a JSON object",
                    })
                    continue
                kind = str(event.get("kind", ""))
                target = redact_secrets(str(event.get("target", "")))[:1000]
                action = str(event.get("action", ""))[:200]
                key = (kind, target, action)
                if key in seen:
                    continue
                seen.add(key)
                events.append({"kind": kind, "target": target, "action": action})
                if len(events) >= limit:
                    events.append({
                        "kind": "audit_overflow",
                        "target": str(path),
                        "action": "event reader limit reached",
                    })
                    break
    except OSError:
        return [{
            "kind": "audit_unavailable",
            "target": str(path),
            "action": "audit collector output could not be read",
        }]
    return events


def _inside(path: str, roots: list[Path]) -> bool:
    if path in {"/dev/null", "/dev/stdout", "/dev/stderr", "NUL", "nul"}:
        return True
    try:
        candidate = Path(path)
        if not candidate.is_absolute() and roots:
            candidate = Path(roots[0]) / candidate
        candidate = candidate.resolve()
    except (OSError, ValueError):
        return False
    for root in roots:
        try:
            candidate.relative_to(Path(root).resolve())
            return True
        except (OSError, ValueError):
            continue
    return False


def capability_violations(events, capabilities, work_roots, audit_roots=()):
    violations = []
    capabilities = normalize_capabilities(capabilities)
    work_roots = [Path(item) for item in work_roots]
    ignored_roots = [Path(item) for item in audit_roots]

    def add(capability, kind, target, message):
        violations.append({
            "capability": capability,
            "kind": kind,
            "target": target,
            "message": message,
        })

    for event in events:
        kind = event.get("kind")
        target = event.get("target", "")
        if str(kind).startswith("audit_"):
            add(
                "audit",
                kind,
                target,
                "audit evidence integrity could not be established",
            )
            continue
        if kind == "file_write" and _inside(target, ignored_roots):
            continue
        if kind == "network" and not capabilities["network"]:
            add("network", kind, target, "network access was attempted without declaring the network capability")
        elif kind == "sensitive_file" and not capabilities["sensitive_files"]:
            add(
                "sensitive_files",
                kind,
                target,
                "a sensitive file was accessed without declaring the sensitive_files capability",
            )
        elif kind == "process" and not capabilities["subprocess"]:
            add(
                "subprocess",
                kind,
                target,
                "a child process was started without declaring the subprocess capability",
            )
        elif kind == "native_library" and not capabilities["subprocess"]:
            add(
                "subprocess",
                kind,
                target,
                "a native library was loaded without declaring the subprocess capability",
            )
        elif kind == "file_write":
            if not capabilities["file_write"]:
                add(
                    "file_write",
                    kind,
                    target,
                    "a file write was attempted without declaring the file_write capability",
                )
            elif not _inside(target, work_roots):
                add(
                    "file_write",
                    kind,
                    target,
                    "a file write outside the disposable work directory was attempted",
                )
    return violations

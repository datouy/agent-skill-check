from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path

from ..jsonutil import loads_bounded_json

MAX_CACHE_ENTRY_BYTES = 2 * 1024 * 1024


class ScanCache:
    def __init__(self, root: str | Path):
        self.root = Path(root).expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.key_path = self.root / ".key"
        if self.key_path.exists():
            key = self.key_path.read_bytes()
        else:
            key = os.urandom(32)
            self.key_path.write_bytes(key)
            try:
                self.key_path.chmod(0o600)
            except OSError:
                pass
        if len(key) != 32:
            raise ValueError("cache key is corrupt")
        self._key = key

    def _entry_path(self, key: str) -> Path:
        return self.root / key[:2] / (key + ".json")

    def _mac(self, key: str, payload: dict) -> str:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(self._key, key.encode("ascii") + b"\0" + body, hashlib.sha256).hexdigest()

    def get(self, key: str) -> list[dict] | None:
        path = self._entry_path(key)
        try:
            if path.stat().st_size > MAX_CACHE_ENTRY_BYTES:
                return None
            data = loads_bounded_json(path.read_text(encoding="utf-8"))
            payload = data["payload"]
            mac = data["mac"]
            if not isinstance(payload, dict) or not isinstance(mac, str):
                return None
            if not hmac.compare_digest(mac, self._mac(key, payload)):
                return None
            findings = payload.get("findings")
            return findings if isinstance(findings, list) else None
        except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
            return None

    def put(self, key: str, findings: list[dict]) -> None:
        payload = {"findings": findings}
        data = {"version": 1, "payload": payload, "mac": self._mac(key, payload)}
        body = json.dumps(data, ensure_ascii=False, sort_keys=True).encode("utf-8")
        if len(body) > MAX_CACHE_ENTRY_BYTES:
            return
        path = self._entry_path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(".tmp")
        temporary.write_bytes(body)
        temporary.replace(path)

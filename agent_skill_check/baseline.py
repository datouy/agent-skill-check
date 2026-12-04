from __future__ import annotations

import json
import re
from pathlib import Path

from .jsonutil import loads_bounded_json

MAX_BASELINE_BYTES = 10 * 1024 * 1024
MAX_BASELINE_FINGERPRINTS = 100_000
FINGERPRINT_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def load_baseline(path: str | Path) -> set[str]:
    baseline_path = Path(path).expanduser().resolve()
    if not baseline_path.is_file():
        raise ValueError(f"baseline file not found: {baseline_path}")
    if baseline_path.stat().st_size > MAX_BASELINE_BYTES:
        raise ValueError(f"baseline exceeds {MAX_BASELINE_BYTES} bytes")
    try:
        data = loads_bounded_json(baseline_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"cannot load baseline {baseline_path}: {exc}") from exc
    if isinstance(data, list):
        values = data
    elif isinstance(data, dict) and isinstance(data.get("fingerprints"), list):
        values = data["fingerprints"]
    elif isinstance(data, dict) and isinstance(data.get("scan"), dict):
        scan = data["scan"]
        values = [
            item.get("fingerprint")
            for key in ("findings", "accepted_findings")
            for item in scan.get(key, [])
            if isinstance(item, dict)
        ]
    else:
        raise ValueError(
            "baseline must be a result object, a fingerprint array, or a "
            "JSON object with a fingerprints array"
        )
    if len(values) > MAX_BASELINE_FINGERPRINTS:
        raise ValueError(
            f"baseline contains more than {MAX_BASELINE_FINGERPRINTS} fingerprints"
        )
    fingerprints = set()
    for value in values:
        if not isinstance(value, str) or not FINGERPRINT_RE.fullmatch(value):
            raise ValueError(f"invalid baseline fingerprint: {value!r}")
        fingerprints.add(value)
    return fingerprints

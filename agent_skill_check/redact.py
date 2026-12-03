from __future__ import annotations

import re

_SECRET_VALUE_RE = re.compile(
    r"(?i)((?:api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|password|passwd)"
    r"\s*[:=]\s*[\"']?)([^\"'\s,;]{4,})"
)
_PROVIDER_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{16,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[A-Z0-9]{16})(?![A-Za-z0-9_])"
)


def redact_secrets(text: str) -> str:
    text = _SECRET_VALUE_RE.sub(r"\1<redacted>", text)
    return _PROVIDER_TOKEN_RE.sub("<redacted>", text)

from __future__ import annotations

import re

_FRONTMATTER_RE = re.compile(
    r"\A---[ \t]*\n(.*?)\n---[ \t]*(?:\n|\Z)",
    re.DOTALL,
)
_KEY_RE = re.compile(r"^([A-Za-z0-9_-]+):(?:[ \t]*(.*))?$")


def _valid_quoted_value(value):
    if not value:
        return True
    if value[0] == '"':
        return len(value) >= 2 and value[-1] == '"' and not value.endswith('\\"')
    if value[0] == "'":
        return len(value) >= 2 and value[-1] == "'"
    return True


def parse_frontmatter(text):
    m = _FRONTMATTER_RE.match(text)
    if not m:
        return None
    body = m.group(1)
    data = {}
    lines = body.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        i += 1
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if raw[:1] in (" ", "\t"):
            continue
        match = _KEY_RE.match(raw)
        if not match:
            return None
        key = match.group(1)
        value = (match.group(2) or "").strip()
        if key in data:
            return None
        if not _valid_quoted_value(value):
            return None
        if value in {">", "| ".strip(), ">-", ">+", "|-", "|+"}:
            block = []
            while i < len(lines):
                continuation = lines[i]
                if continuation.strip() and continuation[:1] not in (" ", "\t"):
                    break
                block.append(continuation.strip())
                i += 1
            value = " ".join(part for part in block if part).strip()
        elif value[:1] in ('"', "'"):
            value = value[1:-1]
        data[key] = value
    return data


def strip_frontmatter(text):
    m = _FRONTMATTER_RE.match(text)
    if not m:
        return text
    return text[m.end():]

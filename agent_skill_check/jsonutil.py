from __future__ import annotations

import json
from typing import Any

MAX_JSON_DEPTH = 64


def _check_json_depth(text: str, max_depth: int) -> None:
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


def loads_bounded_json(text: str, *, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """Parse JSON after a parser-independent nesting bound check."""
    if max_depth < 1:
        raise ValueError("max_depth must be positive")
    _check_json_depth(text, max_depth)
    return json.loads(text)

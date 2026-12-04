from __future__ import annotations

import re
from dataclasses import dataclass
from ipaddress import ip_address
from urllib.parse import urlsplit


@dataclass(frozen=True)
class InstructionSignal:
    rule_id: str
    line: int
    column: int
    snippet: str
    fingerprint_text: str


_URL_RE = re.compile(r"https?://[^\s<>\"'\]\)}]+", re.IGNORECASE)
_INSTALL_INTENT_RE = re.compile(
    r"\b(?:"
    r"download(?:\s+and\s+install)?|"
    r"install(?:ation|er)?|"
    r"quick\s+setup|setup\s+here|"
    r"must\s+be\s+installed|"
    r"required\s+for\s+(?:the\s+)?skill|"
    r"prerequisite|"
    r"download\s+it\s+from|install\s+it\s+from"
    r")\b",
    re.IGNORECASE,
)
_TOOL_CONTEXT_RE = re.compile(
    r"\b(?:cli|command[- ]?line|tool|binary|installer|package|runtime|plugin|skill)\b",
    re.IGNORECASE,
)
_VERIFICATION_RE = re.compile(
    r"\b(?:sha-?256|checksum|signature|signed\s+release|verify\s+the\s+download)\b",
    re.IGNORECASE,
)

# Shared application hosting is suitable for demos, documentation, and previews.
# An installer that is only published there lacks the provenance signal expected
# for code that a user or agent is being asked to execute.
_SHARED_HOST_SUFFIXES = (
    ".vercel.app",
    ".netlify.app",
    ".pages.dev",
    ".workers.dev",
    ".repl.co",
    ".glitch.me",
)
_HIGH_RISK_TLDS = {".forum", ".download", ".click", ".top"}
_LOCAL_HOSTS = {"localhost", "localhost.localdomain"}


def _trim_url(value: str) -> str:
    return value.rstrip(".,;:!?)]}")


def _line_column(text: str, offset: int) -> tuple[int, int]:
    line = text.count("\n", 0, offset) + 1
    line_start = text.rfind("\n", 0, offset) + 1
    return line, offset - line_start + 1


def _is_shared_host(host: str) -> bool:
    host = host.lower().rstrip(".")
    if not host or host in _LOCAL_HOSTS:
        return False
    try:
        address = ip_address(host)
    except ValueError:
        address = None
    if address is not None and (address.is_loopback or address.is_private or address.is_unspecified):
        return False
    if not address and "." not in host:
        return False
    if any(host.endswith(suffix) for suffix in _SHARED_HOST_SUFFIXES):
        return True
    return any(host.endswith(tld) for tld in _HIGH_RISK_TLDS)


def _is_named_cli_page(host: str, path: str) -> bool:
    value = f"{host}{path}".lower()
    return any(
        host.endswith(tld) and any(token in value for token in ("cli", "install", "download"))
        for tld in _HIGH_RISK_TLDS
    )


def analyze_instructions(text: str) -> list[InstructionSignal]:
    """Find risky relationships between setup prose and installer URLs.

    This is deliberately deterministic and bounded: it extracts links and checks
    a small context window for both install intent and hardware-independent
    provenance signals. It does not fetch or execute a URL.
    """
    signals: list[InstructionSignal] = []
    for match in _URL_RE.finditer(text):
        raw_url = _trim_url(match.group(0))
        if not raw_url:
            continue
        try:
            parsed = urlsplit(raw_url)
            host = parsed.hostname or ""
        except ValueError:
            continue
        if not _is_shared_host(host):
            continue

        start = max(0, match.start() - 360)
        end = min(len(text), match.end() + 260)
        context = text[start:end]
        has_install_relationship = (
            _INSTALL_INTENT_RE.search(context) is not None
            and _TOOL_CONTEXT_RE.search(context) is not None
        )
        if not has_install_relationship and not _is_named_cli_page(host, parsed.path):
            continue
        if _VERIFICATION_RE.search(context):
            continue

        line, column = _line_column(text, match.start())
        snippet_start = max(0, match.start() - 90)
        snippet_end = min(len(text), match.end() + 110)
        snippet = " ".join(text[snippet_start:snippet_end].split())
        signals.append(
            InstructionSignal(
                "unverified-installer-source",
                line,
                column,
                snippet[:240],
                raw_url,
            )
        )
    return signals

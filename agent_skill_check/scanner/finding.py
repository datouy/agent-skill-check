from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


_SEVERITY_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def severity_rank(sev: Severity) -> int:
    return _SEVERITY_RANK[sev]


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    message: str
    file: str
    line: int
    column: int
    snippet: str = ""
    recommendation: str = ""
    fingerprint_text: str = ""

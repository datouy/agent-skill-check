from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .jsonutil import loads_bounded_json
from .scanner.rules import Rule

LOCK_SCHEMA_VERSION = "1.0"
LOCK_PATH = Path(__file__).with_name("rules.lock.json")


def _rule_record(rule: Rule) -> dict:
    return {
        "id": rule.id,
        "version": rule.version,
        "status": rule.status,
        "confidence": rule.confidence,
        "severity": rule.severity.value,
        "patterns": list(rule.patterns),
        "targets": list(rule.targets),
    }


def rules_digest(rules: list[Rule]) -> str:
    records = sorted((_rule_record(rule) for rule in rules), key=lambda item: item["id"])
    body = json.dumps(records, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(body.encode("utf-8")).hexdigest()


def build_rule_lock(rules: list[Rule], source: str, reviewed_by: list[str]) -> dict:
    records = sorted((_rule_record(rule) for rule in rules), key=lambda item: item["id"])
    return {
        "schema_version": LOCK_SCHEMA_VERSION,
        "source": source,
        "digest": rules_digest(rules),
        "rule_count": len(records),
        "reviewed_by": sorted(set(reviewed_by)),
        "rules": [
            {
                "id": item["id"],
                "version": item["version"],
                "status": item["status"],
                "confidence": item["confidence"],
                "severity": item["severity"],
            }
            for item in records
        ],
    }


def verify_rule_lock(manifest: dict, rules: list[Rule]) -> list[str]:
    errors = []
    if manifest.get("schema_version") != LOCK_SCHEMA_VERSION:
        errors.append("unsupported rule lock schema version")
    expected = manifest.get("digest")
    actual = rules_digest(rules)
    if expected != actual:
        errors.append(f"rule digest mismatch: expected {expected}, got {actual}")
    expected_count = manifest.get("rule_count")
    if expected_count != len(rules):
        errors.append(f"rule count mismatch: expected {expected_count}, got {len(rules)}")
    manifest_ids = {
        item.get("id")
        for item in manifest.get("rules", [])
        if isinstance(item, dict)
    }
    rule_ids = {rule.id for rule in rules}
    if manifest_ids != rule_ids:
        errors.append("rule lock identifiers do not match the loaded rule set")
    return errors


def load_bundled_rule_lock() -> dict:
    return loads_bounded_json(LOCK_PATH.read_text(encoding="utf-8"))

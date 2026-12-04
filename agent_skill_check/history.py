from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from .jsonutil import loads_bounded_json
from .scanner.finding import Severity

MAX_RESULT_BYTES = 20 * 1024 * 1024
MAX_RESULTS = 5000


def _result_files(paths: list[str | Path], max_results: int) -> list[Path]:
    files: list[Path] = []
    for raw in paths:
        path = Path(raw).expanduser().resolve()
        if path.is_file():
            files.append(path)
            continue
        if not path.is_dir():
            raise ValueError(f"history input not found: {path}")
        for candidate in path.rglob("*.json"):
            if candidate.is_file() and not any(
                part.startswith(".") for part in candidate.relative_to(path).parts
            ):
                files.append(candidate.resolve())
                if len(files) > max_results:
                    break
        if len(files) > max_results:
            break
    unique = sorted(set(files))
    if len(unique) > max_results:
        raise ValueError(f"history contains more than {max_results} JSON files")
    return unique


def _load_result(path: Path) -> dict:
    if path.stat().st_size > MAX_RESULT_BYTES:
        raise ValueError(f"result exceeds {MAX_RESULT_BYTES} bytes: {path}")
    try:
        data = loads_bounded_json(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"cannot load result {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"result is not a JSON object: {path}")
    if data.get("action") not in {"scan", "test", "verify"}:
        raise ValueError(f"result has an unsupported action: {path}")
    if data.get("verdict") not in {"PASS", "FAIL"}:
        raise ValueError(f"result has an unsupported verdict: {path}")
    return data


def build_history(inputs: list[str | Path], max_results: int = MAX_RESULTS) -> dict:
    paths = _result_files(inputs, max_results)
    observations = []
    for path in paths:
        data = _load_result(path)
        scan = cast(
            dict[str, Any], data.get("scan") if isinstance(data.get("scan"), dict) else {}
        )
        active = scan.get("findings", []) if isinstance(scan.get("findings", []), list) else []
        accepted = (
            scan.get("accepted_findings", [])
            if isinstance(scan.get("accepted_findings", []), list)
            else []
        )
        severity_counts: Counter[str] = Counter()
        rule_counts: Counter[str] = Counter()
        for item in [*active, *accepted]:
            if not isinstance(item, dict):
                continue
            severity = item.get("severity")
            rule_id = item.get("rule_id")
            if severity in {member.value for member in Severity}:
                severity_counts[str(severity)] += 1
            if isinstance(rule_id, str) and rule_id:
                rule_counts[rule_id] += 1
        timestamp = datetime.fromtimestamp(
            path.stat().st_mtime, tz=UTC
        ).isoformat().replace("+00:00", "Z")
        policy = cast(
            dict[str, Any], data.get("policy") if isinstance(data.get("policy"), dict) else {}
        )
        tool = cast(dict[str, Any], data.get("tool") or {})
        observations.append({
            "path": str(path),
            "timestamp": timestamp,
            "action": data["action"],
            "verdict": data["verdict"],
            "complete": bool(data.get("complete")),
            "exit_code": data.get("exit_code"),
            "tool_version": tool.get("version"),
            "policy_hash": data.get("policy_hash"),
            "fail_on": policy.get("fail_on"),
            "findings": len(active),
            "accepted": len(accepted),
            "blocking": int(scan.get("blocking", 0) or 0),
            "errors": len(scan.get("errors", []) or []),
            "severity_counts": dict(severity_counts),
            "rule_ids": sorted(rule_counts),
        })
    observations.sort(key=lambda item: (item["timestamp"], item["path"]))
    verdicts = Counter(item["verdict"] for item in observations)
    rules = Counter(
        rule_id for item in observations for rule_id in item["rule_ids"]
    )
    first = observations[0] if observations else None
    last = observations[-1] if observations else None
    return {
        "schema_version": "1.0",
        "results": observations,
        "summary": {
            "runs": len(observations),
            "pass": verdicts["PASS"],
            "fail": verdicts["FAIL"],
            "incomplete": sum(not item["complete"] for item in observations),
            "first_timestamp": first["timestamp"] if first else None,
            "last_timestamp": last["timestamp"] if last else None,
            "blocking_delta": (
                last["blocking"] - first["blocking"] if first and last else 0
            ),
            "top_rules": dict(rules.most_common(10)),
        },
    }


def render_history_text(history: dict) -> str:
    summary = history["summary"]
    lines = [
        "agent-skill-check history",
        f"Runs: {summary['runs']}  PASS: {summary['pass']}  "
        f"FAIL: {summary['fail']}  incomplete: {summary['incomplete']}",
        f"Blocking delta: {summary['blocking_delta']:+d}",
    ]
    if summary["top_rules"]:
        lines.append("Top rules: " + ", ".join(
            f"{rule}={count}" for rule, count in summary["top_rules"].items()
        ))
    lines.extend(["", "Verdict  Findings  Blocking  Action  Timestamp"])
    for item in history["results"]:
        lines.append(
            f"{item['verdict']:<8} {item['findings']:>8} {item['blocking']:>9}  "
            f"{item['action']:<7} {item['timestamp']}"
        )
    return "\n".join(lines)

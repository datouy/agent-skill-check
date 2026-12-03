from __future__ import annotations

import json


_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def render_json(result: dict) -> str:
    return json.dumps(result, ensure_ascii=False, indent=2)


def _scan_lines(scan: dict) -> list[str]:
    lines = [
        f"Safety scan: {scan.get('status', 'INCOMPLETE')} "
        f"({len(scan.get('findings', []))} finding(s), {len(scan.get('errors', []))} error(s))",
    ]
    findings = sorted(
        scan.get("findings", []),
        key=lambda item: (_SEVERITY_ORDER.get(item.get("severity"), 99), item.get("file", ""), item.get("line", 0)),
    )
    for finding in findings:
        lines.append(
            f"  [{finding['severity']}] {finding['rule_id']}  "
            f"{finding['file']}:{finding['line']}:{finding['column']}"
        )
        lines.append(f"      {finding.get('message', '')}")
        if finding.get("recommendation"):
            lines.append(f"      fix: {finding['recommendation']}")
    for error in scan.get("errors", []):
        lines.append(f"  [ERROR] {error.get('path')}: {error.get('error')}")
    return lines


def _structure_lines(structure: dict) -> list[str]:
    lines = [
        f"Structure: {structure.get('status')} "
        f"({structure.get('passed', 0)}/{structure.get('total', 0)} checks)",
    ]
    for check in structure.get("checks", []):
        lines.append(f"  [{'PASS' if check.get('ok') else 'FAIL'}] {check.get('label')}")
    return lines


def _behavior_lines(behavior: dict) -> list[str]:
    lines = [
        f"Behavior: {behavior.get('status')} "
        f"({behavior.get('passed', 0)}/{behavior.get('defined', 0)} declared tests passed, "
        f"sandbox={behavior.get('sandbox')})",
    ]
    for error in behavior.get("errors", []):
        lines.append(f"  [ERROR] {error}")
    for test in behavior.get("tests", []):
        status = "PASS" if test.get("passed") else ("SKIP" if test.get("skipped") else "FAIL")
        lines.append(f"  [{status}] {test.get('name', 'unnamed')}")
        if test.get("reason"):
            lines.append(f"      {test['reason']}")
    return lines


def render_text(result: dict) -> str:
    policy = result.get("policy") or {}
    source = policy.get("source") or "built-in defaults"
    target = result.get("target")
    if isinstance(target, list):
        target = ", ".join(target)
    lines = [
        f"agent-skill-check {result.get('tool', {}).get('version', '')} - {result.get('action')}",
        "=" * 58,
        f"Target: {target}",
        f"Policy: {source}",
        f"Gate: fail at {policy.get('fail_on')}, pass score {policy.get('pass_score')}",
    ]
    if "scan" in result:
        lines.append("")
        lines.extend(_scan_lines(result["scan"]))
    if "structure" in result:
        lines.append("")
        lines.extend(_structure_lines(result["structure"]))
    if "behavior" in result:
        lines.append("")
        lines.extend(_behavior_lines(result["behavior"]))
    if "score" in result:
        score = result["score"]
        lines.extend([
            "",
            f"Score: {score['total']}/100 "
            f"(structure={score['structure']}, safety={score['safety']}, tests={score['tests']})",
        ])
    sandbox = (policy.get("sandbox") or {}).get("backend")
    if result.get("action") in {"test", "verify"} and sandbox != "docker":
        lines.extend(["", f"WARNING: sandbox backend {sandbox!r} is not container isolation."])
    if result.get("reasons"):
        lines.extend(["", "Reasons:"])
        lines.extend(f"  - {reason}" for reason in result["reasons"])
    lines.extend([
        "",
        f"Final verdict: {result.get('verdict')} "
        f"(complete={str(result.get('complete')).lower()}, exit={result.get('exit_code')})",
    ])
    return "\n".join(lines)


def error_result(action: str, target: str | None, message: str, version: str) -> dict:
    return {
        "schema_version": "1.0",
        "tool": {"name": "agent-skill-check", "version": version},
        "action": action,
        "target": target,
        "verdict": "FAIL",
        "complete": False,
        "exit_code": 2,
        "reasons": [message],
    }

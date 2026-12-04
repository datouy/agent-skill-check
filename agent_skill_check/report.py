from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}
_SECURITY_SEVERITY = {
    "CRITICAL": "9.5",
    "HIGH": "8.0",
    "MEDIUM": "5.5",
    "LOW": "3.0",
    "INFO": "0.0",
}


def render_json(result: dict) -> str:
    return json.dumps(result, ensure_ascii=False, indent=2)


def _artifact_uri(finding: dict, result: dict) -> str:
    relative = str(finding.get("file", "")).replace("\\", "/")
    target = finding.get("target")
    if target is None and isinstance(result.get("target"), str):
        target = result["target"]
    if target:
        target_path = Path(target)
        try:
            if target_path.is_dir():
                return f"{target_path.name}/{relative}".lstrip("./")
        except OSError:
            pass
    return relative


def _rule_descriptor(rule_id: str, severity: str) -> dict:
    return {
        "id": rule_id,
        "name": rule_id.replace("-", " ").title(),
        "shortDescription": {"text": rule_id},
        "defaultConfiguration": {"level": _SARIF_LEVEL.get(severity, "warning")},
        "properties": {
            "tags": ["security"],
            "security-severity": _SECURITY_SEVERITY.get(severity, "5.0"),
        },
    }


def render_sarif(result: dict) -> str:
    findings: list[dict[str, Any]] = []
    scan = result.get("scan") or {}
    findings.extend(scan.get("findings", []))
    findings.extend(scan.get("accepted_findings", []))

    rules: list[dict[str, Any]] = []
    rule_indices: dict[str, int] = {}

    def ensure_rule(rule_id: str, severity: str) -> int:
        if rule_id not in rule_indices:
            rule_indices[rule_id] = len(rules)
            rules.append(_rule_descriptor(rule_id, severity))
        return rule_indices[rule_id]

    results: list[dict[str, Any]] = []
    for finding in findings:
        severity = finding.get("severity", "MEDIUM")
        rule_index = ensure_rule(finding.get("rule_id", "unknown"), severity)
        item = {
            "ruleId": finding.get("rule_id", "unknown"),
            "ruleIndex": rule_index,
            "level": _SARIF_LEVEL.get(severity, "warning"),
            "message": {"text": finding.get("message", "")},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _artifact_uri(finding, result)},
                    "region": {
                        "startLine": max(1, int(finding.get("line", 1))),
                        "startColumn": max(1, int(finding.get("column", 1))),
                        "snippet": {"text": finding.get("snippet", "")},
                    },
                },
            }],
            "partialFingerprints": {
                "agentSkillCheck/v1": finding.get("fingerprint", ""),
            },
            "properties": {
                "severity": severity,
                "recommendation": finding.get("recommendation", ""),
                "accepted": "accepted_by" in finding,
            },
        }
        accepted = finding.get("accepted_by")
        if accepted:
            item["suppressions"] = [{
                "kind": "external",
                "justification": (
                    f"{accepted.get('owner', 'owner')}: "
                    f"{accepted.get('reason', 'accepted')} "
                    f"(expires {accepted.get('expires', 'unknown')})"
                ),
            }]
        results.append(item)

    for error in scan.get("errors", []):
        rule_index = ensure_rule("scan-error", "HIGH")
        results.append({
            "ruleId": "scan-error",
            "ruleIndex": rule_index,
            "level": "error",
            "message": {"text": error.get("error", "scan did not complete")},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": str(error.get("path", "")).replace("\\", "/"),
                    },
                },
            }],
        })

    structure = result.get("structure") or {}
    for check in structure.get("checks", []):
        if check.get("ok"):
            continue
        rule_index = ensure_rule("structure-check", "MEDIUM")
        results.append({
            "ruleId": "structure-check",
            "ruleIndex": rule_index,
            "level": "error",
            "message": {
                "text": f"Structure check failed: {check.get('label', 'unknown')}",
            },
        })

    behavior = result.get("behavior") or {}
    for test in behavior.get("tests", []):
        if test.get("passed"):
            continue
        rule_index = ensure_rule("behavior-check", "MEDIUM")
        reason = test.get("reason") or "declared behavior did not pass"
        results.append({
            "ruleId": "behavior-check",
            "ruleIndex": rule_index,
            "level": "error" if not test.get("skipped") else "warning",
            "message": {
                "text": f"Behavior test {test.get('name', 'unnamed')}: {reason}",
            },
            "properties": {
                "skipped": bool(test.get("skipped")),
                "sandbox": test.get("sandbox"),
            },
        })

    run = {
        "tool": {
            "driver": {
                "name": "agent-skill-check",
                "version": result.get("tool", {}).get("version", ""),
                "informationUri": "https://github.com/datouy/agent-skill-check",
                "rules": rules,
            },
        },
        "invocations": [{
            "executionSuccessful": bool(result.get("complete")),
            "properties": {
                "verdict": result.get("verdict"),
                "exitCode": result.get("exit_code"),
                "reasons": result.get("reasons", []),
            },
        }],
        "results": results,
        "properties": {
            "action": result.get("action"),
            "policyHash": result.get("policy_hash"),
            "acceptedFindings": len(scan.get("accepted_findings", [])),
            "expiredExceptions": scan.get("expired_exceptions", []),
            "unusedExceptions": scan.get("unused_exceptions", []),
        },
    }
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }
    return json.dumps(document, ensure_ascii=False, indent=2)


def render_junit(result: dict) -> str:
    suite = ElementTree.Element(
        "testsuite",
        {
            "name": "agent-skill-check",
            "tests": "0",
            "failures": "0",
            "errors": "0",
            "skipped": "0",
        },
    )
    tests = 0
    failures = 0
    errors = 0
    skipped = 0

    def add_case(name: str, *, failure: str | None = None, error: str | None = None,
                 skip: str | None = None) -> None:
        nonlocal tests, failures, errors, skipped
        tests += 1
        case = ElementTree.SubElement(suite, "testcase", {"classname": "agent-skill-check", "name": name})
        if failure is not None:
            failures += 1
            ElementTree.SubElement(case, "failure", {"message": failure})
        if error is not None:
            errors += 1
            ElementTree.SubElement(case, "error", {"message": error})
        if skip is not None:
            skipped += 1
            ElementTree.SubElement(case, "skipped", {"message": skip})

    scan = result.get("scan") or {}
    for finding in scan.get("findings", []):
        add_case(
            f"scan/{finding.get('rule_id', 'unknown')}/{finding.get('file', '')}:{finding.get('line', 1)}",
            failure=(
                f"{finding.get('severity', 'UNKNOWN')}: "
                f"{finding.get('message', finding.get('rule_id', 'finding'))}"
            ),
        )
    for item in scan.get("accepted_findings", []):
        add_case(
            f"scan/{item.get('rule_id', 'unknown')}",
            skip=str((item.get("accepted_by") or {}).get("reason", "accepted finding")),
        )
    for item in scan.get("errors", []):
        add_case(
            f"scan/error/{item.get('path', 'unknown')}",
            error=str(item.get("error", "scan did not complete")),
        )
    for item in (result.get("structure") or {}).get("checks", []):
        if not item.get("ok"):
            add_case(
                f"structure/{item.get('label', 'unknown')}",
                failure="required structure check failed",
            )
    behavior = result.get("behavior") or {}
    for item in behavior.get("tests", []):
        if item.get("passed"):
            continue
        if item.get("skipped"):
            add_case(
                f"behavior/{item.get('name', 'unnamed')}",
                skip=str(item.get("reason") or "behavior test skipped"),
            )
        else:
            add_case(
                f"behavior/{item.get('name', 'unnamed')}",
                failure=str(item.get("reason") or "declared behavior failed"),
            )
    if tests == 0:
        add_case(
            f"{result.get('action', 'check')}/verdict",
            failure=None if result.get("verdict") == "PASS" else "gate failed",
            error=(
                str((result.get("reasons") or ["gate incomplete"])[0])
                if result.get("complete") is False
                else None
            ),
        )
    suite.attrib.update({
        "tests": str(tests),
        "failures": str(failures),
        "errors": str(errors),
        "skipped": str(skipped),
    })
    properties = ElementTree.SubElement(suite, "properties")
    ElementTree.SubElement(
        properties,
        "property",
        {"name": "verdict", "value": str(result.get("verdict", "FAIL"))},
    )
    ElementTree.SubElement(
        properties,
        "property",
        {"name": "exit_code", "value": str(result.get("exit_code", 2))},
    )
    return ElementTree.tostring(suite, encoding="unicode", xml_declaration=True)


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
    accepted = scan.get("accepted_findings", [])
    if accepted:
        lines.append(f"Accepted findings: {len(accepted)}")
        for finding in accepted:
            accepted_by = finding.get("accepted_by", {})
            lines.append(
                f"  [ACCEPTED] {finding.get('rule_id')}  "
                f"{finding.get('file')}:{finding.get('line')}"
            )
            lines.append(
                "      "
                f"owner={accepted_by.get('owner')} "
                f"expires={accepted_by.get('expires')} "
                f"reason={accepted_by.get('reason')}"
            )
    expired = scan.get("expired_exceptions", [])
    if expired:
        lines.append(f"Expired exceptions: {len(expired)}")
        for item in expired:
            lines.append(
                f"  [EXPIRED] {item.get('rule')} "
                f"owner={item.get('owner')} expires={item.get('expires')}"
            )
    unused = scan.get("unused_exceptions", [])
    if unused:
        lines.append(f"Unused exceptions: {len(unused)}")
        for item in unused:
            lines.append(
                f"  [UNUSED] {item.get('rule')} "
                f"owner={item.get('owner')} expires={item.get('expires')}"
            )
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
    if result.get("action") in {"test", "verify"} and sandbox not in {"docker", "gvisor"}:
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

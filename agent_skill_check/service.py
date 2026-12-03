from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from pathlib import Path

from .config import LoadedPolicy, Policy
from .evaluator.checks import check_structure
from .evaluator.manifest import load_manifest
from .evaluator.runner import run_tests
from .evaluator.scoring import compute_score
from .scanner.finding import Severity, severity_rank
from .scanner.rules import load_rules
from .scanner.scanner import Scanner
from .version import __version__


def _is_link_like(path: Path) -> bool:
    is_junction = getattr(path, "is_junction", None)
    return path.is_symlink() or bool(is_junction and is_junction())


def _relative(path: str, root: Path) -> str:
    try:
        candidate = Path(path)
        if not candidate.is_absolute():
            return str(candidate)
        return os.path.relpath(candidate, root)
    except Exception:
        return path


def _base_result(action: str, target: Path, loaded: LoadedPolicy) -> dict:
    policy_data = loaded.policy.to_dict()
    policy_data.pop("source", None)
    policy_hash = hashlib.sha256(
        json.dumps(policy_data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return {
        "schema_version": "1.0",
        "tool": {"name": "agent-skill-check", "version": __version__},
        "action": action,
        "target": str(target),
        "policy": loaded.policy.to_dict(str(loaded.source) if loaded.source else None),
        "policy_hash": policy_hash,
    }


def _finish(result: dict, status: str, complete: bool, reasons: list[str]) -> dict:
    # Component engines may be INCOMPLETE, but the product contract exposes one
    # final decision. "Incomplete" is represented by complete=false and exit 2.
    result["verdict"] = "PASS" if status == "PASS" and complete else "FAIL"
    result["complete"] = complete
    result["reasons"] = reasons
    if not complete:
        result["exit_code"] = 2
    elif result["verdict"] == "PASS":
        result["exit_code"] = 0
    else:
        result["exit_code"] = 1
    return result


def _scan_component(target: Path, policy: Policy, rules_path=None, extra_ignore=()) -> dict:
    try:
        rules = load_rules(rules_path) if rules_path else load_rules()
    except Exception as exc:
        return {
            "status": "INCOMPLETE",
            "complete": False,
            "findings": [],
            "errors": [{"path": str(rules_path), "error": f"cannot load rules: {exc}"}],
            "counts": {},
        }

    known_rule_ids = {rule.id for rule in rules}
    ignore = set(policy.ignore) | {item for item in extra_ignore if item}
    unknown = sorted(ignore - known_rule_ids)
    if unknown:
        return {
            "status": "INCOMPLETE",
            "complete": False,
            "findings": [],
            "errors": [{
                "path": str(target),
                "error": f"unknown ignored rule id(s): {', '.join(unknown)}",
            }],
            "counts": {},
        }

    scanner = Scanner(
        rules=rules,
        max_files=policy.max_files,
        max_file_size=policy.max_file_size,
        ignore=ignore,
    )
    try:
        found = scanner.scan(target)
    except (FileNotFoundError, OSError, ValueError) as exc:
        return {
            "status": "INCOMPLETE",
            "complete": False,
            "findings": [],
            "errors": [{"path": str(target), "error": str(exc)}],
            "counts": {},
        }

    threshold = severity_rank(Severity(policy.fail_on))
    findings = [
        {
            "rule_id": finding.rule_id,
            "severity": finding.severity.value,
            "message": finding.message,
            "file": _relative(finding.file, target if target.is_dir() else target.parent),
            "line": finding.line,
            "column": finding.column,
            "snippet": finding.snippet,
            "recommendation": finding.recommendation,
        }
        for finding in found
    ]
    errors = [
        {
            "path": _relative(item.get("path", str(target)), target if target.is_dir() else target.parent),
            "error": item.get("error", "scan did not complete"),
        }
        for item in scanner.errors
    ]
    blocking = [
        finding for finding in findings
        if severity_rank(Severity(finding["severity"])) <= threshold
    ]
    complete = not errors
    status = "INCOMPLETE" if not complete else ("FAIL" if blocking else "PASS")
    counts = dict(Counter(finding["severity"] for finding in findings))
    return {
        "status": status,
        "complete": complete,
        "rules": len(rules),
        "findings": findings,
        "blocking": len(blocking),
        "errors": errors,
        "counts": counts,
    }


def run_scan(target: str | Path, loaded: LoadedPolicy, rules_path=None, extra_ignore=()) -> dict:
    path = Path(target)
    result = _base_result("scan", path, loaded)
    scan = _scan_component(path, loaded.policy, rules_path, extra_ignore)
    result["scan"] = scan
    reasons = []
    if not scan["complete"]:
        reasons.append(f"scan incomplete: {len(scan['errors'])} input error(s)")
    elif scan["blocking"]:
        reasons.append(
            f"{scan['blocking']} finding(s) at or above {loaded.policy.fail_on}"
        )
    return _finish(result, scan["status"], scan["complete"], reasons)


def run_scan_many(targets, loaded: LoadedPolicy, rules_path=None, extra_ignore=()) -> dict:
    """Scan several files or directories while still returning one final verdict."""
    paths = [Path(target) for target in targets]
    if not paths:
        raise ValueError("at least one scan target is required")
    if len(paths) == 1:
        result = run_scan(paths[0], loaded, rules_path, extra_ignore)
        result["targets"] = [str(paths[0])]
        for finding in result["scan"]["findings"]:
            finding["target"] = str(paths[0])
        return result

    reports = [run_scan(path, loaded, rules_path, extra_ignore) for path in paths]
    findings = []
    errors = []
    blocking = 0
    counts = Counter()
    incomplete = 0
    for path, report in zip(paths, reports):
        component = report["scan"]
        blocking += component["blocking"]
        counts.update(component["counts"])
        for finding in component["findings"]:
            item = dict(finding)
            item["target"] = str(path)
            findings.append(item)
        for error in component["errors"]:
            item = dict(error)
            item["target"] = str(path)
            errors.append(item)
        if not component["complete"]:
            incomplete += 1

    complete = incomplete == 0
    status = "INCOMPLETE" if not complete else ("FAIL" if blocking else "PASS")
    result = _base_result("scan", paths[0], loaded)
    result["target"] = [str(path) for path in paths]
    result["targets"] = [str(path) for path in paths]
    result["scan"] = {
        "status": status,
        "complete": complete,
        "targets": len(paths),
        "findings": findings,
        "blocking": blocking,
        "errors": errors,
        "counts": dict(counts),
    }
    reasons = []
    if not complete:
        reasons.append(f"scan incomplete for {incomplete} of {len(paths)} target(s)")
    elif blocking:
        reasons.append(
            f"{blocking} finding(s) at or above {loaded.policy.fail_on}"
        )
    return _finish(result, status, complete, reasons)


def _behavior_component(skill_dir: Path, policy: Policy, allow_exec: bool) -> dict:
    try:
        manifest = load_manifest(skill_dir)
    except ValueError as exc:
        return {
            "status": "INCOMPLETE",
            "complete": False,
            "sandbox": policy.sandbox,
            "defined": 0,
            "executed": 0,
            "passed": 0,
            "failed": 0,
            "skipped": 0,
            "tests": [],
            "errors": [str(exc)],
        }

    definitions = manifest.get("tests", []) if manifest else []
    results = run_tests(
        skill_dir,
        manifest,
        timeout=policy.timeout_seconds,
        allow_exec=allow_exec,
        sandbox=policy.sandbox,
        docker_image=policy.docker_image,
    )
    skipped = [item for item in results if item.get("skipped")]
    failed = [
        item for item in results
        if not item.get("passed") and not item.get("skipped")
    ]
    passed = [item for item in results if item.get("passed")]
    complete = not skipped
    if skipped:
        status = "INCOMPLETE"
    elif failed or (policy.require_tests and not definitions):
        status = "FAIL"
    else:
        status = "PASS"
    return {
        "status": status,
        "complete": complete,
        "sandbox": policy.sandbox,
        "defined": len(definitions),
        "executed": len(results) - len(skipped),
        "passed": len(passed),
        "failed": len(failed),
        "skipped": len(skipped),
        "tests": results,
        "errors": [],
    }


def _behavior_reasons(behavior: dict, policy: Policy) -> list[str]:
    if behavior["errors"]:
        return [f"behavior manifest error: {behavior['errors'][0]}"]
    reasons = []
    if policy.require_tests and behavior["defined"] == 0:
        reasons.append("no script tests are declared, but policy requires tests")
    if behavior["skipped"]:
        reasons.append(
            f"{behavior['skipped']} behavior test(s) were skipped; rerun with --allow-exec and a working Docker daemon"
        )
    if behavior["failed"]:
        reasons.append(f"{behavior['failed']} behavior test(s) failed")
    return reasons


def run_test(skill_dir: str | Path, loaded: LoadedPolicy, allow_exec: bool) -> dict:
    path = Path(skill_dir)
    result = _base_result("test", path, loaded)
    if not path.is_dir() or _is_link_like(path):
        result["behavior"] = {
            "status": "INCOMPLETE",
            "complete": False,
            "sandbox": loaded.policy.sandbox,
            "defined": 0,
            "executed": 0,
            "passed": 0,
            "failed": 0,
            "skipped": 0,
            "tests": [],
            "errors": [f"not a regular directory: {path}"],
        }
        return _finish(result, "FAIL", False, [f"not a regular directory: {path}"])
    behavior = _behavior_component(path, loaded.policy, allow_exec)
    result["behavior"] = behavior
    reasons = _behavior_reasons(behavior, loaded.policy)
    return _finish(result, behavior["status"], behavior["complete"], reasons)


def run_verify(skill_dir: str | Path, loaded: LoadedPolicy, allow_exec: bool,
               rules_path=None, extra_ignore=()) -> dict:
    path = Path(skill_dir)
    result = _base_result("verify", path, loaded)
    if loaded.policy.sandbox != "docker":
        result["structure"] = {"status": "INCOMPLETE", "passed": 0, "total": 0, "checks": []}
        result["scan"] = {"status": "INCOMPLETE", "complete": False, "findings": [], "errors": [], "blocking": 0, "counts": {}}
        result["behavior"] = {"status": "INCOMPLETE", "complete": False, "sandbox": loaded.policy.sandbox, "defined": 0, "executed": 0, "passed": 0, "failed": 0, "skipped": 0, "tests": [], "errors": []}
        return _finish(
            result,
            "FAIL",
            False,
            ["verify requires sandbox.backend='docker'"],
        )
    if not path.is_dir() or _is_link_like(path):
        result["structure"] = {"status": "FAIL", "passed": 0, "total": 0, "checks": []}
        result["scan"] = {"status": "INCOMPLETE", "complete": False, "findings": [], "errors": [{"path": str(path), "error": "not a regular directory"}], "blocking": 0, "counts": {}}
        result["behavior"] = {"status": "INCOMPLETE", "complete": False, "sandbox": loaded.policy.sandbox, "defined": 0, "executed": 0, "passed": 0, "failed": 0, "skipped": 0, "tests": [], "errors": ["not a regular directory"]}
        return _finish(result, "FAIL", False, [f"not a regular directory: {path}"])

    structure_results = check_structure(path)
    structure = {
        "status": "PASS" if all(ok for _, ok in structure_results) else "FAIL",
        "passed": sum(1 for _, ok in structure_results if ok),
        "total": len(structure_results),
        "checks": [{"label": label, "ok": ok} for label, ok in structure_results],
    }
    scan = _scan_component(path, loaded.policy, rules_path, extra_ignore)
    behavior = _behavior_component(path, loaded.policy, allow_exec)
    score = compute_score(structure_results, scan["findings"], behavior["tests"])

    result["structure"] = structure
    result["scan"] = scan
    result["behavior"] = behavior
    result["score"] = score

    reasons = []
    if not scan["complete"]:
        reasons.append(f"scan incomplete: {len(scan['errors'])} input error(s)")
    elif scan["blocking"]:
        reasons.append(
            f"{scan['blocking']} safety finding(s) at or above {loaded.policy.fail_on}"
        )
    if loaded.policy.require_structure and structure["status"] != "PASS":
        missing = structure["total"] - structure["passed"]
        reasons.append(f"{missing} required structure check(s) failed")
    reasons.extend(_behavior_reasons(behavior, loaded.policy))
    if score["total"] < loaded.policy.pass_score:
        reasons.append(
            f"score {score['total']} is below the required {loaded.policy.pass_score}"
        )

    complete = scan["complete"] and behavior["complete"]
    failed = bool(
        not complete
        or scan["blocking"]
        or behavior["status"] != "PASS"
        or (loaded.policy.require_structure and structure["status"] != "PASS")
        or score["total"] < loaded.policy.pass_score
    )
    status = "FAIL" if failed else "PASS"
    return _finish(result, status, complete, reasons)

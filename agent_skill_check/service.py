from __future__ import annotations

import hashlib
import os
from collections import Counter
from datetime import date
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from .changed import changed_paths
from .config import LoadedPolicy, Policy, policy_digest
from .evaluator.checks import check_structure
from .evaluator.manifest import load_manifest
from .evaluator.runner import run_tests
from .evaluator.scoring import compute_score
from .fs import is_link_like
from .scanner.finding import Severity, severity_rank
from .scanner.rules import load_rules
from .scanner.scanner import Scanner
from .version import __version__


def _relative(path: str, root: Path) -> str:
    try:
        candidate = Path(path)
        if not candidate.is_absolute():
            return str(candidate)
        return os.path.relpath(candidate, root)
    except Exception:
        return path


def _base_result(action: str, target: Path, loaded: LoadedPolicy) -> dict:
    policy_hash = policy_digest(loaded.policy)
    policy = loaded.policy.to_dict(str(loaded.source) if loaded.source else None)
    policy["source_trust"] = loaded.source_trust
    policy["source_reason"] = loaded.source_reason
    return {
        "schema_version": "1.0",
        "tool": {"name": "agent-skill-check", "version": __version__},
        "action": action,
        "target": str(target),
        "policy": policy,
        "policy_hash": policy_hash,
    }


def _finding_fingerprint(rule_id: str, file_path: str, snippet: str,
                         occurrence: int = 1) -> str:
    evidence = " ".join(snippet.split())
    normalized_path = file_path.replace("\\", "/")
    semantic = f"{rule_id}\0{normalized_path}\0{evidence}\0{occurrence}"
    return "sha256:" + hashlib.sha256(semantic.encode("utf-8")).hexdigest()


def _exception_matches(item, finding: dict, today: str) -> bool:
    if item.expires < today or item.rule != finding["rule_id"]:
        return False
    if item.path is not None:
        relative = finding["file"].replace("\\", "/")
        if not fnmatchcase(relative, item.path):
            return False
    if item.fingerprint is not None and item.fingerprint != finding["fingerprint"]:
        return False
    return True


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


def _apply_baseline(scan: dict, policy: Policy, baseline: set[str] | None) -> None:
    if baseline is None or not scan.get("complete"):
        return
    threshold = severity_rank(Severity(policy.fail_on))
    existing = 0
    for finding in scan.get("findings", []):
        known = finding.get("fingerprint") in baseline
        finding["baseline_state"] = "existing" if known else "new"
        if known:
            existing += 1
    active = scan.get("findings", [])
    new_findings = [item for item in active if item.get("baseline_state") == "new"]
    scan["blocking"] = sum(
        severity_rank(Severity(item["severity"])) <= threshold
        for item in new_findings
    )
    current = {item.get("fingerprint") for item in active}
    scan["baseline"] = {
        "existing": existing,
        "new": len(new_findings),
        "resolved": len(baseline - current),
    }
    scan["status"] = "FAIL" if scan["blocking"] else "PASS"


def _scan_component(target: Path, policy: Policy, rules_path=None,
                    extra_ignore=(), scan_files=None, cache_dir=None) -> dict:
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

    unknown_exception_rules = sorted({
        item.rule for item in policy.exceptions if item.rule not in known_rule_ids
    })
    if unknown_exception_rules:
        return {
            "status": "INCOMPLETE",
            "complete": False,
            "findings": [],
            "accepted_findings": [],
            "errors": [{
                "path": str(target),
                "error": (
                    "unknown exception rule id(s): "
                    + ", ".join(unknown_exception_rules)
                ),
            }],
            "counts": {},
            "accepted_counts": {},
        }

    if cache_dir is not None and target.is_dir():
        cache_path = Path(cache_dir).expanduser().resolve()
        target_path = target.resolve()
        if cache_path == target_path or cache_path.is_relative_to(target_path):
            return {
                "status": "INCOMPLETE",
                "complete": False,
                "findings": [],
                "errors": [{
                    "path": str(target),
                    "error": "cache directory must be outside the scanned target",
                }],
                "counts": {},
            }

    scanner = Scanner(
        rules=rules,
        max_files=policy.max_files,
        max_file_size=policy.max_file_size,
        ignore=ignore,
        cache_dir=cache_dir,
    )
    try:
        if scan_files is None:
            found = scanner.scan(target)
        else:
            files = [Path(item) for item in scan_files]
            if len(files) > policy.max_files:
                raise ValueError(
                    f"changed scan selected {len(files)} files, above the limit "
                    f"of {policy.max_files}"
                )
            found = scanner.scan_files(files)
    except (FileNotFoundError, OSError, ValueError) as exc:
        return {
            "status": "INCOMPLETE",
            "complete": False,
            "findings": [],
            "errors": [{"path": str(target), "error": str(exc)}],
            "counts": {},
        }

    threshold = severity_rank(Severity(policy.fail_on))
    findings = []
    occurrences: Counter[tuple[str, str, str]] = Counter()
    for finding in found:
        relative_file = _relative(
            finding.file, target if target.is_dir() else target.parent
        )
        occurrence_key = (
            finding.rule_id,
            relative_file.replace("\\", "/"),
            " ".join((finding.fingerprint_text or finding.snippet).split()),
        )
        occurrences[occurrence_key] += 1
        findings.append({
            "rule_id": finding.rule_id,
            "severity": finding.severity.value,
            "message": finding.message,
            "file": relative_file,
            "line": finding.line,
            "column": finding.column,
            "snippet": finding.snippet,
            "recommendation": finding.recommendation,
            "fingerprint": _finding_fingerprint(
                finding.rule_id,
                relative_file,
                finding.fingerprint_text or finding.snippet,
                occurrences[occurrence_key],
            ),
        })
    errors = [
        {
            "path": _relative(item.get("path", str(target)), target if target.is_dir() else target.parent),
            "error": item.get("error", "scan did not complete"),
        }
        for item in scanner.errors
    ]
    today = date.today().isoformat()
    accepted_findings = []
    active_findings = []
    matched_exceptions = set()
    for finding in findings:
        match = None
        for index, item in enumerate(policy.exceptions):
            if _exception_matches(item, finding, today):
                match = (index, item)
                break
        if match is None:
            active_findings.append(finding)
            continue
        index, item = match
        matched_exceptions.add(index)
        accepted_findings.append({
            **finding,
            "accepted_by": item.to_dict(),
        })

    expired_exceptions = [
        item.to_dict() for item in policy.exceptions if item.expires < today
    ]
    unused_exceptions = [
        item.to_dict()
        for index, item in enumerate(policy.exceptions)
        if index not in matched_exceptions and item.expires >= today
    ]
    blocking = [
        finding for finding in active_findings
        if severity_rank(Severity(finding["severity"])) <= threshold
    ]
    complete = not errors
    status = "INCOMPLETE" if not complete else ("FAIL" if blocking else "PASS")
    counts = dict(Counter(finding["severity"] for finding in active_findings))
    accepted_counts = dict(
        Counter(finding["severity"] for finding in accepted_findings)
    )
    return {
        "status": status,
        "complete": complete,
        "rules": len(rules),
        "findings": active_findings,
        "accepted_findings": accepted_findings,
        "expired_exceptions": expired_exceptions,
        "unused_exceptions": unused_exceptions,
        "blocking": len(blocking),
        "errors": errors,
        "counts": counts,
        "accepted_counts": accepted_counts,
        "total_findings": len(findings),
        "coverage": scanner.coverage(),
    }


def run_changed_scan(root: str | Path, loaded: LoadedPolicy,
                     rules_path=None, extra_ignore=(), baseline=None,
                     cache_dir=None) -> dict:
    path = Path(root)
    result = _base_result("scan", path, loaded)
    result["changed_only"] = True
    try:
        files = changed_paths(path)
    except (OSError, ValueError) as exc:
        result["scan"] = {
            "status": "INCOMPLETE",
            "complete": False,
            "findings": [],
            "accepted_findings": [],
            "blocking": 0,
            "errors": [{"path": str(path), "error": str(exc)}],
            "counts": {},
            "accepted_counts": {},
            "total_findings": 0,
            "coverage": {},
            "changed_files": [],
        }
        return _finish(
            result,
            "FAIL",
            False,
            [f"cannot determine changed files: {exc}"],
        )

    path = path.resolve()

    scan = _scan_component(
        path,
        loaded.policy,
        rules_path,
        extra_ignore,
        scan_files=files,
        cache_dir=cache_dir,
    )
    _apply_baseline(scan, loaded.policy, baseline)
    scan["changed_files"] = [
        _relative(str(item), path) for item in files
    ]
    result["scan"] = scan
    reasons = []
    if not scan["complete"]:
        reasons.append(f"scan incomplete: {len(scan['errors'])} input error(s)")
    elif scan["blocking"]:
        reasons.append(
            f"{scan['blocking']} finding(s) at or above {loaded.policy.fail_on}"
        )
    return _finish(result, scan["status"], scan["complete"], reasons)


def run_scan(
    target: str | Path,
    loaded: LoadedPolicy,
    rules_path=None,
    extra_ignore=(),
    baseline=None,
    cache_dir=None,
) -> dict:
    path = Path(target)
    result = _base_result("scan", path, loaded)
    scan = _scan_component(
        path, loaded.policy, rules_path, extra_ignore, cache_dir=cache_dir
    )
    _apply_baseline(scan, loaded.policy, baseline)
    result["scan"] = scan
    reasons = []
    if not scan["complete"]:
        reasons.append(f"scan incomplete: {len(scan['errors'])} input error(s)")
    elif scan["blocking"]:
        reasons.append(
            f"{scan['blocking']} finding(s) at or above {loaded.policy.fail_on}"
        )
    return _finish(result, scan["status"], scan["complete"], reasons)


def run_scan_many(
    targets, loaded: LoadedPolicy, rules_path=None, extra_ignore=(), baseline=None,
    cache_dir=None,
) -> dict:
    """Scan several files or directories while still returning one final verdict."""
    paths = [Path(target) for target in targets]
    if not paths:
        raise ValueError("at least one scan target is required")
    if len(paths) == 1:
        result = run_scan(
            paths[0], loaded, rules_path, extra_ignore, baseline, cache_dir
        )
        result["targets"] = [str(paths[0])]
        for finding in result["scan"]["findings"]:
            finding["target"] = str(paths[0])
        return result

    reports = [
        run_scan(path, loaded, rules_path, extra_ignore, baseline, cache_dir)
        for path in paths
    ]
    findings = []
    accepted_findings = []
    errors = []
    blocking = 0
    counts: Counter[str] = Counter()
    accepted_counts: Counter[str] = Counter()
    expired_exceptions = []
    unused_exceptions = []
    coverage_counts: Counter[str] = Counter()
    coverage_files: dict[str, list[str]] = {
        key: []
        for key in (
            "discovered_files",
            "scanned_files",
            "skipped_asset_files",
            "unsupported_files",
            "skipped_large_files",
            "skipped_directories",
        )
    }
    total_findings = 0
    incomplete = 0
    for path, report in zip(paths, reports):
        component = report["scan"]
        blocking += component["blocking"]
        counts.update(component["counts"])
        accepted_counts.update(component.get("accepted_counts", {}))
        total_findings += component.get("total_findings", len(component["findings"]))
        expired_exceptions.extend(component.get("expired_exceptions", []))
        unused_exceptions.extend(component.get("unused_exceptions", []))
        coverage = component.get("coverage", {})
        coverage_counts.update({
            key: coverage.get(key, 0)
            for key in (
                "discovered",
                "scanned",
                "skipped_assets",
                "unsupported",
                "skipped_large",
                "truncated_findings",
                "cache_hit_files",
                "cache_miss_files",
            )
        })
        for key, values in coverage_files.items():
            values.extend(coverage.get(key, []))
        for finding in component["findings"]:
            item = dict(finding)
            item["target"] = str(path)
            findings.append(item)
        for finding in component.get("accepted_findings", []):
            item = dict(finding)
            item["target"] = str(path)
            accepted_findings.append(item)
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
        "accepted_findings": accepted_findings,
        "expired_exceptions": expired_exceptions,
        "unused_exceptions": unused_exceptions,
        "blocking": blocking,
        "errors": errors,
        "counts": dict(counts),
        "accepted_counts": dict(accepted_counts),
        "total_findings": total_findings,
        "coverage": {**dict(coverage_counts), **coverage_files},
    }
    if baseline is not None:
        _apply_baseline(result["scan"], loaded.policy, baseline)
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
        network_allowlist=policy.network_allowlist,
    )
    skipped = [item for item in results if item.get("skipped")]
    errored = [item for item in results if item.get("error")]
    failed = [
        item for item in results
        if not item.get("passed") and not item.get("skipped")
    ]
    passed = [item for item in results if item.get("passed")]
    complete = not skipped and not errored
    errors = [str(item.get("reason") or item.get("name")) for item in errored]
    if skipped or errored:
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
        "errors": errors,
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
    if not path.is_dir() or is_link_like(path):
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
               rules_path=None, extra_ignore=(), baseline=None,
               cache_dir=None) -> dict:
    path = Path(skill_dir)
    result = _base_result("verify", path, loaded)
    if loaded.policy.sandbox not in {"docker", "gvisor"}:
        result["structure"] = {"status": "INCOMPLETE", "passed": 0, "total": 0, "checks": []}
        result["scan"] = {"status": "INCOMPLETE", "complete": False, "findings": [], "errors": [], "blocking": 0, "counts": {}}
        result["behavior"] = {"status": "INCOMPLETE", "complete": False, "sandbox": loaded.policy.sandbox, "defined": 0, "executed": 0, "passed": 0, "failed": 0, "skipped": 0, "tests": [], "errors": []}
        return _finish(
            result,
            "FAIL",
            False,
            ["verify requires sandbox.backend='docker' or 'gvisor'"],
        )
    if not path.is_dir() or is_link_like(path):
        result["structure"] = {"status": "FAIL", "passed": 0, "total": 0, "checks": []}
        result["scan"] = {"status": "INCOMPLETE", "complete": False, "findings": [], "errors": [{"path": str(path), "error": "not a regular directory"}], "blocking": 0, "counts": {}}
        result["behavior"] = {"status": "INCOMPLETE", "complete": False, "sandbox": loaded.policy.sandbox, "defined": 0, "executed": 0, "passed": 0, "failed": 0, "skipped": 0, "tests": [], "errors": ["not a regular directory"]}
        return _finish(result, "FAIL", False, [f"not a regular directory: {path}"])

    structure_results = check_structure(path)
    structure: dict[str, Any] = {
        "status": "PASS" if all(ok for _, ok in structure_results) else "FAIL",
        "passed": sum(1 for _, ok in structure_results if ok),
        "total": len(structure_results),
        "checks": [{"label": label, "ok": ok} for label, ok in structure_results],
    }
    scan = _scan_component(
        path, loaded.policy, rules_path, extra_ignore, cache_dir=cache_dir
    )
    _apply_baseline(scan, loaded.policy, baseline)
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

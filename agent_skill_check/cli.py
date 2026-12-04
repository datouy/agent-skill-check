from __future__ import annotations

import argparse
import json
import subprocess
import sys
from dataclasses import replace
from importlib import resources
from pathlib import Path

from .baseline import load_baseline
from .bootstrap import initialise_skill, render_doctor_text, run_doctor
from .config import SEVERITIES, LoadedPolicy, PolicyError, load_policy, policy_digest
from .evaluator.runner import SANDBOX_MODES
from .feedback import build_feedback, load_feedback_result, render_feedback_markdown
from .history import build_history, render_history_text
from .jsonutil import loads_bounded_json
from .report import error_result, render_json, render_junit, render_sarif, render_text
from .rule_governance import (
    build_rule_lock,
    load_bundled_rule_lock,
    verify_rule_lock,
)
from .sbom import build_sbom
from .scanner.rules import load_rules
from .service import run_changed_scan, run_scan_many, run_test, run_verify
from .version import __version__


def _positive_int(value: str) -> int:
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return parsed


def _score(value: str) -> float:
    parsed = float(value)
    if not 0 <= parsed <= 100:
        raise argparse.ArgumentTypeError("must be between 0 and 100")
    return parsed


def _split_ignore(value: str | None) -> tuple[str, ...]:
    if not value:
        return ()
    return tuple(sorted({item.strip() for item in value.split(",") if item.strip()}))


def _apply_policy_overrides(loaded: LoadedPolicy, args) -> LoadedPolicy:
    changes = {}
    for attr, target in (
        ("fail_on", "fail_on"),
        ("max_files", "max_files"),
        ("max_file_size", "max_file_size"),
        ("pass_score", "pass_score"),
        ("sandbox", "sandbox"),
        ("timeout", "timeout_seconds"),
        ("docker_image", "docker_image"),
    ):
        value = getattr(args, attr, None)
        if value is not None:
            changes[target] = value
    extra_ignore = _split_ignore(getattr(args, "ignore", None))
    if extra_ignore:
        changes["ignore"] = tuple(sorted(set(loaded.policy.ignore) | set(extra_ignore)))
    return replace(loaded, policy=replace(loaded.policy, **changes))


def _add_format(parser):
    parser.add_argument(
        "--format", choices=["text", "json", "sarif", "junit"], default="text"
    )
    parser.add_argument("--config", help="path to a policy TOML file")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="agent-skill-check",
        description="One policy, one verdict for AI agent skill safety and behavior.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="run static security analysis without executing skill code")
    scan.add_argument("path", nargs="+")
    _add_format(scan)
    scan.add_argument("--fail-on", choices=list(SEVERITIES))
    scan.add_argument("--ignore", help="comma-separated rule ids to suppress")
    scan.add_argument("--rules", help="custom rule-set JSON")
    scan.add_argument("--max-files", type=_positive_int)
    scan.add_argument("--max-file-size", type=_positive_int)
    scan.add_argument("--baseline", help="prior JSON result or fingerprint baseline")
    scan.add_argument("--cache-dir", help="trusted cache directory outside the scan target")
    scan.add_argument(
        "--allow-local-policy",
        action="store_true",
        help="allow a policy file inside a Skill for trusted local development",
    )
    scan.add_argument(
        "--changed",
        action="store_true",
        help="scan only Git-tracked and untracked changes beneath one directory",
    )
    scan.set_defaults(handler="scan")

    test = commands.add_parser("test", help="run declared behavior tests in a sandbox")
    test.add_argument("skill_dir")
    _add_format(test)
    test.add_argument("--allow-exec", action="store_true", help="explicitly allow declared script tests to run")
    test.add_argument("--sandbox", choices=list(SANDBOX_MODES))
    test.add_argument("--timeout", type=_positive_int)
    test.add_argument("--docker-image")
    test.add_argument(
        "--allow-local-policy",
        action="store_true",
        help="allow a policy file inside a Skill for trusted local development",
    )
    test.set_defaults(handler="test")

    verify = commands.add_parser("verify", help="apply one policy to structure, safety, and behavior")
    verify.add_argument("skill_dir")
    _add_format(verify)
    verify.add_argument("--allow-exec", action="store_true", help="explicitly allow declared script tests to run")
    verify.add_argument("--fail-on", choices=list(SEVERITIES))
    verify.add_argument("--ignore", help="comma-separated rule ids to suppress")
    verify.add_argument("--rules", help="custom rule-set JSON")
    verify.add_argument("--max-files", type=_positive_int)
    verify.add_argument("--max-file-size", type=_positive_int)
    verify.add_argument("--pass-score", type=_score)
    verify.add_argument("--baseline", help="prior JSON result or fingerprint baseline")
    verify.add_argument("--cache-dir", help="trusted cache directory outside the scan target")
    verify.add_argument(
        "--allow-local-policy",
        action="store_true",
        help="allow a policy file inside a Skill for trusted local development",
    )
    verify.set_defaults(handler="verify")

    show = commands.add_parser("config", help="show the resolved policy")
    show.add_argument("target", nargs="?", default=".")
    show.add_argument("--config")
    show.add_argument("--format", choices=["json"], default="json")
    show.set_defaults(handler="config")

    rules = commands.add_parser("rules", help="inspect the static rule set")
    rules.add_argument("action", choices=["list", "export", "schema", "lock", "verify"])
    rules.add_argument("--rules", help="custom rule-set JSON")
    rules.add_argument("--lock", help="rule lock JSON for `rules verify`")
    rules.add_argument(
        "--reviewed-by",
        action="append",
        default=[],
        help="reviewer identity for `rules lock`; may be repeated",
    )
    rules.set_defaults(handler="rules")

    feedback = commands.add_parser(
        "feedback", help="render a sanitized Markdown issue report from a result"
    )
    feedback.add_argument("result")
    feedback.add_argument("--format", choices=["markdown", "json"], default="markdown")
    feedback.add_argument("--output")
    feedback.set_defaults(handler="feedback")

    history = commands.add_parser(
        "history", help="summarize verdicts and findings across saved result files"
    )
    history.add_argument("paths", nargs="+")
    history.add_argument("--format", choices=["text", "json"], default="text")
    history.add_argument("--max-results", type=_positive_int, default=5000)
    history.set_defaults(handler="history")

    sbom = commands.add_parser("sbom", help="generate a CycloneDX software bill of materials")
    sbom.add_argument("--output", help="write the SBOM to this path instead of stdout")
    sbom.set_defaults(handler="sbom")

    schema = commands.add_parser("schema", help="print the machine-readable result schema")
    schema.set_defaults(handler="schema")

    init = commands.add_parser("init", help="create a policy and test manifest skeleton")
    init.add_argument("path", nargs="?", default=".")
    init.add_argument("--format", choices=["text", "json"], default="text")
    init.set_defaults(handler="init")

    doctor = commands.add_parser("doctor", help="check the local verification environment")
    doctor.add_argument("--format", choices=["text", "json"], default="text")
    doctor.add_argument("--no-docker", action="store_true")
    doctor.set_defaults(handler="doctor")
    return parser


def _print_result(result: dict, output_format: str) -> None:
    if output_format == "json":
        print(render_json(result))
    elif output_format == "sarif":
        print(render_sarif(result))
    elif output_format == "junit":
        print(render_junit(result))
    else:
        print(render_text(result))


def _config_error(action: str, target: str | None, message: str, output_format: str) -> int:
    result = error_result(action, target, message, __version__)
    if output_format == "json":
        print(render_json(result))
    elif output_format == "sarif":
        print(render_sarif(result))
    elif output_format == "junit":
        print(render_junit(result))
    else:
        print(f"error: {message}", file=sys.stderr)
    return 2


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    output_format = getattr(args, "format", "text")

    if args.handler == "schema":
        schema = resources.files("agent_skill_check").joinpath(
            "schemas/result-1.0.schema.json"
        )
        print(schema.read_text(encoding="utf-8"))
        return 0

    if args.handler == "feedback":
        try:
            document = build_feedback(load_feedback_result(args.result))
            rendered = (
                render_feedback_markdown(document)
                if args.format == "markdown"
                else json.dumps(document, ensure_ascii=False, indent=2) + "\n"
            )
            if args.output:
                output = Path(args.output).expanduser()
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text(rendered, encoding="utf-8")
                print(output)
            else:
                print(rendered, end="")
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        return 0

    if args.handler == "history":
        try:
            document = build_history(args.paths, max_results=args.max_results)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.format == "json":
            print(json.dumps(document, ensure_ascii=False, indent=2))
        else:
            print(render_history_text(document))
        return 0

    if args.handler == "sbom":
        rendered = json.dumps(build_sbom(), ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        if args.output:
            output = Path(args.output).expanduser()
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered, encoding="utf-8")
            print(output)
        else:
            print(rendered, end="")
        return 0

    if args.handler == "init":
        try:
            result = initialise_skill(args.path)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.format == "json":
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(f"Initialized {result['root']}")
            for item in result["created"]:
                print(f"  created: {item}")
            for item in result["skipped"]:
                print(f"  kept existing: {item}")
            for item in result["next"]:
                print(f"  next: {item}")
        return 0

    if args.handler == "doctor":
        try:
            result = run_doctor(check_docker=not args.no_docker)
        except (OSError, subprocess.SubprocessError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.format == "json":
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(render_doctor_text(result))
        return 0 if result["status"] == "PASS" else 2

    if args.handler == "rules":
        if args.action == "schema":
            schema = resources.files("agent_skill_check").joinpath(
                "schemas/rules-1.0.schema.json"
            )
            print(schema.read_text(encoding="utf-8"))
            return 0
        try:
            rules = load_rules(args.rules) if args.rules else load_rules()
        except Exception as exc:
            print(f"error: cannot load rules: {exc}", file=sys.stderr)
            return 2
        if args.action == "lock":
            source = str(Path(args.rules).resolve()) if args.rules else "builtin"
            print(json.dumps(
                build_rule_lock(rules, source, args.reviewed_by),
                ensure_ascii=False,
                indent=2,
            ))
        elif args.action == "verify":
            try:
                if args.lock:
                    lock = loads_bounded_json(Path(args.lock).read_text(encoding="utf-8"))
                elif args.rules:
                    raise ValueError("custom rules require an explicit --lock file")
                else:
                    lock = load_bundled_rule_lock()
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                print(f"error: cannot load rule lock: {exc}", file=sys.stderr)
                return 2
            if not isinstance(lock, dict):
                print("error: rule lock must be a JSON object", file=sys.stderr)
                return 2
            errors = verify_rule_lock(lock, rules)
            if errors:
                for error in errors:
                    print(f"error: {error}", file=sys.stderr)
                return 2
            print(f"verified {len(rules)} rules: {lock['digest']}")
        elif args.action == "list":
            for rule in rules:
                print(f"{rule.id:<26} {rule.severity.value:<9} {rule.name}")
        else:
            print(json.dumps([
                {
                    "id": rule.id,
                    "name": rule.name,
                    "severity": rule.severity.value,
                    "message": rule.message,
                    "recommendation": rule.recommendation,
                    "patterns": rule.patterns,
                    "targets": rule.targets,
                    "version": rule.version,
                    "status": rule.status,
                    "confidence": rule.confidence,
                    "rationale": rule.rationale,
                    "references": rule.references,
                    "tags": rule.tags,
                }
                for rule in rules
            ], ensure_ascii=False, indent=2))
        return 0

    target = args.path[0] if args.handler == "scan" else getattr(args, "skill_dir", getattr(args, "target", None))
    if target is None:
        target = "."
    action = args.handler
    explicit_config = getattr(args, "config", None)
    resolved = []
    try:
        if action == "scan" and not args.changed and len(args.path) > 1 and not explicit_config:
            for path in args.path:
                item = load_policy(
                    path,
                    allow_local_policy=getattr(args, "allow_local_policy", False),
                )
                resolved.append((path, _apply_policy_overrides(item, args)))
        else:
            resolved.append((
                target,
                _apply_policy_overrides(
                    load_policy(
                        target,
                        explicit_config,
                        allow_local_policy=getattr(args, "allow_local_policy", False),
                    ),
                    args,
                ),
            ))
    except PolicyError as exc:
        return _config_error(action, target, str(exc), output_format)

    loaded = resolved[0][1]
    if len({policy_digest(item.policy) for _, item in resolved}) > 1:
        details = "; ".join(
            f"{path}: {item.source or 'built-in defaults'} "
            f"(sha256:{policy_digest(item.policy)})"
            for path, item in resolved
        )
        return _config_error(
            action,
            target,
            "multiple scan targets resolve to different policies; "
            "pass one explicit --config to govern all targets: " + details,
            output_format,
        )

    if action == "config":
        data = loaded.policy.to_dict(str(loaded.source) if loaded.source else None)
        data["source_trust"] = loaded.source_trust
        data["source_reason"] = loaded.source_reason
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0

    try:
        baseline = load_baseline(args.baseline) if getattr(args, "baseline", None) else None
    except (OSError, ValueError) as exc:
        return _config_error(action, target, str(exc), output_format)

    if action == "scan":
        if args.changed:
            if len(args.path) != 1:
                return _config_error(
                    action,
                    None,
                    "--changed accepts exactly one directory target",
                    output_format,
                )
            result = run_changed_scan(
                args.path[0],
                loaded,
                args.rules,
                _split_ignore(args.ignore),
                baseline,
                args.cache_dir,
            )
        else:
            result = run_scan_many(
                args.path,
                loaded,
                args.rules,
                _split_ignore(args.ignore),
                baseline,
                args.cache_dir,
            )
    elif action == "test":
        result = run_test(target, loaded, args.allow_exec)
    elif action == "verify":
        if loaded.policy.sandbox not in {"docker", "gvisor"}:
            return _config_error(
                action,
                target,
                "verify requires sandbox.backend='docker' or 'gvisor'; use `test --sandbox <mode>` for a development-only run",
                output_format,
            )
        result = run_verify(
            target,
            loaded,
            args.allow_exec,
            args.rules,
            _split_ignore(args.ignore),
            baseline,
            args.cache_dir,
        )
    else:
        raise AssertionError(f"unhandled command: {action}")

    _print_result(result, output_format)
    return result["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())

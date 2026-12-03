from __future__ import annotations

import argparse
import json
import sys
from dataclasses import replace
from importlib import resources

from .config import SEVERITIES, LoadedPolicy, PolicyError, load_policy
from .evaluator.runner import SANDBOX_MODES
from .report import error_result, render_json, render_text
from .scanner.rules import load_rules
from .service import run_scan_many, run_test, run_verify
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
    parser.add_argument("--format", choices=["text", "json"], default="text")
    parser.add_argument("--config", help=f"path to a policy TOML file")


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
    scan.set_defaults(handler="scan")

    test = commands.add_parser("test", help="run declared behavior tests in a sandbox")
    test.add_argument("skill_dir")
    _add_format(test)
    test.add_argument("--allow-exec", action="store_true", help="explicitly allow declared script tests to run")
    test.add_argument("--sandbox", choices=list(SANDBOX_MODES))
    test.add_argument("--timeout", type=_positive_int)
    test.add_argument("--docker-image")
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
    verify.set_defaults(handler="verify")

    show = commands.add_parser("config", help="show the resolved policy")
    show.add_argument("target", nargs="?", default=".")
    show.add_argument("--config")
    show.add_argument("--format", choices=["json"], default="json")
    show.set_defaults(handler="config")

    rules = commands.add_parser("rules", help="inspect the static rule set")
    rules.add_argument("action", choices=["list", "export"])
    rules.add_argument("--rules", help="custom rule-set JSON")
    rules.set_defaults(handler="rules")

    schema = commands.add_parser("schema", help="print the machine-readable result schema")
    schema.set_defaults(handler="schema")
    return parser


def _print_result(result: dict, output_format: str) -> None:
    print(render_json(result) if output_format == "json" else render_text(result))


def _config_error(action: str, target: str | None, message: str, output_format: str) -> int:
    result = error_result(action, target, message, __version__)
    if output_format == "json":
        print(render_json(result))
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

    if args.handler == "rules":
        try:
            rules = load_rules(args.rules) if args.rules else load_rules()
        except Exception as exc:
            print(f"error: cannot load rules: {exc}", file=sys.stderr)
            return 2
        if args.action == "list":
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
                }
                for rule in rules
            ], ensure_ascii=False, indent=2))
        return 0

    target = args.path[0] if args.handler == "scan" else getattr(args, "skill_dir", getattr(args, "target", None))
    action = args.handler
    try:
        loaded = load_policy(target, getattr(args, "config", None))
    except PolicyError as exc:
        return _config_error(action, target, str(exc), output_format)
    loaded = _apply_policy_overrides(loaded, args)

    if action == "config":
        data = loaded.policy.to_dict(str(loaded.source) if loaded.source else None)
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0

    if action == "scan":
        result = run_scan_many(args.path, loaded, args.rules, _split_ignore(args.ignore))
    elif action == "test":
        result = run_test(target, loaded, args.allow_exec)
    elif action == "verify":
        if loaded.policy.sandbox != "docker":
            return _config_error(
                action,
                target,
                "verify requires sandbox.backend='docker'; use `test --sandbox <mode>` for a development-only run",
                output_format,
            )
        result = run_verify(
            target,
            loaded,
            args.allow_exec,
            args.rules,
            _split_ignore(args.ignore),
        )
    else:
        raise AssertionError(f"unhandled command: {action}")

    _print_result(result, output_format)
    return result["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())

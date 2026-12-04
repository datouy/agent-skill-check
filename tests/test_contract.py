import json
import tempfile
import unittest
from contextlib import redirect_stdout
from importlib import resources
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from jsonschema import Draft202012Validator

from agent_skill_check.cli import main
from agent_skill_check.config import LoadedPolicy, Policy
from agent_skill_check.report import error_result
from agent_skill_check.service import run_scan, run_scan_many, run_test, run_verify

ROOT = Path(__file__).resolve().parents[1]


class TestOneVerdictContract(unittest.TestCase):
    def test_benign_scan_passes_without_execution(self):
        report = run_scan(
            ROOT / "examples" / "benign-skill",
            LoadedPolicy(Policy(), None),
        )
        self.assertEqual(report["verdict"], "PASS")
        self.assertTrue(report["complete"])
        self.assertEqual(report["exit_code"], 0)

    def test_malicious_scan_fails(self):
        report = run_scan(
            ROOT / "examples" / "malicious-skill",
            LoadedPolicy(Policy(), None),
        )
        self.assertEqual(report["verdict"], "FAIL")
        self.assertTrue(report["complete"])
        self.assertEqual(report["exit_code"], 1)
        self.assertGreater(report["scan"]["blocking"], 0)

    def test_unknown_ignored_rule_is_incomplete(self):
        report = run_scan(
            ROOT / "examples" / "benign-skill",
            LoadedPolicy(Policy(ignore=("does-not-exist",)), None),
        )
        self.assertEqual(report["verdict"], "FAIL")
        self.assertFalse(report["complete"])
        self.assertEqual(report["exit_code"], 2)

    def test_incomplete_behavior_is_final_fail_exit_two(self):
        report = run_test(
            ROOT / "examples" / "hello-skill",
            LoadedPolicy(Policy(), None),
            allow_exec=False,
        )
        self.assertEqual(report["behavior"]["status"], "INCOMPLETE")
        self.assertEqual(report["verdict"], "FAIL")
        self.assertFalse(report["complete"])
        self.assertEqual(report["exit_code"], 2)

    def test_cli_exit_matches_json_contract(self):
        output = StringIO()
        with redirect_stdout(output):
            code = main([
                "test",
                str(ROOT / "examples" / "hello-skill"),
                "--format",
                "json",
            ])
        report = json.loads(output.getvalue())
        self.assertEqual(code, 2)
        self.assertEqual(report["exit_code"], code)
        self.assertEqual(report["verdict"], "FAIL")
        self.assertFalse(report["complete"])

    def test_unsafe_score_cannot_override_blocking_finding(self):
        passing = [{"name": "the behavior itself works", "passed": True}]
        with patch("agent_skill_check.service.run_tests", return_value=passing):
            report = run_verify(
                ROOT / "examples" / "risky-autoapprove",
                LoadedPolicy(Policy(pass_score=70.0), None),
                allow_exec=True,
            )
        self.assertEqual(report["score"]["total"], 92.0)
        self.assertEqual(report["behavior"]["passed"], report["behavior"]["defined"])
        self.assertEqual(report["verdict"], "FAIL")
        self.assertEqual(report["exit_code"], 1)
        self.assertIn("agent-safety-bypass", {
            finding["rule_id"] for finding in report["scan"]["findings"]
        })

    def test_missing_tests_fail_when_required(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "SKILL.md").write_text(
                "---\nname: no-tests\ndescription: A sufficiently detailed fixture with no declared tests.\n---\n"
                "# No Tests\n\n## Usage\n\n```text\nexample\n```\n",
                encoding="utf-8",
            )
            report = run_verify(
                root,
                LoadedPolicy(Policy(require_tests=True), None),
                allow_exec=True,
            )
        self.assertEqual(report["verdict"], "FAIL")
        self.assertTrue(report["complete"])
        self.assertEqual(report["exit_code"], 1)

    def test_broken_manifest_is_incomplete(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "SKILL.md").write_text(
                "---\nname: broken-test\ndescription: A sufficiently detailed fixture with a broken manifest.\n---\n"
                "# Broken Test\n\n## Usage\n\n```text\nexample\n```\n",
                encoding="utf-8",
            )
            (root / "skill.tests.json").write_text("{broken", encoding="utf-8")
            report = run_test(
                root, LoadedPolicy(Policy(sandbox="tempdir"), None), allow_exec=True
            )
        self.assertEqual(report["verdict"], "FAIL")
        self.assertFalse(report["complete"])
        self.assertEqual(report["exit_code"], 2)

    def test_policy_hash_is_semantic_and_stable(self):
        first = run_scan(
            ROOT / "examples" / "benign-skill",
            LoadedPolicy(Policy(), None),
        )
        second = run_scan(
            ROOT / "examples" / "benign-skill",
            LoadedPolicy(Policy(), None),
        )
        stricter = run_scan(
            ROOT / "examples" / "benign-skill",
            LoadedPolicy(Policy(pass_score=90.0), None),
        )
        self.assertEqual(first["policy_hash"], second["policy_hash"])
        self.assertNotEqual(first["policy_hash"], stricter["policy_hash"])
        self.assertEqual(len(first["policy_hash"]), 64)

    def test_verify_api_rejects_non_docker_policy(self):
        report = run_verify(
            ROOT / "examples" / "hello-skill",
            LoadedPolicy(Policy(sandbox="tempdir"), None),
            allow_exec=False,
        )
        self.assertEqual(report["verdict"], "FAIL")
        self.assertFalse(report["complete"])
        self.assertEqual(report["exit_code"], 2)
        self.assertIn("requires sandbox.backend='docker' or 'gvisor'", report["reasons"][0])

    def test_multi_scan_returns_one_final_verdict(self):
        report = run_scan_many(
            [
                ROOT / "examples" / "benign-skill",
                ROOT / "examples" / "malicious-skill",
            ],
            LoadedPolicy(Policy(), None),
        )
        self.assertEqual(report["verdict"], "FAIL")
        self.assertTrue(report["complete"])
        self.assertEqual(report["exit_code"], 1)
        self.assertEqual(report["scan"]["targets"], 2)
        self.assertEqual(report["scan"]["coverage"]["discovered"], 2)
        self.assertEqual(report["scan"]["coverage"]["scanned"], 2)
        self.assertEqual(len(report["scan"]["coverage"]["discovered_files"]), 2)
        self.assertGreater(report["scan"]["blocking"], 0)


class TestCLI(unittest.TestCase):
    def test_schema_command_exposes_one_verdict_contract(self):
        output = StringIO()
        with redirect_stdout(output):
            code = main(["schema"])
        schema = json.loads(output.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(schema["properties"]["verdict"]["enum"], ["PASS", "FAIL"])

    def test_all_public_result_shapes_match_schema(self):
        schema = json.loads(
            resources.files("agent_skill_check")
            .joinpath("schemas/result-1.0.schema.json")
            .read_text(encoding="utf-8")
        )
        validator = Draft202012Validator(schema)
        reports = {
            "scan": run_scan(
                ROOT / "examples" / "benign-skill",
                LoadedPolicy(Policy(), None),
            ),
            "test": run_test(
                ROOT / "examples" / "hello-skill",
                LoadedPolicy(Policy(), None),
                allow_exec=False,
            ),
            "verify": run_verify(
                ROOT / "examples" / "hello-skill",
                LoadedPolicy(Policy(sandbox="tempdir"), None),
                allow_exec=False,
            ),
            "multi-scan": run_scan_many(
                [
                    ROOT / "examples" / "benign-skill",
                    ROOT / "examples" / "hello-skill",
                ],
                LoadedPolicy(Policy(), None),
            ),
            "pre-target-error": error_result(
                "scan", None, "configuration failed before target resolution", "0.2.0"
            ),
        }
        for name, report in reports.items():
            with self.subTest(name=name):
                errors = sorted(
                    validator.iter_errors(report), key=lambda error: list(error.path)
                )
                self.assertEqual(
                    errors,
                    [],
                    "\n".join(error.message for error in errors),
                )

    def test_verify_rejects_non_docker_policy(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            config = root / "agent-skill-check.toml"
            config.write_text('[sandbox]\nbackend = "tempdir"\n', encoding="utf-8")
            output = StringIO()
            with redirect_stdout(output):
                code = main([
                    "verify",
                    str(ROOT / "examples" / "hello-skill"),
                    "--config",
                    str(config),
                    "--format",
                    "json",
                ])
            report = json.loads(output.getvalue())
        self.assertEqual(code, 2)
        self.assertEqual(report["verdict"], "FAIL")
        self.assertFalse(report["complete"])
        self.assertIn("requires sandbox.backend='docker' or 'gvisor'", report["reasons"][0])

    def test_multi_target_scan_ignores_policies_inside_each_untrusted_skill(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            first = root / "first"
            second = root / "second"
            first.mkdir()
            second.mkdir()
            (first / "SKILL.md").write_text("safe\n", encoding="utf-8")
            (second / "SKILL.md").write_text("safe\n", encoding="utf-8")
            (first / "agent-skill-check.toml").write_text(
                '[policy]\nfail_on = "HIGH"\n', encoding="utf-8"
            )
            (second / "agent-skill-check.toml").write_text(
                '[policy]\nfail_on = "MEDIUM"\n', encoding="utf-8"
            )
            output = StringIO()
            with redirect_stdout(output):
                code = main([
                    "scan", str(first), str(second), "--format", "json"
                ])
            report = json.loads(output.getvalue())
        self.assertEqual(code, 0)
        self.assertTrue(report["complete"])
        self.assertEqual(report["policy"]["source_trust"], "builtin")


if __name__ == "__main__":
    unittest.main()

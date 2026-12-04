import json
import os
import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree

from agent_skill_check.cli import main
from agent_skill_check.feedback import build_feedback
from agent_skill_check.history import build_history
from agent_skill_check.report import render_junit
from agent_skill_check.rule_governance import (
    build_rule_lock,
    load_bundled_rule_lock,
    verify_rule_lock,
)
from agent_skill_check.sbom import build_sbom
from agent_skill_check.scanner.rules import load_rules


class TestFeedback(unittest.TestCase):
    def test_report_omits_snippets_targets_and_secrets(self):
        result = {
            "action": "scan",
            "tool": {"version": "0.2.0"},
            "target": "C:\\Users\\alice\\private\\SKILL.md",
            "policy_hash": "a" * 64,
            "verdict": "FAIL",
            "complete": False,
            "exit_code": 2,
            "reasons": ["read C:\\Users\\alice\\private\\token.txt token=supersecret"],
            "policy": {"sandbox": {"backend": "docker"}},
            "scan": {
                "findings": [{
                    "rule_id": "hardcoded-secret",
                    "severity": "HIGH",
                    "message": "secret",
                    "file": "SKILL.md",
                    "line": 4,
                    "column": 1,
                    "snippet": "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
                }],
                "errors": [{"path": "/home/alice/private", "error": "failed"}],
            },
        }
        document = build_feedback(result)
        rendered = document["title"] + document["body"]
        self.assertIn("hardcoded-secret", rendered)
        self.assertNotIn("ghp_abcdefghijklmnopqrstuvwxyz0123456789", rendered)
        self.assertNotIn("C:\\Users\\alice", rendered)
        self.assertNotIn("/home/alice", rendered)
        self.assertNotIn("supersecret", rendered)


class TestHistory(unittest.TestCase):
    def test_summarizes_results_in_file_time_order(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            first = root / "first.json"
            second = root / "second.json"
            first.write_text(json.dumps({
                "action": "scan",
                "verdict": "PASS",
                "complete": True,
                "exit_code": 0,
                "scan": {"findings": [], "blocking": 0, "errors": []},
            }), encoding="utf-8")
            second.write_text(json.dumps({
                "action": "scan",
                "verdict": "FAIL",
                "complete": True,
                "exit_code": 1,
                "scan": {
                    "findings": [{"rule_id": "curl-pipe-shell", "severity": "CRITICAL"}],
                    "blocking": 1,
                    "errors": [],
                },
            }), encoding="utf-8")
            os.utime(first, (100, 100))
            os.utime(second, (200, 200))
            history = build_history([root])

        self.assertEqual(history["summary"]["runs"], 2)
        self.assertEqual(history["summary"]["blocking_delta"], 1)
        self.assertEqual(history["summary"]["top_rules"], {"curl-pipe-shell": 1})
        self.assertEqual(history["results"][0]["verdict"], "PASS")


class TestRuleGovernance(unittest.TestCase):
    def test_bundled_lock_matches_rules(self):
        rules = load_rules()
        self.assertEqual(verify_rule_lock(load_bundled_rule_lock(), rules), [])

    def test_changed_rule_fails_lock(self):
        rules = load_rules()
        lock = build_rule_lock(rules, "builtin", [])
        rules[0].severity = type(rules[0].severity).LOW
        self.assertTrue(verify_rule_lock(lock, rules))


class TestSbom(unittest.TestCase):
    def test_cyclonedx_document_has_root_and_dependency_graph(self):
        document = build_sbom()
        self.assertEqual(document["bomFormat"], "CycloneDX")
        self.assertEqual(document["specVersion"], "1.5")
        root_ref = document["metadata"]["component"]["bom-ref"]
        self.assertEqual(document["dependencies"][0]["ref"], root_ref)
        refs = {item["bom-ref"] for item in document["components"]}
        self.assertTrue({"ref", "dependsOn"} <= set(document["dependencies"][0]))
        self.assertTrue(all(item["ref"] in refs for item in document["dependencies"][1:]))


class TestProductCli(unittest.TestCase):
    def test_junit_reports_findings_as_failures(self):
        document = render_junit({
            "action": "scan",
            "verdict": "FAIL",
            "complete": True,
            "exit_code": 1,
            "scan": {
                "findings": [{
                    "rule_id": "curl-pipe-shell",
                    "severity": "CRITICAL",
                    "message": "curl piped to shell",
                    "file": "SKILL.md",
                    "line": 2,
                }],
                "errors": [],
            },
        })
        suite = ElementTree.fromstring(document)
        self.assertEqual(suite.attrib["tests"], "1")
        self.assertEqual(suite.attrib["failures"], "1")

    def test_rules_verify_and_sbom_commands(self):
        self.assertEqual(main(["rules", "verify"]), 0)
        with tempfile.TemporaryDirectory() as d:
            output = Path(d) / "sbom.json"
            self.assertEqual(main(["sbom", "--output", str(output)]), 0)
            self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["bomFormat"], "CycloneDX")


if __name__ == "__main__":
    unittest.main()

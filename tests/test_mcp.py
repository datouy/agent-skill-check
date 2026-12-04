import tempfile
import unittest
from pathlib import Path

from agent_skill_check.scanner import mcp
from agent_skill_check.scanner.rules import build_rules
from agent_skill_check.scanner.scanner import Scanner

ROOT = Path(__file__).resolve().parents[1]


class TestMCP(unittest.TestCase):
    def test_mcp_risky_findings(self):
        findings = Scanner().scan(ROOT / "examples" / "mcp-risky")
        ids = {f.rule_id for f in findings}
        for expected in ("mcp-shell-command", "mcp-inline-code", "mcp-env-secret"):
            self.assertIn(expected, ids)

    def test_invalid_mcp_json_is_incomplete(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "mcp.json"
            p.write_text('{"mcpServers": ', encoding="utf-8")
            scanner = Scanner()
            self.assertEqual(scanner.scan(p), [])
        self.assertEqual(len(scanner.errors), 1)
        self.assertIn("MCP-like JSON is invalid", scanner.errors[0]["error"])

    def test_structured_mcp_findings_respect_custom_rules_and_ignore(self):
        target = ROOT / "examples" / "mcp-risky"
        custom = Scanner(rules=build_rules([{
            "id": "custom",
            "severity": "LOW",
            "patterns": ["custom-token"],
            "targets": ["*.md"],
        }]))
        self.assertEqual(custom.scan(target), [])

        ignored = Scanner(ignore={
            "mcp-shell-command",
            "mcp-inline-code",
            "mcp-env-secret",
        })
        ids = {finding.rule_id for finding in ignored.scan(target)}
        self.assertNotIn("mcp-shell-command", ids)
        self.assertNotIn("mcp-inline-code", ids)
        self.assertNotIn("mcp-env-secret", ids)

    def test_http_localhost_prefix_does_not_hide_a_remote_host(self):
        data = {
            "mcpServers": {
                "lookalike": {"url": "http://localhost.evil.example/mcp"},
                "numeric": {"url": "http://127.example.com/mcp"},
                "local": {"url": "http://127.0.0.1:8080/mcp"},
                "missing": {"url": "https://"},
            }
        }
        findings = mcp.analyze(data, "", file_path="mcp.json")
        remote = {
            finding.snippet
            for finding in findings
            if finding.rule_id == "mcp-insecure-remote"
        }
        self.assertTrue(any("localhost.evil.example" in item for item in remote))
        self.assertTrue(any("127.example.com" in item for item in remote))
        self.assertTrue(any(item == "url=https://" for item in remote))
        self.assertFalse(any("127.0.0.1" in item for item in remote))

    def test_http_local_host_with_invalid_port_is_not_trusted(self):
        data = {
            "mcpServers": {
                "name-port": {"url": "http://localhost:80.evil.example/mcp"},
                "ip-port": {"url": "http://127.0.0.1:80.evil.example/mcp"},
                "non-numeric": {"url": "http://localhost:not-a-port/mcp"},
            }
        }
        findings = mcp.analyze(data, "", file_path="mcp.json")
        remote = {
            finding.snippet
            for finding in findings
            if finding.rule_id == "mcp-insecure-remote"
        }
        self.assertEqual(len(remote), 3)

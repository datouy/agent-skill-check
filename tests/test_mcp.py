import unittest
import tempfile
from pathlib import Path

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

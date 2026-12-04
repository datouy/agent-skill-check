import json
import tempfile
import unittest
from pathlib import Path

from agent_skill_check.baseline import load_baseline
from agent_skill_check.config import LoadedPolicy, Policy
from agent_skill_check.service import run_scan

ROOT = Path(__file__).resolve().parents[1]


class TestBaseline(unittest.TestCase):
    def test_existing_findings_can_be_triaged_without_hiding_new_ones(self):
        initial = run_scan(
            ROOT / "examples" / "malicious-skill", LoadedPolicy(Policy(), None)
        )
        fingerprints = {
            item["fingerprint"] for item in initial["scan"]["findings"]
        }
        baselined = run_scan(
            ROOT / "examples" / "malicious-skill",
            LoadedPolicy(Policy(), None),
            baseline=fingerprints,
        )
        self.assertEqual(baselined["verdict"], "PASS")
        self.assertEqual(baselined["scan"]["blocking"], 0)
        self.assertEqual(baselined["scan"]["baseline"]["new"], 0)
        self.assertGreater(baselined["scan"]["baseline"]["existing"], 0)
        self.assertTrue(
            all(item["baseline_state"] == "existing" for item in baselined["scan"]["findings"])
        )

    def test_new_fingerprint_still_blocks(self):
        initial = run_scan(
            ROOT / "examples" / "malicious-skill", LoadedPolicy(Policy(), None)
        )
        fingerprints = {
            item["fingerprint"] for item in initial["scan"]["findings"][1:]
        }
        result = run_scan(
            ROOT / "examples" / "malicious-skill",
            LoadedPolicy(Policy(), None),
            baseline=fingerprints,
        )
        self.assertEqual(result["verdict"], "FAIL")
        self.assertGreater(result["scan"]["blocking"], 0)
        self.assertEqual(result["scan"]["baseline"]["new"], 1)

    def test_loads_result_and_explicit_fingerprint_formats(self):
        first = run_scan(
            ROOT / "examples" / "benign-skill", LoadedPolicy(Policy(), None)
        )
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            result_path = root / "result.json"
            result_path.write_text(json.dumps(first), encoding="utf-8")
            self.assertEqual(load_baseline(result_path), set())
            fingerprint = "sha256:" + "a" * 64
            fingerprints_path = root / "baseline.json"
            fingerprints_path.write_text(
                json.dumps({"fingerprints": [fingerprint]}), encoding="utf-8"
            )
            self.assertEqual(load_baseline(fingerprints_path), {fingerprint})

    def test_rejects_invalid_fingerprints(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "baseline.json"
            path.write_text('{"fingerprints":["bad"]}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "invalid baseline fingerprint"):
                load_baseline(path)


if __name__ == "__main__":
    unittest.main()

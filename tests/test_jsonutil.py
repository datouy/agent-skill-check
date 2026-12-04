import json
import unittest

from agent_skill_check.jsonutil import MAX_JSON_DEPTH, loads_bounded_json


class TestBoundedJson(unittest.TestCase):
    def test_accepts_depth_at_limit(self):
        text = "[" * MAX_JSON_DEPTH + "0" + "]" * MAX_JSON_DEPTH
        self.assertIsInstance(loads_bounded_json(text), list)

    def test_rejects_depth_above_limit(self):
        text = "[" * (MAX_JSON_DEPTH + 1) + "]" * (MAX_JSON_DEPTH + 1)
        with self.assertRaisesRegex(RecursionError, "nesting exceeds"):
            loads_bounded_json(text)

    def test_brackets_inside_strings_do_not_count(self):
        value = "[[[{{"
        self.assertEqual(loads_bounded_json(json.dumps(value), max_depth=1), value)

    def test_invalid_json_still_fails(self):
        with self.assertRaises(json.JSONDecodeError):
            loads_bounded_json("{")

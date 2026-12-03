import tempfile
import unittest
from pathlib import Path

from agent_skill_check.config import CONFIG_NAME, PolicyError, find_policy, load_policy


class TestPolicyDiscovery(unittest.TestCase):
    def test_discovers_policy_upward(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            child = root / "skills" / "demo"
            child.mkdir(parents=True)
            policy = root / CONFIG_NAME
            policy.write_text(
                "[policy]\npass_score = 88\nfail_on = \"MEDIUM\"\n",
                encoding="utf-8",
            )
            loaded = load_policy(child)
        self.assertEqual(loaded.source.name, CONFIG_NAME)
        self.assertEqual(loaded.policy.pass_score, 88.0)
        self.assertEqual(loaded.policy.fail_on, "MEDIUM")

    def test_explicit_policy_wins(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            first = root / "first.toml"
            second = root / "second.toml"
            first.write_text("[policy]\npass_score = 10\n", encoding="utf-8")
            second.write_text("[policy]\npass_score = 90\n", encoding="utf-8")
            self.assertEqual(find_policy(root, first), first.resolve())
            self.assertEqual(load_policy(root, second).policy.pass_score, 90.0)

    def test_missing_explicit_policy_fails(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(PolicyError):
                load_policy(d, Path(d) / "missing.toml")


class TestPolicyValidation(unittest.TestCase):
    def _load(self, text):
        with tempfile.TemporaryDirectory() as d:
            policy = Path(d) / CONFIG_NAME
            policy.write_text(text, encoding="utf-8")
            return load_policy(d).policy

    def test_sections_and_values(self):
        policy = self._load(
            """
[policy]
pass_score = 75.5
fail_on = "CRITICAL"
require_structure = false
require_tests = false

[scan]
max_files = 20
max_file_size = 4096
ignore = ["rm-rf", "rm-rf"]

[sandbox]
backend = "docker"
timeout_seconds = 5
docker_image = "example.invalid/scanner@sha256:deadbeef"
"""
        )
        self.assertEqual(policy.pass_score, 75.5)
        self.assertEqual(policy.fail_on, "CRITICAL")
        self.assertFalse(policy.require_structure)
        self.assertFalse(policy.require_tests)
        self.assertEqual(policy.max_files, 20)
        self.assertEqual(policy.max_file_size, 4096)
        self.assertEqual(policy.ignore, ("rm-rf",))
        self.assertEqual(policy.sandbox, "docker")
        self.assertEqual(policy.timeout_seconds, 5)

    def test_unknown_keys_are_rejected(self):
        for text in (
            "[policy]\nsurprise = true\n",
            "[scan]\nsurprise = true\n",
            "[sandbox]\nsurprise = true\n",
            "[other]\nvalue = true\n",
        ):
            with self.subTest(text=text), self.assertRaises(PolicyError):
                self._load(text)

    def test_wrong_types_are_rejected(self):
        for text in (
            "[policy]\npass_score = \"70\"\n",
            "[policy]\nrequire_tests = 1\n",
            "[scan]\nmax_files = 1.5\n",
            "[scan]\nignore = \"rm-rf\"\n",
            "[sandbox]\ntimeout_seconds = true\n",
        ):
            with self.subTest(text=text), self.assertRaises(PolicyError):
                self._load(text)

    def test_out_of_range_values_are_rejected(self):
        for text in (
            "[policy]\npass_score = 101\n",
            "[policy]\nfail_on = \"SEVERE\"\n",
            "[scan]\nmax_files = 0\n",
            "[scan]\nmax_file_size = 100000001\n",
            "[sandbox]\nbackend = \"vm\"\n",
            "[sandbox]\ntimeout_seconds = 301\n",
        ):
            with self.subTest(text=text), self.assertRaises(PolicyError):
                self._load(text)


if __name__ == "__main__":
    unittest.main()

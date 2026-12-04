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

    def test_skill_cannot_supply_its_own_trusted_policy(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            skill = root / "skills" / "demo"
            skill.mkdir(parents=True)
            (skill / "SKILL.md").write_text("safe\n", encoding="utf-8")
            policy = skill / CONFIG_NAME
            policy.write_text('[policy]\nfail_on = "CRITICAL"\n', encoding="utf-8")

            loaded = load_policy(skill)
            with self.assertRaisesRegex(PolicyError, "untrusted Skill"):
                load_policy(skill, policy)
            explicit = load_policy(skill, policy, allow_local_policy=True)
            discovered = load_policy(skill, allow_local_policy=True)

        self.assertIsNone(loaded.source)
        self.assertEqual(loaded.source_trust, "builtin")
        self.assertEqual(explicit.policy.fail_on, "CRITICAL")
        self.assertEqual(explicit.source_trust, "local-development")
        self.assertEqual(discovered.source, policy.resolve())
        self.assertEqual(discovered.source_trust, "local-development")

    def test_workspace_policy_above_skill_is_trusted(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            skill = root / "skills" / "demo"
            skill.mkdir(parents=True)
            (skill / "SKILL.md").write_text("safe\n", encoding="utf-8")
            policy = root / CONFIG_NAME
            policy.write_text('[policy]\nfail_on = "LOW"\n', encoding="utf-8")
            loaded = load_policy(skill)
        self.assertEqual(loaded.source, policy.resolve())
        self.assertEqual(loaded.source_trust, "external")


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
network_allowlist = ["API.Example.COM", "api.example.com"]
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
        self.assertEqual(policy.network_allowlist, ("api.example.com",))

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
            "[sandbox]\nnetwork_allowlist = \"api.example.com\"\n",
            "[sandbox]\nnetwork_allowlist = [\"https://api.example.com\"]\n",
        ):
            with self.subTest(text=text), self.assertRaises(PolicyError):
                self._load(text)

    def test_scoped_exceptions_are_parsed(self):
        policy = self._load(
            """
[[scan.exceptions]]
rule = "hardcoded-secret"
owner = "security-team"
reason = "Published fixture contains a deliberately fake token."
expires = "2099-12-31"
path = "examples/*.py"
fingerprint = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
"""
        )
        self.assertEqual(len(policy.exceptions), 1)
        self.assertEqual(policy.exceptions[0].owner, "security-team")

    def test_invalid_exceptions_fail_closed(self):
        fixtures = (
            """
[[scan.exceptions]]
rule = "hardcoded-secret"
owner = "security-team"
reason = "Missing scope and expiry."
""",
            """
[[scan.exceptions]]
rule = "hardcoded-secret"
owner = "security-team"
reason = "Absolute paths are not allowed."
expires = "2099-12-31"
path = "/SKILL.md"
""",
            """
[[scan.exceptions]]
rule = "hardcoded-secret"
owner = "security-team"
reason = "A malformed fingerprint is not allowed."
expires = "2099-12-31"
fingerprint = "deadbeef"
""",
        )
        for text in fixtures:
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

    def test_deeply_nested_policy_fails_closed(self):
        with self.assertRaisesRegex(PolicyError, "cannot load policy"):
            self._load("value = " + "[" * 3000 + "]" * 3000 + "\n")


if __name__ == "__main__":
    unittest.main()

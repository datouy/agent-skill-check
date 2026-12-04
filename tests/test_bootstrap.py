import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from agent_skill_check.bootstrap import initialise_skill, run_doctor
from agent_skill_check.cli import main
from agent_skill_check.config import load_policy
from agent_skill_check.evaluator.manifest import load_manifest
from agent_skill_check.fs import find_link_component


class TestBootstrap(unittest.TestCase):
    def test_init_creates_valid_policy_and_manifest_once(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "demo-skill"
            root.mkdir()
            first = initialise_skill(root)
            (root / "skill.tests.json").write_text(
                (root / "skill.tests.json").read_text(encoding="utf-8")
                + "\n",
                encoding="utf-8",
            )
            second = initialise_skill(root)
            load_policy(root)
            manifest = load_manifest(root)

        self.assertEqual(len(first["created"]), 2)
        self.assertEqual(second["created"], [])
        self.assertEqual(len(second["skipped"]), 2)
        self.assertEqual(manifest["name"], "demo-skill")

    def test_cli_init_emits_json(self):
        with tempfile.TemporaryDirectory() as d:
            output = StringIO()
            with redirect_stdout(output):
                code = main(["init", d, "--format", "json"])
            result = json.loads(output.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(len(result["created"]), 2)

    def test_cli_init_creates_a_new_nested_directory(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "skills" / "new-skill"
            output = StringIO()
            with redirect_stdout(output):
                code = main(["init", str(root), "--format", "json"])
            result = json.loads(output.getvalue())

        self.assertEqual(code, 0)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(Path(result["root"]), root.resolve())
        self.assertEqual(len(result["created"]), 2)

    def test_init_rejects_link_like_root(self):
        with patch("agent_skill_check.fs.is_link_like", return_value=True):
            with self.assertRaisesRegex(ValueError, "symlink or junction"):
                initialise_skill("link-like-root")

    def test_init_rejects_link_like_ancestor(self):
        with tempfile.TemporaryDirectory() as d:
            ancestor = Path(d) / "linked-parent"
            target = ancestor / "new-skill"
            with patch(
                "agent_skill_check.fs.is_link_like",
                side_effect=lambda value: Path(value) == ancestor,
            ):
                with self.assertRaisesRegex(ValueError, "symlink or junction"):
                    initialise_skill(target)

    def test_init_checks_parent_components_before_normalizing_dot_dot(self):
        with tempfile.TemporaryDirectory() as d:
            ancestor = Path(d) / "linked-parent"
            target = ancestor / ".." / "new-skill"
            with patch(
                "agent_skill_check.fs.is_link_like",
                side_effect=lambda value: Path(value) == ancestor,
            ):
                with self.assertRaisesRegex(ValueError, "symlink or junction"):
                    initialise_skill(target)

    def test_system_path_alias_is_not_treated_as_a_skill_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            alias = Path(d) / "system-alias"
            leaf = alias / "new-skill"
            with (
                patch("agent_skill_check.fs._SYSTEM_LINK_ALIASES", frozenset({alias})),
                patch(
                    "agent_skill_check.fs.is_link_like",
                    side_effect=lambda value: Path(value) == alias,
                ),
            ):
                self.assertIsNone(find_link_component(leaf))

    def test_doctor_without_docker_is_diagnostic(self):
        result = run_doctor(check_docker=False)
        self.assertEqual(result["status"], "PASS")
        self.assertTrue(result["python"]["supported"])
        self.assertFalse(result["docker"]["checked"])


if __name__ == "__main__":
    unittest.main()

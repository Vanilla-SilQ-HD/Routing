import os
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from scripts.ci_scope import needs_refresh

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
PR = {"GITHUB_EVENT_NAME": "pull_request", "BASE_SHA": "a" * 40, "HEAD_SHA": "b" * 40}
PARENTS = f"{PR['BASE_SHA']} {PR['HEAD_SHA']}\n".encode()


class ChangeScopeTests(unittest.TestCase):
    def test_only_reviewed_low_risk_files_can_skip_live_sources(self):
        for name in ("README.md", "docs/Настройка.md", "tests/test_builder.py", "requirements-dev.txt", "routing/web/start.js", ".github/dependabot.yml"):
            with self.subTest(path=name), patch("scripts.ci_scope.subprocess.check_output", side_effect=[PARENTS, f"docs/a.md\0{name}\0".encode()]) as git:
                self.assertFalse(needs_refresh(PR))
                args = git.call_args.args[0]
                self.assertIn("--no-renames", args)
                self.assertEqual(args[-3:], ["HEAD^1", "HEAD", "--"])

    def test_mixed_or_unknown_changes_always_refresh(self):
        for path in (
            "config/policy.json", "config/tools-lock.json", "scripts/build.py", "routing/compiler.py", "routing/web/report.js",
            "schemas/output/manifest.json", "requirements.txt", "examples/singbox-client.json", ".github/workflows/build.yml",
            "README.md\nconfig/sources.json", "new-file",
        ):
            with self.subTest(path=path), patch("scripts.ci_scope.subprocess.check_output", side_effect=[PARENTS, f"{path}\0README.md\0".encode()]):
                self.assertTrue(needs_refresh(PR))

    def test_missing_or_unexpected_git_history_never_skips_a_refresh(self):
        for output in ([b""], [PARENTS[::-1]], [PARENTS, b""], [PARENTS, b"README.md"], [PARENTS, b"docs/\xff\0"], [subprocess.TimeoutExpired("git", 30)]):
            with self.subTest(output=output), patch("scripts.ci_scope.subprocess.check_output", side_effect=output):
                self.assertTrue(needs_refresh(PR))
        for event in ("schedule", "push", "workflow_dispatch", ""):
            with self.subTest(event=event), patch("scripts.ci_scope.subprocess.check_output") as git:
                self.assertTrue(needs_refresh(dict(PR, GITHUB_EVENT_NAME=event)))
                self.assertTrue(needs_refresh(dict(PR, BASE_SHA="")))
                git.assert_not_called()

    def test_all_main_prs_require_the_same_six_checks(self):
        build, security = (yaml.load((WORKFLOWS / name).read_bytes(), Loader=yaml.BaseLoader) for name in ("build.yml", "codeql.yml"))
        for workflow in (build, security):
            self.assertEqual(workflow["on"]["pull_request"], {"branches": ["main"]})
        jobs = build["jobs"]
        self.assertEqual(jobs["quality"]["name"], "Lint and unit tests")
        self.assertEqual(jobs["quality"]["strategy"]["matrix"]["python-version"], ["3.11", "3.12", "3.13", "3.14"])
        self.assertEqual(security["jobs"]["analyze"]["name"], "Python security analysis")
        self.assertEqual(jobs["build"].get("name", "build"), "build")
        self.assertEqual(jobs["build"]["if"], "always()")
        self.assertEqual(set(jobs["build"]["needs"]), {"quality", "pinned", "refresh"})
        self.assertEqual(jobs["refresh"]["if"], "needs.pinned.outputs.refresh == 'true'")
        self.assertEqual(set(jobs["publish"]["needs"]), {"build", "refresh"})
        self.assertEqual(jobs["publish"]["if"], "github.ref == 'refs/heads/main'")

    def test_build_rejects_skipped_failed_or_cancelled_dependencies(self):
        bash = Path(os.environ.get("PROGRAMFILES", "C:/Program Files")) / "Git/bin/bash.exe" if os.name == "nt" else Path("/bin/bash")
        if not bash.is_file():
            self.skipTest("Bash is required to exercise the GitHub Actions step")
        workflow = yaml.load((WORKFLOWS / "build.yml").read_bytes(), Loader=yaml.BaseLoader)
        step = workflow["jobs"]["build"]["steps"][0]["run"]
        defaults = dict(os.environ, QUALITY="success", PINNED="success", LIVE="true", REFRESH="success", EVENT="pull_request")
        for changes, expected in (
            ({}, True),
            ({"LIVE": "false", "REFRESH": "skipped"}, True),
            ({"EVENT": "push"}, True),
            ({"EVENT": "schedule", "LIVE": "false", "REFRESH": "skipped"}, False),
            ({"LIVE": "", "REFRESH": "skipped"}, False),
            ({"LIVE": "false"}, False),
            ({"QUALITY": "failure"}, False),
            ({"PINNED": "cancelled"}, False),
            ({"REFRESH": "failure"}, False),
            ({"REFRESH": "skipped"}, False),
        ):
            with self.subTest(changes=changes):
                result = subprocess.run([str(bash), "-e", "-c", step], env=defaults | changes, capture_output=True, timeout=15)
                self.assertEqual(result.returncode == 0, expected, result.stderr)

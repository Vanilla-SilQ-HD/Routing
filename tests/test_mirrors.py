import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from routing.mirrors import DATA_FILES, PAGES_FILES, checksums, prepare_data, verify_data, verify_pages
from routing.release import PublishError
from scripts.check_mirrors import wait_for_pages_artifact


class MirrorTests(unittest.TestCase):
    def test_artifact_contains_only_verified_files(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            for filename in DATA_FILES | {"report.html", "excluded.json"}:
                (root / filename).write_bytes(filename.encode())
            data = root / "data"
            prepare_data(root, data, "owner/Routing")
            hashes = checksums(data, DATA_FILES | {"README.md"})
            verify_data(data, hashes)
            (data / "other").touch()
            with self.assertRaises(PublishError):
                verify_data(data, hashes)
            (data / "other").unlink()
            (data / "blocked-services-udp.srs").write_bytes(b"changed")
            with self.assertRaises(PublishError):
                verify_data(data, hashes)

    def test_pages_check_retries_only_stale_or_missing_files_and_fails_on_timeout(self):
        expected = {name: hashlib.sha256(name.encode()).hexdigest() for name in PAGES_FILES}
        attempts = []

        def fetch(url):
            name = url.partition("?")[0].removeprefix("https://owner.github.io/Routing/")
            attempts.append(name)
            if name == "catalog.json" and attempts.count(name) == 1:
                raise TimeoutError
            if name == "blocked-domains.srs" and attempts.count(name) == 1:
                return "stale"
            return expected[name]

        with patch("routing.mirrors._remote_hash", side_effect=fetch), patch("routing.mirrors.time.sleep"):
            verify_pages("owner/Routing", expected)
            self.assertEqual(len(attempts), len(expected) + 2)
            self.assertTrue({"domains/index.json", "domains/smart/index.json", "domains/compact/index.json"}.issubset(attempts))
            attempts.clear()
            with self.assertRaisesRegex(PublishError, "blocked-domains.srs"):
                verify_pages("owner/Routing", expected, timeout=0)
            with self.assertRaises(PublishError):
                verify_pages("owner/Routing", {})

    def test_indexing_waits_for_this_attempt_not_a_previous_pages_artifact(self):
        github = Mock(base="https://api.github.com/repos/owner/Routing")
        github.request.side_effect = [{"artifacts": [{"id": 11, "expired": False}]}, {"artifacts": [{"id": 12, "expired": False}]}]
        with patch("scripts.check_mirrors.time.sleep") as delay:
            wait_for_pages_artifact(github, 100, 12)
            delay.assert_called_once()

    def test_orphan_mirror_is_idempotent_and_preserves_unexpected_remote_files(self):
        bash = Path(os.environ.get("PROGRAMFILES", "C:/Program Files")) / "Git/bin/bash.exe" if os.name == "nt" else Path("/bin/bash")
        if not bash.is_file():
            self.skipTest("Bash is required to exercise the GitHub Actions step")
        script = Path(__file__).resolve().parents[1] / "scripts/publish_data.sh"
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            remote, repo = root / "origin.git", root / "checkout"
            repo.mkdir()
            env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
            env.update(RUNNER_TEMP=root.as_posix(), RELEASE_TAG="fixture", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")

            def git(*args):
                return subprocess.check_output(["git", *args], cwd=repo, env=env, text=True, timeout=20).strip()

            def publish():
                return subprocess.run([str(bash), script.as_posix()], cwd=repo, env=env, capture_output=True, timeout=30)

            git("init", "--bare", "--quiet", str(remote))
            git("init", "--quiet")
            git("remote", "add", "origin", str(remote))
            (repo / "private.txt").write_text("outside the mirror")
            data = repo / "data-branch"
            data.mkdir()
            (data / "one").write_text("first")
            (data / "two").write_text("preserve")
            first = publish()
            self.assertEqual(first.returncode, 0, first.stderr)
            head = git("ls-remote", "--refs", "origin", "refs/heads/data")
            self.assertEqual(publish().returncode, 0)
            self.assertEqual(git("ls-remote", "--refs", "origin", "refs/heads/data"), head)
            (data / "one").write_text("second")
            changed = publish()
            self.assertEqual(changed.returncode, 0, changed.stderr)
            next_head = git("ls-remote", "--refs", "origin", "refs/heads/data")
            self.assertNotEqual(next_head, head)
            self.assertEqual(git("--git-dir", str(remote), "rev-list", "--count", "data"), "1")
            self.assertEqual(git("--git-dir", str(remote), "ls-tree", "--name-only", "data").splitlines(), ["one", "two"])
            (data / "two").unlink()
            self.assertNotEqual(publish().returncode, 0)
            self.assertEqual(git("ls-remote", "--refs", "origin", "refs/heads/data"), next_head)

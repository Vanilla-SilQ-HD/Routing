import datetime as dt
import gzip
import hashlib
import io
import json
import os
import tempfile
import unittest
import urllib.request
import warnings
import zipfile
from contextlib import chdir
from pathlib import Path
from unittest.mock import patch

from routing.baseline import BaselineError, _last_check, _verify_metadata, read_member, read_rules, restore
from routing.datasets import DATASET_NAMES
from routing.errors import RoutingError
from routing.github import GitHub, GitHubError
from routing.net import CredentialSafeRedirect
from routing.release import PublishError, check_release_target, fingerprint, release_identity, stable_check
from scripts.build import BuildError, validate_previous
from scripts.load_baseline import main


def archive(name, payload):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as output:
        output.writestr("../../unexpected", "untrusted")
        output.writestr(name, payload)
    return stream.getvalue()


class BaselineArtifactTests(unittest.TestCase):
    def setUp(self):
        self.github = GitHub("owner/Routing", "token")

    def test_only_one_bounded_member_is_read_without_extracting_paths(self):
        large = b"x" * (3 * 1024 * 1024)
        blob = archive("manifest.json", large)
        self.assertEqual(read_member(blob, "manifest.json", len(large)), large)
        with self.assertRaises(BaselineError):
            read_member(blob, "manifest.json", len(large) - 1)
        with self.assertRaises(BaselineError):
            read_member(blob, "missing", 100)
        stream = io.BytesIO(blob)
        with warnings.catch_warnings(), zipfile.ZipFile(stream, "a") as duplicate:
            warnings.simplefilter("ignore", UserWarning)
            duplicate.writestr("manifest.json", "{}")
        with self.assertRaises(BaselineError):
            read_member(stream.getvalue(), "manifest.json", len(large))

    def test_legacy_and_current_rules_are_size_limited(self):
        rules = b'{"version":3,"rules":[{"domain":["example.com"]}]}'
        for name, blob in (("blocked-domains.json.gz", gzip.compress(rules)), ("routing-evidence.zip", archive("blocked-domains.json", rules))):
            with self.subTest(name=name):
                self.assertEqual(read_rules(name, blob), rules)
                with patch("routing.baseline.RULE_LIMIT", len(rules) - 1), self.assertRaises(BaselineError):
                    read_rules(name, blob)

    def test_signed_storage_redirect_drops_the_token_and_keeps_the_signed_query(self):
        from routing.github import _TokenFollowRedirect

        handler = _TokenFollowRedirect()
        signed = "https://storage.example/file?sig=a%2Fb"
        handler.location = signed
        request = urllib.request.Request("https://api.github.com/artifact", headers={"Authorization": "Bearer fixture-token"})
        redirected = handler.redirect_request(request, None, 302, "Found", {}, "https://storage.example/file?sig=a%252Fb")
        self.assertIsNone(redirected.get_header("Authorization"))
        self.assertIsNone(redirected.get_header("Host"))
        self.assertEqual(redirected.full_url, signed)

    def test_token_is_removed_on_signed_storage_redirect(self):
        handler = CredentialSafeRedirect()
        request = urllib.request.Request("https://api.github.com/artifact", headers={"Authorization": "Bearer fixture-token"})
        redirected = handler.redirect_request(request, None, 302, "Found", {}, "https://storage.example/file")
        self.assertIsNone(redirected.get_header("Authorization"))
        with self.assertRaises(RoutingError):
            handler.redirect_request(request, None, 302, "Found", {}, "http://storage.example/file")

    def test_binary_downloads_pick_the_media_type_github_redirects(self):
        with patch("routing.github._redirecting_opener") as factory:
            response = factory.return_value.open.return_value.__enter__.return_value
            response.url = "https://storage.example/file"
            response.read.return_value = b"PK\x03\x04"
            self.github.request("GET", self.github.base + "/releases/assets/7", binary=True)
            asset_request = factory.return_value.open.call_args.args[0]
            factory.reset_mock()
            response = factory.return_value.open.return_value.__enter__.return_value
            response.url = "https://storage.example/file"
            response.read.return_value = b"PK\x03\x04"
            self.github.request("GET", self.github.base + "/actions/artifacts/7/zip", binary=True)
            artifact_request = factory.return_value.open.call_args.args[0]
        # Assets redirect only for octet-stream alone; artifacts answer octet-stream alone with 415.
        self.assertEqual(asset_request.get_header("Accept"), "application/octet-stream")
        self.assertEqual(artifact_request.get_header("Accept"), "application/vnd.github+json")
        self.assertEqual(artifact_request.get_header("X-github-api-version"), "2022-11-28")

    def test_get_rejects_credentials_outside_github_api(self):
        with self.assertRaises(GitHubError):
            self.github.request("GET", "https://example.com/repos/owner/Routing")

    def test_get_enforces_the_response_size_limit(self):
        with patch.object(self.github, "opener") as factory:
            response = factory.open.return_value.__enter__.return_value
            response.read.return_value = b"x" * 101
            with self.assertRaises(GitHubError):
                self.github.request("GET", self.github.base, limit=100)

    def test_binary_download_rejects_a_json_body(self):
        with patch("routing.github._redirecting_opener") as factory:
            response = factory.return_value.open.return_value.__enter__.return_value
            response.url = "https://storage.example/file"
            response.read.return_value = b'{"url": "https://github.com/owner/Routing/releases/assets/7", "documentation_url": "https://docs.github.com"}'
            with self.assertRaisesRegex(GitHubError, "error document"):
                self.github.request("GET", self.github.base + "/releases/assets/7", binary=True)

    def test_only_empty_release_inventory_allows_bootstrap(self):
        with patch.object(self.github, "request", side_effect=[None, []]) as request:
            self.assertIsNone(self.github.latest())
            self.assertEqual(request.call_args_list[0].args[1], self.github.base + "/releases/latest")
            self.assertEqual(request.call_args_list[1].args[1], self.github.base + "/releases?per_page=1")
        with patch.object(self.github, "request", side_effect=[None, [{"prerelease": True}]]), self.assertRaises(GitHubError):
            self.github.latest()
        for release in ({"draft": True, "prerelease": False}, {"draft": False, "prerelease": True}, {}):
            with patch.object(self.github, "request", return_value=release), self.assertRaises(GitHubError):
                self.github.latest()

    def test_reset_requires_explicit_manual_run_on_main_and_clean_destination(self):
        with tempfile.TemporaryDirectory() as folder, chdir(folder), patch.dict(os.environ, {"RESET_BASELINE": "true"}, clear=True):
            for event, ref in [("schedule", "refs/heads/main"), ("pull_request", "refs/pull/42/merge"), ("workflow_dispatch", "refs/heads/topic")]:
                with patch.dict(os.environ, GITHUB_EVENT_NAME=event, GITHUB_REF=ref), self.assertRaises(BaselineError):
                    main()
            with patch.dict(os.environ, GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF="refs/heads/main"):
                main()
            self.assertFalse(Path("previous").exists())
            Path("previous").mkdir()
            with self.assertRaisesRegex(BaselineError, "reuse"):
                main()

    def test_invalid_repository_is_rejected(self):
        with patch.dict(os.environ, {"GITHUB_REPOSITORY": "bad/name!"}, clear=True), self.assertRaises(BaselineError):
            main()


class ReleaseBaselineTests(unittest.TestCase):
    def setUp(self):
        self.github = GitHub("owner/Routing", "token")
        self.commit = "a" * 40
        self.tag = "v2026.11.06-42-1"
        self.latest = {
            "id": 9,
            "draft": False,
            "prerelease": False,
            "tag_name": self.tag,
            "target_commitish": self.commit,
            "assets": [{"name": "manifest.json", "digest": "sha256:" + "a" * 64}],
        }
        self.sums = {name + ".srs": "f" * 64 for name in DATASET_NAMES}
        self.manifest = {
            "schema_version": 1,
            "built_at": "2026-11-06T00:00:00+00:00",
            "offline_replay": False,
            "configuration_sha256": {},
            "environment": {"repository": self.github.repository, "github_commit": self.commit},
            "output": {"files": self.sums},
            "validation": {"baseline": "previous-successful-or-approved-manifest"},
            "service_networks": {"validation": {"fetch_errors": {}}},
            "service_udp": {"validation": {"fetch_errors": {"voice": "timeout"}, "restored_from_built_at": "2026-11-05T23:00:00+00:00"}},
        }
        self.metadata = {
            "schema_version": 1,
            "built_at": self.manifest["built_at"],
            "github_commit": self.commit,
            "run_url": "https://github.com/owner/Routing/actions/runs/42/attempts/1",
            "fingerprint": fingerprint(self.manifest),
            "dataset_srs_sha256": {name: "f" * 64 for name in DATASET_NAMES},
            "srs_sha256": "f" * 64,
            "service_srs_sha256": "f" * 64,
        }

    def test_only_approved_stable_release_with_matching_tag_commit_and_datasets_is_accepted(self):
        def verify(release, metadata):
            _verify_metadata(self.github.repository, release, metadata, self.manifest, self.sums)

        verify(self.latest, self.metadata)
        for field, value in (("tag_name", "v2026.11.06-43-1"), ("target_commitish", "b" * 40), ("draft", True), ("prerelease", True)):
            with self.subTest(field=field), self.assertRaises(BaselineError):
                verify({**self.latest, field: value}, self.metadata)
        for field, value in (("schema_version", 2), ("github_commit", "c" * 40), ("fingerprint", "0" * 64), ("dataset_srs_sha256", {}), ("built_at", "stale")):
            with self.subTest(field=field), self.assertRaises(BaselineError):
                verify(self.latest, {**self.metadata, field: value})
        self.manifest["validation"]["baseline"] = "large-change-candidate"
        with self.assertRaises(BaselineError):
            verify(self.latest, self.metadata)
        verify(dict(self.latest, tag_name="candidate-2026.11.06-42-1"), self.metadata)

    def test_release_moving_during_build_blocks_publication(self):
        validation = {"baseline": "previous-successful-or-approved-manifest", "baseline_release": release_identity(self.latest)}
        check_release_target(validation, self.latest)
        for changed in (None, dict(self.latest, id=10), dict(self.latest, tag_name="moved"), dict(self.latest, assets=[])):
            with self.subTest(changed=changed), self.assertRaises(PublishError):
                check_release_target(validation, changed)

    def test_unchanged_release_uses_check_date_without_changing_original_build_time(self):
        policy = {"validation": {"max_previous_age_days": 7, "max_output_drop_fraction": 0.2, "max_output_growth_fraction": 0.5}}
        built = dt.datetime.fromisoformat(self.manifest["built_at"])
        checked = built + dt.timedelta(days=10)
        previous = dict(self.manifest, sources=[], output={"total_conditions": 1200})
        with self.assertRaisesRegex(BuildError, "stale"):
            validate_previous(previous, [], 1200, policy, now=checked)
        previous["_stable"] = {"release": release_identity(self.latest), "verification": {"checked_at": checked.isoformat()}}
        validation = validate_previous(previous, [], 1200, policy, now=checked)
        self.assertEqual(validation["baseline_built_at"], built.isoformat())
        self.assertEqual(validation["baseline_checked_at"], checked.isoformat())
        with self.assertRaisesRegex(BuildError, "stale"):
            validate_previous(previous, [], 1200, policy, now=checked + dt.timedelta(days=8))

    def test_incomplete_or_corrupt_release_cannot_leave_a_partial_baseline(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(self.github, "latest", return_value=self.latest):
            out = Path(folder) / "previous"
            with self.assertRaisesRegex(BaselineError, "Missing"):
                restore(self.github, out)
            self.latest["assets"].append({"name": "SHA256SUMS", "size": 1, "id": 3, "digest": "sha256:" + "0" * 64})
            with patch.object(self.github, "request", return_value=b"x"), self.assertRaisesRegex(BaselineError, "digest"):
                restore(self.github, out)
            self.assertFalse(out.exists())

    def test_freshness_uses_only_matching_successful_checks_and_preserves_a_stale_service(self):
        self.manifest["built_at"] = dt.datetime.now(dt.UTC).isoformat()
        check = stable_check(self.manifest, {"status": "unchanged", "tag": self.tag})
        self.assertEqual(check["service_networks"], check["checked_at"])
        self.assertEqual(check["service_udp"], "2026-11-05T23:00:00+00:00")
        run = {"head_branch": "main", "conclusion": "success", "event": "schedule", "id": 43, "head_sha": self.commit}
        runs = {"workflow_runs": [dict(run, event="pull_request"), dict(run, conclusion="failure"), dict(run, head_branch="other"), run]}

        def refresh(record):
            blob = archive("stable-check.json", json.dumps(record))
            artifacts = {"artifacts": [{"name": "stable-release-check", "id": 9, "expired": False, "digest": "sha256:" + hashlib.sha256(blob).hexdigest()}]}
            with patch.object(self.github, "request", side_effect=[runs, artifacts, blob]):
                return _last_check(self.github, self.tag, self.metadata)

        self.assertEqual(refresh(check)["checked_at"], check["checked_at"])
        for field in ("tag", "fingerprint", "github_commit"):
            self.assertIsNone(refresh({**check, field: "other"}))
        with self.assertRaises(BaselineError):
            refresh(dict(check, checked_at="2099-01-01T00:00:00Z"))
        for status in ("candidate", "published", "error"):
            with self.assertRaises(PublishError):
                stable_check(self.manifest, {"status": status, "tag": self.tag})


if __name__ == "__main__":
    unittest.main()

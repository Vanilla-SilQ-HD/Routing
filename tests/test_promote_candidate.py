import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock, patch

import yaml

from routing.errors import RoutingError
from routing.publisher import prepare_assets
from routing.recovery import DATA_FILES, restore_mirrors, select_release
from routing.release import BUILD_FILES, PublishError, release_identity
from routing.util import file_sha256, json_bytes
from scripts import publish_release, restore_release


class ReleaseRecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.output = self.root / "restored"
        self.client = Mock(repository="owner/Routing", base="https://api.github.com/repos/owner/Routing")
        self.client.request.side_effect = lambda method, url, **kwargs: self.payloads[int(url.split("/")[-1])]
        self.payloads = {}
        self.previous = self.prepare(1)
        self.current = self.prepare(2, self.previous)
        self.client.latest.return_value = self.current

    def prepare(self, number, previous=None, *, candidate=False, bad_text=False):
        build, assets = self.root / f"build-{number}", self.root / f"assets-{number}"
        build.mkdir()
        for name in BUILD_FILES - {"manifest.json"}:
            (build / name).write_bytes(name.encode())
        for dataset in ("blocked-domains", "blocked-domains-core"):
            value = {"rules": [{"domain": ["one.example"], "domain_suffix": ["two.example"]}]}
            (build / (dataset + ".json")).write_bytes(json_bytes(value))
            (build / (dataset + ".txt")).write_bytes(b"bad" if bad_text else b"full:one.example\ndomain:two.example\n")
        manifest = {
            "schema_version": 1,
            "offline_replay": False,
            "built_at": "2026-11-20T13:00:00+00:00",
            "configuration_sha256": {},
            "environment": {"repository": self.client.repository, "github_commit": "a" * 40},
            "validation": {"baseline": "large-change-candidate" if candidate else "previous-successful-or-approved-manifest"},
            "output": {"files": {p.name: file_sha256(p) for p in build.iterdir() if p.name != "report.html"}},
        }
        if previous:
            manifest["validation"]["baseline_release"] = release_identity(previous)
        (build / "manifest.json").write_bytes(json_bytes(manifest))
        prepare_assets(build, assets, manifest, self.client.repository, str(number), "1", previous["tag_name"] if previous else None)
        release = {
            "id": number,
            "tag_name": ("candidate-" if candidate else "v") + f"2026.11.20-{number}-1",
            "target_commitish": "a" * 40,
            "draft": False,
            "prerelease": candidate,
            "assets": [],
        }
        for item in assets.iterdir():
            key = len(self.payloads) + 1
            self.payloads[key] = item.read_bytes()
            release["assets"].append({"id": key, "name": item.name, "size": item.stat().st_size, "digest": "sha256:" + file_sha256(item)})
        return release

    def test_restore_reproduces_the_original_artifacts_including_text_with_no_writes_to_github(self):
        self.assertEqual(restore_mirrors(self.client, self.output), self.current["tag_name"])
        for name in DATA_FILES | {"report.html", "blocked-domains.txt", "blocked-domains-core.txt", "probes.json"}:
            self.assertEqual((self.output / name).read_bytes(), (self.root / "build-2" / name).read_bytes())
        self.assertEqual({call.args[0] for call in self.client.request.call_args_list}, {"GET"})
        self.client.api.assert_not_called()
        with self.assertRaises(PublishError):
            restore_mirrors(self.client, self.output)

    def test_corrupt_assets_or_changed_latest_leave_no_partial_mirror(self):
        for item in self.current["assets"]:
            original = self.payloads[item["id"]]
            self.payloads[item["id"]] = original + b"x"
            with self.subTest(asset=item["name"]), self.assertRaises(RoutingError):
                restore_mirrors(self.client, self.output)
            self.payloads[item["id"]] = original
            self.assertFalse(self.output.exists())
        self.client.latest.side_effect = [self.current, self.previous]
        with self.assertRaisesRegex(PublishError, "Latest"):
            restore_mirrors(self.client, self.output)
        self.assertFalse(self.output.exists())
        self.client.latest.side_effect = [self.current, dict(self.current, id=22)]
        with self.assertRaisesRegex(PublishError, "changed"):
            restore_mirrors(self.client, self.output)
        self.assertFalse(self.output.exists())

    def test_rejects_bad_evidence_even_with_matching_archive_checksum(self):
        for extra in (False, True):
            with self.subTest(extra=extra):
                self.client.latest.return_value = release = self.prepare(3 + int(extra))
                archive = next(a for a in release["assets"] if a["name"] == "routing-evidence.zip")
                payload = io.BytesIO()
                with zipfile.ZipFile(io.BytesIO(self.payloads[archive["id"]])) as source, zipfile.ZipFile(payload, "w") as dest:
                    for name in source.namelist():
                        dest.writestr(name, b"wrong" if not extra and name == "presets.user.json" else source.read(name))
                    if extra:
                        dest.writestr("../outside", b"x")
                sums = next(a for a in release["assets"] if a["name"] == "SHA256SUMS")
                checksum = hashlib.sha256(payload.getvalue()).hexdigest().encode()
                new_sums = self.payloads[sums["id"]].replace(archive["digest"][7:].encode(), checksum)
                for asset, data in ((archive, payload.getvalue()), (sums, new_sums)):
                    self.payloads[asset["id"]] = data
                    asset.update(size=len(data), digest="sha256:" + hashlib.sha256(data).hexdigest())
                with self.assertRaisesRegex(PublishError, "evidence|Evidence"):
                    restore_mirrors(self.client, self.output)
                self.assertFalse((self.root / "outside").exists())
                self.assertFalse(self.output.exists())

    def test_restored_text_must_match_the_build_digest(self):
        self.client.latest.return_value = self.prepare(3, bad_text=True)
        with self.assertRaisesRegex(PublishError, "Restored text"):
            restore_mirrors(self.client, self.output)

    def test_promotes_only_a_verified_candidate_against_current_latest_without_replacing_assets(self):
        candidate = self.prepare(3, self.current, candidate=True)
        self.client.release_by_tag.return_value = candidate
        self.client.api.return_value = dict(candidate, prerelease=False)
        select_release(self.client, candidate["tag_name"])
        self.client.api.assert_called_once()
        method, url, data = self.client.api.call_args.args
        self.assertEqual((method, url), ("PATCH", self.client.base + "/releases/3"))
        self.assertEqual(json.loads(data), {"prerelease": False, "make_latest": "true"})

    def test_rejects_wrong_tags_stable_releases_stale_candidates_and_races(self):
        candidate = self.prepare(3, self.current, candidate=True)
        stale = self.prepare(4, self.previous, candidate=True)
        with self.assertRaises(PublishError):
            select_release(self.client, self.current["tag_name"])
        self.client.release_by_tag.assert_not_called()
        for release in (dict(candidate, prerelease=False), dict(candidate, draft=True), stale):
            self.client.release_by_tag.return_value = release
            with self.assertRaises(RoutingError):
                select_release(self.client, release["tag_name"])
        self.client.release_by_tag.return_value = candidate
        self.client.latest.side_effect = [self.current, self.previous]
        with self.assertRaisesRegex(PublishError, "changed"):
            select_release(self.client, candidate["tag_name"])
        self.client.release_by_tag.side_effect = [candidate, dict(candidate, assets=[])]
        self.client.latest.side_effect = None
        with self.assertRaisesRegex(PublishError, "changed"):
            select_release(self.client, candidate["tag_name"])
        self.client.api.assert_not_called()

    def test_rollback_only_selects_the_recorded_predecessor(self):
        unrelated = self.prepare(3)
        self.client.release_by_tag.return_value = unrelated
        with self.assertRaisesRegex(PublishError, "previous"):
            select_release(self.client, unrelated["tag_name"], rollback=True)
        self.client.api.assert_not_called()
        self.client.release_by_tag.return_value = self.previous
        self.client.api.return_value = self.previous
        select_release(self.client, self.previous["tag_name"], rollback=True)
        self.client.api.assert_called_once_with("PATCH", self.client.base + "/releases/1", json_bytes({"prerelease": False, "make_latest": "true"}))

    def test_selection_requires_a_manual_main_run(self):
        for event, ref in [("push", "refs/heads/main"), ("workflow_dispatch", "refs/heads/topic")]:
            with (
                patch.dict(os.environ, GITHUB_REPOSITORY="owner/Routing", GITHUB_TOKEN="unused", GITHUB_EVENT_NAME=event, GITHUB_REF=ref),
                patch.object(sys, "argv", ["restore_release.py", "promote", "--tag", "candidate-2026.11.20-3-1"]),
                patch.object(restore_release, "select_release") as select,
                self.assertRaises(PublishError),
            ):
                restore_release.main()
            select.assert_not_called()

    def test_retention_keeps_the_rollback_target_and_requires_the_verified_latest(self):
        other = self.prepare(3)
        recent = self.prepare(4)
        recent["published_at"] = "2026-12-01"
        self.client.list_all_releases.return_value = [self.current, self.previous, other, recent]
        args = ["publish_release.py", "--apply", "--keep", "1", "--expected-tag", self.current["tag_name"], "--manifest-sha256"]
        args.append(release_identity(self.current)["manifest_sha256"])
        with (
            patch.dict(os.environ, GITHUB_REPOSITORY="owner/Routing", GITHUB_TOKEN="unused"),
            patch.object(sys, "argv", args),
            patch.object(publish_release, "GitHub", return_value=self.client),
        ):
            publish_release.retention_main()
            self.client.delete_release.assert_called_once_with(other["id"], other["tag_name"])
            self.client.latest.return_value = self.previous
            with self.assertRaisesRegex(PublishError, "Latest"):
                publish_release.retention_main()
            self.assertEqual(self.client.delete_release.call_count, 1)

    def test_mirrors_are_shared_and_cleanup_depends_on_both(self):
        root = Path(__file__).resolve().parents[1] / ".github/workflows"
        workflow = yaml.load((root / "mirrors.yml").read_bytes(), Loader=yaml.BaseLoader)
        jobs = workflow["jobs"]
        self.assertEqual(set(jobs["retention"]["needs"]), {"prepare", "data", "pages"})
        self.assertEqual(jobs["prepare"]["permissions"]["contents"], "read")
        self.assertEqual(jobs["pages"]["permissions"]["contents"], "read")
        for filename in ("build.yml", "promote_candidate.yml"):
            caller = yaml.load((root / filename).read_bytes(), Loader=yaml.BaseLoader)
            self.assertEqual(caller["jobs"]["mirrors"]["uses"], "./.github/workflows/mirrors.yml")
        self.assertEqual(workflow["on"]["workflow_call"]["inputs"]["keep"]["default"], "0")

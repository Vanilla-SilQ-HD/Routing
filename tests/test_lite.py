import datetime as dt
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock, patch

import yaml

from routing.datasets import PRESET_FILES
from routing.decisions import RuleSet
from routing.errors import RoutingError
from routing.explain import parse_rules
from routing.lite import JSON_URL, SRS_URL, domain_overlap, observe, overlaps, verified_lite
from routing.monitor_report import html_report
from routing.monitoring import previous_report, retained_lite
from routing.policy import PROFILE_TAGS, REGISTRY
from routing.util import file_sha256, json_bytes
from scripts import monitor
from scripts.validate_outputs import validate_outputs

ROOT = Path(__file__).resolve().parents[1]
COMPILER = ROOT / ".tools" / ("sing-box.exe" if os.name == "nt" else "sing-box")
TAG = "v2026.12.29-123-1"
NOW = dt.datetime(2026, 12, 29, tzinfo=dt.UTC)
LITE = json_bytes({"version": 1, "rules": [{"domain_suffix": ["example.com"]}, {"ip_cidr": ["1.0.0.0/24", "2606:4700::/32"]}]})


class LiteTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for tag in PROFILE_TAGS.values():
            self.write(tag, [{"domain": ["www.example.com", "two.example.com"]}])
        self.write(REGISTRY, [{"ip_cidr": ["1.0.0.4/32", "1.1.1.1/32", "2606:4700::1/128"]}])
        (self.root / "manual-rules.json").write_bytes(json_bytes({"vpn": [{"domain": "other.example", "kind": "domain"}]}))
        manifest = {"output": {"files": {p.name: file_sha256(p) for p in self.root.iterdir()}}}
        (self.root / "manifest.json").write_bytes(json_bytes(manifest))
        self.verified = (parse_rules(LITE, external=True), "a" * 64, "b" * 64)

    def write(self, tag, rules):
        (self.root / PRESET_FILES[tag]).with_suffix(".json").write_bytes(json_bytes({"version": 3, "rules": rules}))

    def test_manual_lite_only_run_and_pages_replay_never_start_globalping(self):
        output = self.root / "monitoring.json"
        html = self.root / "monitoring.html"
        args = ["monitor.py", "--output", str(output), "--html", str(html)]
        previous = {"history": [{"generated_at": NOW.isoformat(), "results": []}], "stale_streaks": {"example.org": 1}}
        with (
            patch.dict(os.environ, RUN_MONITOR="false", GITHUB_RUN_ID="11", GITHUB_SHA="a" * 40, GITHUB_REPOSITORY="owner/Routing", GITHUB_TOKEN="unused"),
            patch.object(monitor, "previous_report", return_value=previous) as restore,
            patch.object(monitor, "load_previous", side_effect=AssertionError("expected trusted history")),
            patch.object(monitor, "run_probe", side_effect=AssertionError("unexpected external measurement")),
            patch.object(monitor, "utc_now", return_value=NOW.isoformat()),
            patch("routing.lite.verified_lite", return_value=self.verified) as download,
        ):
            with patch.object(sys, "argv", [*args, "--build-dir", str(self.root), "--release-tag", TAG]):
                monitor.main()
            report = json.loads(output.read_bytes())
            self.assertEqual(report["lite"]["status"], "verified")
            self.assertEqual(report["run_id"], "11")
            self.assertEqual(report["history"], previous["history"])
            self.assertEqual(report["stale_streaks"], previous["stale_streaks"])
            restore.return_value = report
            with patch.object(sys, "argv", [*args, "--offline"]):
                monitor.main()
            self.assertEqual(json.loads(output.read_bytes()), report)
            download.assert_called_once()
            self.assertIn("29.12.2026", html.read_text(encoding="utf-8"))

    def test_domain_intersections_include_parent_and_child_suffixes_without_double_counting(self):
        rules = RuleSet({"only.example.org", "other.org"}, {"example.com", "sub.service.org"})
        vpn = RuleSet({"child.example.com", "second.example.com"}, {"example.org", "service.org", "notexample.com"})
        self.assertEqual(domain_overlap(rules, vpn), {"full:only.example.org", "domain:example.com", "domain:sub.service.org"})
        self.assertEqual(domain_overlap(rules, RuleSet({"notexample.com"}, {"notexample.com"})), set())

    def test_monitoring_schema_rejects_missing_or_inconsistent_snapshots_without_weakening_build_checks(self):
        schemas = ROOT / "schemas/output"
        report = {"schema_version": 1, "generated_at": None, "provider": "Globalping", "vpn_measurement": "not_performed", "automatic_route_changes": False, "history": []}
        self.assertTrue(validate_outputs(self.root, schemas, monitoring_only=True))

        def validate():
            (self.root / "monitoring.json").write_bytes(json_bytes(report))
            return validate_outputs(self.root, schemas, monitoring_only=True)

        self.assertEqual(validate(), [])  # Previous reports did not carry Lite observations.
        with patch("routing.lite.verified_lite", return_value=self.verified):
            report["lite"] = observe(self.root, TAG, COMPILER, None, NOW.isoformat())
        self.assertEqual(validate(), [])
        self.assertTrue(validate_outputs(self.root, schemas))
        snapshot = report["lite"]["snapshot"]
        report["lite"]["status"] = "stale"
        self.assertEqual(validate(), [])
        snapshot["metrics"]["registry"]["count"] = -1
        self.assertTrue(validate())
        snapshot["metrics"]["registry"]["count"] = 1
        report["lite"]["status"] = "unavailable"
        self.assertTrue(validate())
        report["lite"]["snapshot"] = None
        self.assertEqual(validate(), [])
        report["lite"]["status"] = "verified"
        self.assertTrue(validate())

    def test_counts_only_matching_addresses_in_both_families_and_checks_release_hashes(self):
        result = overlaps(self.root, self.verified[0])
        self.assertEqual(result["registry"], {"1.0.0.4", "2606:4700::1"})
        self.assertEqual(result["manual"], set())
        for profile in PROFILE_TAGS:
            self.assertEqual(result[profile], {"domain:example.com"})
        self.write(REGISTRY, [])
        with self.assertRaisesRegex(ValueError, "Unverified"):
            overlaps(self.root, self.verified[0])

    @unittest.skipUnless(COMPILER.is_file(), "pinned sing-box compiler is not installed")
    def test_downloaded_srs_must_match_the_compiled_source(self):
        source, binary = self.root / "lite.json", self.root / "lite.srs"
        source.write_bytes(LITE)
        subprocess.run([str(COMPILER), "rule-set", "compile", "--output", str(binary), str(source)], check=True, timeout=30)
        with patch("routing.lite._download", side_effect=[LITE, binary.read_bytes()]) as download:
            rules, srs_hash, json_hash = verified_lite(COMPILER)
            self.assertEqual([call.args[0] for call in download.call_args_list], [JSON_URL, SRS_URL])
            self.assertEqual((srs_hash, json_hash), (file_sha256(binary), file_sha256(source)))
            self.assertEqual(rules.suffix, {"example.com"})
        with patch("routing.lite._download", side_effect=[LITE, b"wrong"]), self.assertRaisesRegex(ValueError, "binary"):
            verified_lite(COMPILER)
        for partial in ({"domain_suffix": ["example.com"]}, {"ip_cidr": ["1.0.0.0/24"]}):
            with patch("routing.lite._download", return_value=json_bytes({"version": 1, "rules": [partial]})), self.assertRaises(ValueError):
                verified_lite(COMPILER)

    def test_changed_membership_is_visible_even_when_count_stays_constant(self):
        with patch("routing.lite.verified_lite", return_value=self.verified):
            first = observe(self.root, TAG, COMPILER, None, NOW.isoformat())
            original = first["snapshot"]
            self.assertIsNone(original["metrics"]["full"]["delta"])
            changed = {"full": {"domain:other.org"}, "registry": {"1.0.0.4"}, "smart": set(), "compact": set(), "manual": set()}
            with patch("routing.lite.overlaps", return_value=changed):
                second = observe(self.root, TAG, COMPILER, original, NOW.isoformat())
            metrics = second["snapshot"]["metrics"]
            self.assertEqual(metrics["registry"]["delta"], -1)
            self.assertEqual(metrics["full"]["delta"], 0)
            self.assertTrue(metrics["full"]["changed"])
            self.assertIn("Изменился состав", html_report({"history": [], "lite": second}))

    def test_unavailable_is_not_zero_and_failures_never_renew_a_snapshot(self):
        with patch("routing.lite.verified_lite", return_value=self.verified):
            previous = observe(self.root, TAG, COMPILER, None, NOW.isoformat())
        with patch("routing.lite.verified_lite", side_effect=TimeoutError):
            for day in (1, 2, 7):
                now = NOW + dt.timedelta(days=day)
                previous = observe(self.root, TAG, COMPILER, retained_lite(previous, now, 7), now.isoformat())
                self.assertEqual(previous["status"], "stale")
                self.assertEqual(previous["snapshot"]["observed_at"], NOW.isoformat())
                self.assertEqual(previous["snapshot"]["metrics"]["registry"]["count"], 2)
            expired = NOW + dt.timedelta(days=7, seconds=1)
            self.assertIsNone(retained_lite(previous, expired, 7))
            unavailable = observe(self.root, TAG, COMPILER, None, expired.isoformat())
            self.assertEqual(unavailable["status"], "unavailable")
            self.assertIsNone(unavailable["snapshot"])
            self.assertIn("Нет актуального проверенного снимка", html_report({"history": [], "lite": unavailable}))
        self.assertIsNone(retained_lite(previous, NOW - dt.timedelta(seconds=1), 7))
        self.assertIsNone(retained_lite(dict(previous, url="https://example.org"), NOW, 7))
        self.assertIsNone(retained_lite(dict(previous, snapshot={}), NOW, 7))


class HistoryTests(unittest.TestCase):
    def test_monitoring_is_read_only_and_independent_from_publication(self):
        workflows = ROOT / ".github/workflows"
        build, monitor = (yaml.load((workflows / name).read_bytes(), Loader=yaml.BaseLoader) for name in ("build.yml", "monitor.yml"))
        self.assertNotIn("monitor", build["jobs"])
        self.assertEqual(build["jobs"]["mirrors"]["needs"], "publish")
        self.assertEqual(build["on"]["schedule"], [{"cron": "35 0,6,12,18 * * *"}])
        self.assertEqual(monitor["on"]["schedule"], [{"cron": "17 3 * * *"}, {"cron": "47 14 * * *"}])
        self.assertEqual(monitor["on"]["workflow_run"], {"workflows": [build["name"]], "branches": ["main"], "types": ["completed"]})
        self.assertEqual(monitor["permissions"], {"contents": "read", "actions": "read"})
        self.assertEqual(monitor["on"]["workflow_dispatch"]["inputs"]["measure"]["default"], "false")
        self.assertEqual(monitor["concurrency"]["cancel-in-progress"], "false")
        window, observe = monitor["jobs"]["window"], monitor["jobs"]["observe"]
        self.assertIn("github.ref == 'refs/heads/main'", window["if"])
        self.assertIn("github.event.workflow_run.conclusion == 'success'", window["if"])
        self.assertIn("github.event.workflow_run.head_repository.full_name == github.repository", window["if"])
        self.assertNotIn("pull_request", window["if"])
        self.assertEqual(observe["needs"], "window")
        self.assertEqual(observe["if"], "needs.window.outputs.due == 'true'")
        run = next(step["env"]["RUN_MONITOR"] for step in observe["steps"] if "RUN_MONITOR" in step.get("env", {}))
        self.assertEqual(run, "${{ github.event_name != 'workflow_dispatch' || inputs.measure }}")

    def test_build_trigger_restores_verified_measurements_after_empty_window_checks(self):
        client = Mock(base="https://api.github.com/repos/owner/Routing")
        run = {"event": "workflow_run", "head_branch": "main", "conclusion": "success", "head_sha": "a" * 40}
        runs = [dict(run, id=i) for i in range(49, 41, -1)]
        history = {"schema_version": 1, "run_id": "42", "github_commit": run["head_sha"], "history": []}
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, "w") as archive:
            archive.writestr("monitoring.json", json.dumps(history))
        data = payload.getvalue()
        artifact = {"name": "routing-monitoring", "id": 101, "expired": False, "digest": "sha256:" + hashlib.sha256(data).hexdigest()}
        client.request.side_effect = [{"workflow_runs": runs}, *[{"artifacts": []} for _ in runs[:-1]], {"artifacts": [artifact]}, data]
        self.assertEqual(previous_report(client), history)
        self.assertIn("per_page=30", client.request.call_args_list[0].args[1])
        client.request.side_effect = [{"workflow_runs": runs[:1]}, {"artifacts": []}]
        self.assertIsNone(previous_report(client))

    def test_history_restore_skips_a_newer_report_with_lost_history(self):
        client = Mock(base="https://api.github.com/repos/owner/Routing")
        runs = [{"event": "schedule", "id": i, "head_branch": "main", "conclusion": "success", "head_sha": "a" * 40} for i in (43, 42)]
        responses = [{"workflow_runs": runs}]
        for run in runs:
            data = {"schema_version": 1, "run_id": str(run["id"]), "github_commit": run["head_sha"], "history": [], "history_restored": run["id"] == 42}
            payload = io.BytesIO()
            with zipfile.ZipFile(payload, "w") as archive:
                archive.writestr("monitoring.json", json.dumps(data))
            raw = payload.getvalue()
            artifact = {"name": "routing-monitoring", "id": run["id"], "expired": False, "digest": "sha256:" + hashlib.sha256(raw).hexdigest()}
            responses.extend([{"artifacts": [artifact]}, raw])
        client.request.side_effect = responses
        self.assertEqual(previous_report(client)["run_id"], "42")

    def test_restore_accepts_only_json_from_a_successful_main_run_with_matching_digest(self):
        client = Mock(base="https://api.github.com/repos/owner/Routing")
        history = {"schema_version": 1, "run_id": "42", "github_commit": "a" * 40, "history": []}
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, "w") as archive:
            archive.writestr("monitoring.json", json.dumps(history))
            archive.writestr("monitoring.html", "<script>unsafe()</script>")
        data = payload.getvalue()
        artifact = {"name": "routing-monitoring", "id": 101, "expired": False, "digest": "sha256:" + hashlib.sha256(data).hexdigest()}
        run = {"event": "schedule", "id": 42, "head_branch": "main", "conclusion": "success", "head_sha": "a" * 40}
        runs = [dict(run, event="pull_request"), dict(run, conclusion="failure"), dict(run, head_branch="topic"), run]
        client.request.side_effect = [{"workflow_runs": runs}, {"artifacts": [artifact]}, data]
        self.assertEqual(previous_report(client), history)
        self.assertEqual(client.request.call_count, 3)
        client.request.side_effect = [{"workflow_runs": []}]
        self.assertIsNone(previous_report(client))
        for modified, entry in (
            (dict(run, head_sha="b" * 40), artifact),
            (dict(run, id=43), artifact),
            (run, dict(artifact, digest="wrong")),
            (run, dict(artifact, expired=True)),
        ):
            client.request.side_effect = [{"workflow_runs": [modified]}, {"artifacts": [entry]}, data]
            with self.assertRaisesRegex(RoutingError, "No verified monitoring history"):
                previous_report(client)

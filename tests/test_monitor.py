import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from monitor import classify_result, html_report, run_probe, summarize_results


class MonitorTests(unittest.TestCase):
    def test_build_only_catches_up_after_the_daily_schedule(self):
        from monitor import daily_check_due

        with patch("monitor.history_source", return_value={"history": []}) as restore:
            with patch("monitor.utc_now", return_value="2026-12-30T03:16:59+00:00"):
                self.assertFalse(daily_check_due())
                restore.assert_not_called()
            with patch("monitor.utc_now", return_value="2026-12-30T03:17:00+00:00"):
                self.assertTrue(daily_check_due())

    def test_daily_check_uses_real_probes_not_the_age_of_the_lite_report(self):
        from monitor import daily_check_due

        now = "2026-12-30T08:00:00+00:00"
        result = {"observations": [{"status": "unknown"}]}
        previous = {"generated_at": now, "history": [{"generated_at": "2026-12-29T22:00:00Z", "results": [result]}]}
        with patch("monitor.history_source", return_value=previous), patch("monitor.utc_now", return_value=now):
            self.assertTrue(daily_check_due())
            previous["history"].append({"generated_at": "2026-12-30T04:00:00Z", "results": [{"observations": [], "error": "HTTP 429"}]})
            self.assertTrue(daily_check_due())
            previous["history"].append({"generated_at": "2026-12-30T10:00:00+03:00", "results": [result]})
            self.assertFalse(daily_check_due())
            previous["history"].append({"generated_at": now, "results": []})
            self.assertFalse(daily_check_due())
            with patch("monitor.utc_now", return_value="2026-12-31T03:17:00Z"):
                self.assertTrue(daily_check_due())

    def test_unrestored_history_never_authorizes_duplicate_probes(self):
        from monitor import daily_check_due

        from routing.errors import RoutingError

        with (
            patch("monitor.history_source", return_value={"history": [], "history_restored": False}),
            patch("monitor.utc_now", return_value="2026-12-30T05:30:00Z"),
            self.assertRaises(RoutingError),
        ):
            daily_check_due()

    def test_daily_check_does_not_retry_from_outdated_pages_during_an_actions_outage(self):
        from monitor import daily_check_due

        from routing.errors import RoutingError

        with (
            patch.dict("os.environ", GITHUB_REPOSITORY="TestOrg/Fork", GITHUB_TOKEN="unused"),
            patch("monitor.utc_now", return_value="2026-12-30T05:30:00Z"),
            patch("monitor.previous_report", side_effect=TimeoutError),
            patch("monitor.load_previous", side_effect=AssertionError("Pages can lag behind Actions")),
            self.assertRaisesRegex(RoutingError, "Actions"),
        ):
            daily_check_due()

    def test_http_statuses_are_classified_without_changing_routes(self):
        self.assertEqual(classify_result({"statusCode": 200}), "works_direct")
        self.assertEqual(classify_result({"statusCode": 403}), "blocked_or_geo")
        self.assertEqual(classify_result({"statusCode": 500}), "down_or_error")
        self.assertEqual(classify_result({"statusCode": 429}), "unknown")
        self.assertEqual(classify_result({"status": "aborted"}), "unknown")
        region_redirect = {
            "statusCode": 302,
            "result": {
                "headers": {"location": "https://claude.com/app-unavailable-in-region"},
            },
        }
        self.assertEqual(classify_result(region_redirect), "blocked_or_geo")
        self.assertEqual(classify_result({"result": {"rawOutput": "HTTP/1.1 302\nLocation: https://example.com/app-unavailable-in-region"}}), "blocked_or_geo")
        ordinary_redirect = {"statusCode": 301, "result": {"headers": {"location": "https://example.com/"}}}
        self.assertEqual(classify_result(ordinary_redirect), "works_direct")

    def test_report_contains_history_and_no_vpn_claim(self):
        report = html_report(
            {
                "history": [
                    {
                        "generated_at": "2026-11-10T00:00:00+00:00",
                        "results": [{"target": "example.com", "status": "works_direct", "http_status": 200, "error": None}],
                    }
                ]
            }
        )
        self.assertIn("example.com", report)
        self.assertIn("Globalping проверяет доступность напрямую", report)
        self.assertIn("Маршрут через VPN проверяйте на клиенте, изменения вносите вручную", report)

    def test_all_probes_are_used_and_disagreement_is_unknown(self):
        result = summarize_results("example.com", [{"statusCode": 200}, {"statusCode": 403}])
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["probe_statuses"], ["works_direct", "blocked_or_geo"])
        self.assertEqual(len(result["observations"]), 2)
        self.assertIn("inconsistent", result["error"])
        consistent = summarize_results("example.com", [{"statusCode": 403}, {"statusCode": 451}])
        self.assertEqual(consistent["status"], "blocked_or_geo")

    def test_api_failure_is_a_probe_result_not_a_job_crash(self):
        with patch("monitor.create_measurement", side_effect=RuntimeError("Globalping HTTP 429")):
            result = run_probe({}, "example.com")
        self.assertEqual(result["status"], "unknown")
        self.assertIn("429", result["error"])

    def test_external_report_values_are_escaped(self):
        report = html_report(
            {
                "history": [
                    {
                        "generated_at": "<b>time</b>",
                        "results": [
                            {
                                "target": "<script>alert(1)</script>",
                                "status": "unknown",
                                "http_status": None,
                                "error": "<img src=x onerror=alert(1)>",
                                "probe_statuses": ["unknown"],
                            }
                        ],
                    }
                ]
            }
        )
        self.assertNotIn("<script>alert(1)</script>", report)
        self.assertNotIn("<img src=x onerror=alert(1)>", report)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", report)
        self.assertIn("&lt;b&gt;time&lt;/b&gt;", report)

    def test_insecure_monitoring_url_is_rejected(self):
        from monitor import request_json

        with self.assertRaises(ValueError):
            request_json("http://api.example/measurements")

    def test_empty_measurement_result_is_unknown(self):
        with patch("monitor.create_measurement", return_value={"id": "m1"}), patch("monitor.wait_for_measurement", return_value={"results": []}):
            result = run_probe({"provider": {}}, "example.com")
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["error"], "empty result")

    def test_measurement_timeout_is_an_explicit_error(self):
        from monitor import wait_for_measurement

        config = {"provider": {"url": "https://api.example/measurements", "timeout_seconds": -1}}
        with self.assertRaises(TimeoutError):
            wait_for_measurement(config, "m1")

    def test_measurement_request_payload(self):
        from monitor import create_measurement

        config = {"provider": {"url": "https://api.example/measurements", "probes_per_target": 2, "country": "RU"}}
        with patch("monitor.request_json", return_value={"id": "m1"}) as request:
            create_measurement(config, "example.com")
        payload = request.call_args.kwargs["payload"]
        self.assertEqual(payload["target"], "example.com")
        self.assertEqual(payload["type"], "http")
        self.assertEqual(payload["limit"], 2)
        self.assertEqual(payload["locations"], [{"country": "RU"}])

    def test_offline_main_preserves_history_without_new_probes(self):
        import json
        import tempfile

        from monitor import main

        config = {
            "provider": {"name": "Globalping", "url": "https://api.example", "probes_per_target": 1, "country": "RU", "timeout_seconds": 1},
            "targets": ["example.com"],
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "config.json").write_text(json.dumps(config), encoding="utf-8")
            result = {"target": "example.com", "status": "works_direct", "raw_output": "Set-Cookie: fixture", "observations": [{"raw_output": "fixture"}]}
            previous = {"history": [{"generated_at": "2026-11-01T00:00:00+00:00", "results": [result]}], "stale_streaks": {"example.com": 2}}
            with (
                patch("monitor.history_source", return_value=previous),
                patch("monitor.run_probe", side_effect=AssertionError("offline run must not probe")),
                patch.object(
                    sys,
                    "argv",
                    ["monitor.py", "--config", str(root / "config.json"), "--output", str(root / "out.json"), "--html", str(root / "out.html"), "--offline"],
                ),
            ):
                main()
            data = json.loads((root / "out.json").read_text(encoding="utf-8"))
            self.assertEqual(len(data["history"]), 1)
            self.assertEqual(data["stale_streaks"], {"example.com": 2})
            self.assertNotIn("raw_output", json.dumps(data))
            self.assertNotIn("Set-Cookie", json.dumps(summarize_results("example.com", [{"statusCode": 200, "rawOutput": "Set-Cookie: abc"}])))
            self.assertEqual(data["automatic_route_changes"], False)
            self.assertEqual(data["vpn_measurement"], "not_performed")
            self.assertTrue((root / "out.html").is_file())

    def test_missing_history_never_replaces_a_previous_observation(self):
        import tempfile

        from monitor import main

        from routing.errors import RoutingError

        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            output, html = root / "monitoring.json", root / "monitoring.html"
            for path in (output, html):
                path.write_bytes(b"prior report")
            for options in ([], ["--offline"]):
                with (
                    self.subTest(options=options),
                    patch("monitor.history_source", return_value={"history": [], "history_restored": False}),
                    patch("monitor.load_compact_domains", return_value=[]),
                    patch("monitor.run_probe", side_effect=AssertionError("history was not restored")),
                    patch.object(sys, "argv", ["monitor.py", "--output", str(output), "--html", str(html), *options]),
                    self.assertRaisesRegex(RoutingError, "history"),
                ):
                    main()
                for path in (output, html):
                    self.assertEqual(path.read_bytes(), b"prior report")

    def test_fallback_is_scoped_to_the_repository_and_rejects_broken_history(self):
        from monitor import history_source

        with (
            patch.dict("os.environ", GITHUB_REPOSITORY="TestOrg/Fork", GITHUB_TOKEN="unused"),
            patch("monitor.previous_report", return_value=None),
            patch("monitor.request_json", return_value={"history": []}) as fetch,
        ):
            self.assertEqual(history_source(None), {"history": []})
            fetch.assert_called_once_with("https://testorg.github.io/Fork/monitoring.json")
            for invalid in ([], {}, {"history": "bad"}, {"history": [None]}, {"history": [{"generated_at": "t"}]}):
                fetch.return_value = invalid
                self.assertFalse(history_source("https://host.example/monitoring.json")["history_restored"])
                fetch.assert_called_with("https://host.example/monitoring.json")

    def test_both_sources_unreachable_cannot_be_mistaken_for_a_first_run(self):
        import urllib.error

        from monitor import history_source

        with (
            patch.dict("os.environ", GITHUB_REPOSITORY="TestOrg/Fork", GITHUB_TOKEN="unused"),
            patch("monitor.previous_report", side_effect=TimeoutError),
            patch("monitor.request_json", side_effect=urllib.error.HTTPError("https://host.example", 404, "Not Found", {}, None)),
        ):
            self.assertFalse(history_source(None)["history_restored"])

    def test_artifact_failure_preserves_a_valid_pages_fallback(self):
        from monitor import history_source

        pages = {"history": [{"generated_at": "2026-12-29T04:30:00Z", "results": []}]}
        with (
            patch.dict("os.environ", GITHUB_REPOSITORY="TestOrg/Fork", GITHUB_TOKEN="unused"),
            patch("monitor.previous_report", side_effect=TimeoutError),
            patch("monitor.request_json", return_value=pages),
        ):
            self.assertEqual(history_source(None), pages)
            self.assertTrue(pages.get("history_restored", True))

    def test_load_previous_handles_http_errors_from_request(self):
        import io
        import urllib.error

        from monitor import load_previous

        not_found = urllib.error.HTTPError("https://example/monitoring.json", 404, "Not Found", {}, None)
        server_error = urllib.error.HTTPError("https://example/monitoring.json", 500, "Server Error", {}, io.BytesIO(b"upstream unavailable"))
        for error, restored in ((not_found, True), (server_error, False)):
            with self.subTest(code=error.code), patch("urllib.request.build_opener") as opener:
                opener.return_value.open.side_effect = error
                result = load_previous("https://example/monitoring.json")
            self.assertEqual(result["history"], [])
            self.assertEqual(result["history_restored"], restored)
            error.close()

    def test_load_previous_distinguishes_404_from_real_failures(self):
        import urllib.error

        from monitor import load_previous

        # 404 = first run: empty history is acceptable and considered restored.
        not_found = urllib.error.HTTPError("https://x", 404, "Not Found", {}, None)
        with patch("monitor.request_json", side_effect=not_found):
            result = load_previous("https://example/monitoring.json")
        self.assertEqual(result["history"], [])
        self.assertTrue(result["history_restored"])
        # A server/network error must NOT silently wipe history.
        for exc in (urllib.error.HTTPError("https://x", 500, "Server Error", {}, None), OSError("connection reset"), ValueError("bad json")):
            with patch("monitor.request_json", side_effect=exc):
                result = load_previous("https://example/monitoring.json")
            self.assertEqual(result["history"], [])
            self.assertFalse(result["history_restored"])
        # A successful load is marked restored.
        with patch("monitor.request_json", return_value={"history": [{"generated_at": "t", "results": []}]}):
            result = load_previous("https://example/monitoring.json")
        self.assertTrue(result.get("history_restored", True))
        self.assertEqual(len(result["history"]), 1)

    def test_rotation_is_deterministic_per_seed(self):
        from monitor import select_rotation_targets

        domains = [f"domain{i}.example" for i in range(50)]
        a = select_rotation_targets(domains, 5, "2026-11-13")
        b = select_rotation_targets(domains, 5, "2026-11-13")
        c = select_rotation_targets(domains, 5, "2026-11-14")
        self.assertEqual(a, b)  # same seed -> same sample
        self.assertEqual(len(a), 5)
        self.assertTrue(set(a) <= set(domains))
        self.assertNotEqual(a, c)  # different day -> different sample
        self.assertEqual(select_rotation_targets([], 5, "x"), [])

    def test_stale_candidates_track_consecutive_direct_answers(self):
        from monitor import update_stale_candidates

        previous: dict = {}
        # Run 1: example.com works direct once.
        results = [{"target": "example.com", "status": "works_direct"}, {"target": "blocked.example", "status": "blocked_or_geo"}]
        candidates = update_stale_candidates(previous, results, threshold=3)
        self.assertEqual(candidates, [])
        # Runs 2 and 3 keep answering direct; blocked.example never appears as direct.
        update_stale_candidates(previous, results, threshold=3)
        candidates = update_stale_candidates(previous, results, threshold=3)
        self.assertEqual(candidates, [{"domain": "example.com", "consecutive_works_direct": 3}])
        self.assertNotIn("blocked.example", previous["stale_streaks"])
        # Direct controls are not candidates for removing VPN routes.
        candidates = update_stale_candidates(
            previous,
            [
                {"target": "example.com", "status": "works_direct"},
                {"target": "ozon.ru", "status": "works_direct", "expected": "Direct"},
            ],
            threshold=3,
        )
        self.assertEqual(candidates, [{"domain": "example.com", "consecutive_works_direct": 4}])
        self.assertNotIn("ozon.ru", previous["stale_streaks"])
        # A non-direct answer resets the streak.
        reset = [{"target": "example.com", "status": "down_or_error"}]
        candidates = update_stale_candidates(previous, reset, threshold=3)
        self.assertEqual(candidates, [])
        self.assertNotIn("example.com", previous["stale_streaks"])

    def test_repeated_target_counts_once_per_run_and_controls_are_excluded(self):
        from monitor import update_stale_candidates

        direct = {"target": "example.org", "status": "works_direct"}
        previous = {"stale_streaks": {"example.org": 1}}
        self.assertEqual(update_stale_candidates(previous, [direct, direct], 3), [])
        self.assertEqual(previous["stale_streaks"], {"example.org": 2})
        for conflict in (dict(direct, expected="Direct"), dict(direct, status="unknown")):
            previous = {"stale_streaks": {"example.org": 2}}
            self.assertEqual(update_stale_candidates(previous, [conflict, direct], 3), [])
            self.assertEqual(previous["stale_streaks"], {})

    def test_rotation_does_not_repeat_fixed_targets_or_direct_controls(self):
        import json
        import tempfile

        from monitor import main

        config = {
            "provider": {"name": "Globalping"},
            "targets": ["vpn.example", "direct.example"],
            "direct_targets": ["direct.example"],
            "rotation": {"source_url": "https://example.org", "sample_size": 4, "stale_threshold": 3},
        }
        measured = []

        def observe(_config, target):
            measured.append(target)
            return {"target": target, "status": "works_direct"}

        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            source, output, html = root / "config.json", root / "monitoring.json", root / "monitoring.html"
            source.write_text(json.dumps(config), encoding="utf-8")
            args = ["monitor.py", "--config", str(source), "--output", str(output), "--html", str(html)]
            with (
                patch.object(sys, "argv", args),
                patch.dict("os.environ", RUN_MONITOR="true"),
                patch("monitor.history_source", return_value={"history": []}),
                patch("monitor.load_compact_domains", return_value=["vpn.example", "direct.example", "sample.example", "sample.example"]),
                patch("monitor.run_probe", side_effect=observe),
            ):
                main()
            report = json.loads(output.read_bytes())
            self.assertEqual(measured, ["vpn.example", "sample.example", "direct.example"])
            self.assertEqual(report["history"][-1]["rotated_sample"], ["sample.example"])
            self.assertEqual(report["stale_streaks"], {"sample.example": 1, "vpn.example": 1})

    def test_load_compact_domains_parses_full_and_domain_lines(self):
        from monitor import load_compact_domains

        class FakeResponse:
            def read(self, _limit):
                return b"full:a.example\ndomain:b.example\n# comment\n\nfull:c.example\n"

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class FakeOpener:
            def open(self, request, timeout):
                return FakeResponse()

        with patch("urllib.request.build_opener", return_value=FakeOpener()):
            self.assertEqual(load_compact_domains("https://example/core.txt"), ["a.example", "b.example", "c.example"])
        # Network failure disables rotation without raising.
        with patch("urllib.request.build_opener", side_effect=OSError("down")):
            self.assertEqual(load_compact_domains("https://example/core.txt"), [])

    def test_probe_network_and_asn_are_captured(self):
        results = [{"statusCode": 200, "probe": {"asn": 12345, "network": "ExampleISP"}}, {"statusCode": 200, "probe": {"asn": 67890, "network": "OtherNet"}}]
        result = summarize_results("example.com", results)
        self.assertEqual(result["status"], "works_direct")
        self.assertEqual(result["asns"], [12345, 67890])
        self.assertEqual(result["networks"], ["ExampleISP", "OtherNet"])
        self.assertEqual(result["observations"][0]["asn"], 12345)
        self.assertEqual(result["observations"][0]["network"], "ExampleISP")

    def test_globalping_token_is_only_sent_to_measurement_endpoints(self):
        from monitor import request_json

        captured = {}

        class FakeResponse:
            def read(self, _limit):
                return b"{}"

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class FakeOpener:
            def open(self, request, timeout):
                captured["headers"] = dict(request.header_items())
                captured["forwarded"] = request.headers
                return FakeResponse()

        with patch("urllib.request.build_opener", return_value=FakeOpener()), patch.dict("os.environ", {"GLOBALPING_TOKEN": "secret-token"}):
            for url in ("https://api.globalping.io/v1/measurements", "https://api.globalping.io/v1/measurements/23"):
                request_json(url)
                self.assertEqual(captured["headers"].get("Authorization"), "Bearer secret-token")
                self.assertNotIn("Authorization", captured["forwarded"])
            for url in ("https://owner.github.io/Routing/monitoring.json", "https://api.globalping.io.example/v1/measurements", "https://api.globalping.io/else"):
                request_json(url)
                self.assertNotIn("Authorization", captured["headers"])


if __name__ == "__main__":
    unittest.main()

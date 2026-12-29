import datetime as dt
import hashlib
import ipaddress
import json
import random
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build
from routing.domains import PublicSuffixes, exclusion_reason, match_rule, minimize, normalize_domain


class DomainSemanticsTests(unittest.TestCase):
    def test_normalization_is_idna2008_and_preserves_labels(self):
        self.assertEqual(normalize_domain(" Faß.DE. "), "xn--fa-hia.de")
        self.assertEqual(normalize_domain("ПРИМЕР.РФ"), "xn--e1afmkfd.xn--p1ai")
        self.assertEqual(normalize_domain("WWW.Example.com"), "www.example.com")

    def test_urls_ips_invalid_wildcards_and_injection_are_rejected(self):
        for value in [
            "https://a.example",
            "1.1.1.1",
            "a.example/path",
            "a.example:443",
            "*.example",
            "-bad.example",
            "a..example",
            "a.example..",
            "a@example.com",
            "a\n.example",
            "<script>",
            "",
        ]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_domain(value)

    def test_psl_private_wildcard_exception_and_unknown_single_label(self):
        psl = PublicSuffixes("com\nco.uk\npages.dev\n*.ck\n!www.ck\n")
        for domain in ["com", "co.uk", "pages.dev", "a.ck", "unknown-tld"]:
            self.assertTrue(psl.is_public_suffix(domain), domain)
        for domain in ["service.pages.dev", "example.com", "www.ck", "a.www.ck", "a.b.ck"]:
            self.assertFalse(psl.is_public_suffix(domain), domain)

    def test_filtering_a_parent_preserves_explicit_blocked_child(self):
        psl = PublicSuffixes("com\npages.dev\n")
        shared = {"googleapis.com": "shared"}
        candidates = {"googleapis.com": 1, "generativelanguage.googleapis.com": 1, "pages.dev": 1, "blocked.pages.dev": 1}
        kept = {name: mask for name, mask in candidates.items() if not exclusion_reason("domain_suffix", name, shared, psl)}
        exact, suffix = minimize({}, kept)
        self.assertTrue(match_rule("generativelanguage.googleapis.com", exact, suffix))
        self.assertTrue(match_rule("child.blocked.pages.dev", exact, suffix))
        self.assertFalse(match_rule("fonts.googleapis.com", exact, suffix))
        self.assertFalse(match_rule("ordinary.pages.dev", exact, suffix))

    def test_exact_names_never_expand_to_children(self):
        exact, suffix = minimize({"exact.example": 1, "child.suffix.example": 2}, {"suffix.example": 1, "child.suffix.example": 2})
        self.assertEqual(exact, {"exact.example": 1})
        self.assertTrue(match_rule("exact.example", exact, suffix))
        self.assertFalse(match_rule("child.exact.example", exact, suffix))
        self.assertTrue(match_rule("deep.child.suffix.example", exact, suffix))
        self.assertFalse(match_rule("not-suffix.example", exact, suffix))

    def test_private_wildcard_does_not_remove_individual_tenants(self):
        psl = PublicSuffixes("com\n*.ck\n// ===BEGIN PRIVATE DOMAINS===\n*.eth.limo\n")
        self.assertTrue(psl.is_broad_routing_suffix("eth.limo"))
        self.assertFalse(psl.is_broad_routing_suffix("blocked-tenant.eth.limo"))
        self.assertTrue(psl.is_broad_routing_suffix("a.ck"))

    def test_service_owned_psl_exceptions_only_preserve_existing_rules(self):
        psl = PublicSuffixes("com\n// ===BEGIN PRIVATE DOMAINS===\nclaudeusercontent.com\nframe.claudeusercontent.com\npages.dev\n")
        service_owned = {"claudeusercontent.com"}
        self.assertIsNone(exclusion_reason("domain_suffix", "claudeusercontent.com", {}, psl, service_owned))
        self.assertIsNone(exclusion_reason("domain_suffix", "frame.claudeusercontent.com", {}, psl, service_owned))
        self.assertIsNotNone(exclusion_reason("domain_suffix", "pages.dev", {}, psl, service_owned))
        self.assertIsNotNone(exclusion_reason("domain_suffix", "claudeusercontent.com", {"claudeusercontent.com": "shared"}, psl, service_owned))

    def test_minimization_preserves_membership_for_generated_corpus(self):
        rng = random.Random(58136)
        domains = {".".join([rng.choice(["a", "b", "c", "d"]) for _ in range(rng.randint(1, 4))] + ["example"]) for _ in range(1000)}
        exact = {name: 1 for name in sorted(domains) if rng.random() < 0.4}
        suffix = {name: 2 for name in sorted(domains) if rng.random() < 0.3}
        small_exact, small_suffix = minimize(exact, suffix)
        probes = domains | {"x." + name for name in domains} | {"not" + name for name in domains}
        for name in probes:
            self.assertEqual(bool(match_rule(name, exact, suffix)), bool(match_rule(name, small_exact, small_suffix)), name)


class InputFailureTests(unittest.TestCase):
    def parse(self, data, fmt="singbox-domains", invalid_fraction=0):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "input"
            path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
            return build.parse_source(path, {"id": "fixture", "format": fmt, "min_entries": 1}, invalid_fraction)

    def test_singbox_exact_and_suffix_are_kept_distinct(self):
        exact, suffix, _ = self.parse({"version": 3, "rules": [{"domain": ["a.example"], "domain_suffix": ["b.example"]}]})
        self.assertEqual(exact, {"a.example"})
        self.assertEqual(suffix, {"b.example"})

    def test_logical_ip_and_port_rules_are_never_silently_flattened(self):
        for rule in [
            {"ip_cidr": ["1.1.1.1/32"]},
            {"domain_suffix": ["a.example"], "port": [443]},
            {"type": "logical", "mode": "or", "rules": []},
            {},
            {"domain_suffix": []},
        ]:
            with self.subTest(rule=rule), self.assertRaises(build.BuildError):
                self.parse({"version": 3, "rules": [rule]})

    def test_empty_and_html_sources_stop_build(self):
        for content in ["", "<html>maintenance</html>", "good.example\n<script>alert(1)</script>"]:
            with self.subTest(content=content), self.assertRaises(build.BuildError):
                self.parse(content, "suffix-lines")

    def test_supported_line_prefixes_and_duplicate_accounting(self):
        exact, suffix, stats = self.parse("# comment\n*.a.example\n.b.example\na.example.\n", "suffix-lines")
        self.assertFalse(exact)
        self.assertEqual(suffix, {"a.example", "b.example"})
        self.assertEqual(stats["duplicate_records"], 1)

    def test_public_ips_are_separate_and_malformed_records_are_classified(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "mixed.data"
            path.write_text("a.example\n1.1.1.1\n2606:4700:4700::1111\n10.0.0.1\n_bad.example\n1.1.1.1\n", encoding="utf-8")
            networks = set()
            _exact, suffix, stats = build.parse_source(path, {"id": "fixture", "format": "suffix-lines", "min_entries": 1}, 1, networks)
        self.assertEqual({str(n) for n in networks}, {"1.1.1.1/32", "2606:4700:4700::1111/128"})
        self.assertEqual(suffix, {"a.example"})
        self.assertEqual(stats["ip_records"], 3)
        self.assertEqual(stats["ip_addresses"], 2)
        self.assertEqual(stats["duplicate_records"], 0)
        self.assertEqual(stats["invalid_by_reason"], {"non-public IP address": 1, "invalid DNS labels": 1})

    def test_tampered_offline_cache_is_refused_without_network(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            (path / "fixture.data").write_bytes(b"tampered")
            build.write_json(path / "fixture.metadata.json", {"url": "https://example.com/data", "sha256": "0" * 64})
            with patch("urllib.request.build_opener", side_effect=AssertionError("network not permitted")), self.assertRaises(build.BuildError):
                build.fetch_source({"id": "fixture", "url": "https://example.com/data"}, path, offline=True)

    def _write_cache(self, path, body=b"line\n", etag='"v1"', last_modified="Mon, 01 Jan 2026 00:00:00 GMT"):
        import hashlib

        (path / "fixture.data").write_bytes(body)
        build.write_json(
            path / "fixture.metadata.json",
            {"id": "fixture", "url": "https://example.com/data", "sha256": hashlib.sha256(body).hexdigest(), "etag": etag, "last_modified": last_modified},
        )

    def test_conditional_get_reuses_verified_cache_on_304(self):
        import urllib.error

        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            self._write_cache(path)
            source = {"id": "fixture", "url": "https://example.com/data", "max_bytes": 1000}
            not_modified = urllib.error.HTTPError(source["url"], 304, "Not Modified", {}, None)
            captured = {}

            class FakeOpener:
                def open(self, request, timeout):
                    captured["headers"] = dict(request.header_items())
                    raise not_modified

            with patch("urllib.request.build_opener", return_value=FakeOpener()):
                target, metadata = build.fetch_source(source, path)
            self.assertTrue(metadata["not_modified"])
            self.assertEqual(target.read_bytes(), b"line\n")
            # Conditional headers were sent from the cached metadata.
            self.assertEqual(captured["headers"].get("If-none-match"), '"v1"')
            self.assertIn("If-modified-since", captured["headers"])

    def test_retry_delay_is_exponential_and_capped(self):
        net = {"backoff_base": 1.0, "backoff_max": 8.0}
        with patch("random.random", return_value=1.0):  # jitter factor -> 1.0
            self.assertEqual(build._retry_delay(0, net), 1.0)
            self.assertEqual(build._retry_delay(1, net), 2.0)
            self.assertEqual(build._retry_delay(2, net), 4.0)
            self.assertEqual(build._retry_delay(5, net), 8.0)  # capped

    def test_retry_after_is_honoured_on_429(self):
        import urllib.error

        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            source = {"id": "fixture", "url": "https://example.com/data", "max_bytes": 1000}
            headers = {"Retry-After": "7"}
            error = urllib.error.HTTPError(source["url"], 429, "Too Many", headers, None)
            sleeps = []
            with patch("urllib.request.build_opener") as opener, patch("time.sleep", side_effect=sleeps.append), self.assertRaises(build.BuildError):
                opener.return_value.open.side_effect = error
                build.fetch_source(source, path, network={"retries": 2})
            self.assertEqual(sleeps, [7.0])


class ManualAndDiffTests(unittest.TestCase):
    def test_manual_rules_require_reason_review_and_narrow_suffix(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "manual.json"
            psl = PublicSuffixes("com\n")
            build.write_json(
                path,
                {
                    "schema_version": 1,
                    "rules": [{"kind": "domain_suffix", "domain": "Example.COM", "reason": "reviewed service", "review_after": "2027-01-01"}],
                },
            )
            exact, suffix, _, records = build.read_manual_rules(path, psl, require_review=True)
            self.assertFalse(exact)
            self.assertEqual(set(suffix), {"example.com"})
            self.assertEqual(records[0]["domain"], "example.com")
            for rule in [
                {"kind": "domain_suffix", "domain": "com", "reason": "too broad", "review_after": "2027-01-01"},
                {"kind": "domain", "domain": "example.com", "reason": "missing review"},
                {"kind": "domain", "domain": "example.com", "review_after": "2027-01-01"},
            ]:
                build.write_json(path, {"schema_version": 1, "rules": [rule]})
                with self.subTest(rule=rule), self.assertRaises(build.BuildError):
                    build.read_manual_rules(path, psl, require_review=True)

    def test_direct_ip_exceptions_are_exact_and_public(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "direct.json"
            psl = PublicSuffixes("com\n")
            build.write_json(
                path, {"schema_version": 1, "rules": [{"kind": "ip_cidr", "domain": "1.1.1.1/32", "reason": "direct resolver", "review_after": "2027-01-01"}]}
            )
            exact, suffix, networks, records = build.read_manual_rules(path, psl, require_review=True, allow_ip=True)
            self.assertFalse(exact)
            self.assertFalse(suffix)
            self.assertEqual({str(n) for n in networks}, {"1.1.1.1/32"})
            self.assertEqual(records[0]["domain"], "1.1.1.1/32")
            for value in ["10.0.0.0/8", "1.1.1.0/24"]:
                build.write_json(
                    path, {"schema_version": 1, "rules": [{"kind": "ip_cidr", "domain": value, "reason": "invalid", "review_after": "2027-01-01"}]}
                )
                with self.subTest(value=value), self.assertRaises(build.BuildError):
                    build.read_manual_rules(path, psl, require_review=True, allow_ip=True)

    def test_ip_is_rejected_for_vpn_and_expired_direct_rules_stop_build(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "manual.json"
            psl = PublicSuffixes("com\n")
            rule = {"kind": "ip_cidr", "domain": "1.1.1.1/32", "reason": "test", "review_after": "2027-01-01"}
            build.write_json(path, {"schema_version": 1, "rules": [rule]})
            with self.assertRaisesRegex(build.BuildError, "only for Direct"):
                build.read_manual_rules(path, psl)
            with self.assertRaisesRegex(build.BuildError, "overdue"):
                build.read_manual_rules(path, psl, require_review=True, allow_ip=True, now=dt.date(2027, 1, 2))
            build.read_manual_rules(path, psl, require_review=True, allow_ip=True, now=dt.date(2027, 1, 1))

    def test_overdue_direct_rule_is_only_a_warning_in_non_strict_mode(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "manual.json"
            psl = PublicSuffixes("com\n")
            rule = {"kind": "ip_cidr", "domain": "1.1.1.1/32", "reason": "test", "review_after": "2027-01-01"}
            build.write_json(path, {"schema_version": 1, "rules": [rule]})
            warnings: list = []
            # Non-strict (scheduled) mode collects a warning instead of raising.
            build.read_manual_rules(path, psl, require_review=True, allow_ip=True, now=dt.date(2027, 1, 2), strict_review=False, review_warnings=warnings)
            self.assertEqual(len(warnings), 1)
            self.assertIn("overdue", warnings[0])
            # Strict (PR/push) mode still raises.
            with self.assertRaisesRegex(build.BuildError, "overdue"):
                build.read_manual_rules(path, psl, require_review=True, allow_ip=True, now=dt.date(2027, 1, 2), strict_review=True)

    def test_semantic_diff_distinguishes_minimization_from_lost_coverage(self):
        previous = {"version": 3, "rules": [{"domain": ["same.example", "old.other"], "domain_suffix": ["child.example"]}]}
        exact = {"same.example": 0, "new.example": 1}
        suffix = {"example": 1}
        diff = build.make_domain_diff(previous, exact, suffix, exact, suffix, [{"id": "manual"}])
        self.assertEqual(diff["total_added"], 2)
        self.assertEqual(diff["total_removed"], 2)
        self.assertEqual(diff["effective_removed"], 1)
        self.assertEqual(diff["effective_removed_sample"], ["old.other"])
        self.assertEqual(diff["effective_added"], 2)

    def test_domain_diff_tracks_changes_in_subdomain_coverage(self):
        previous = {"version": 3, "rules": [{"domain_suffix": ["shop.example"], "domain": ["news.example"]}]}
        exact, suffix = {"shop.example": 1}, {"news.example": 1}
        diff = build.make_domain_diff(previous, exact, suffix, exact, suffix, [{"id": "test"}])
        self.assertEqual((diff["total_added"], diff["total_removed"]), (2, 2))
        self.assertEqual((diff["effective_added"], diff["effective_removed"]), (1, 1))
        self.assertEqual(diff["effective_removed_sample"], ["shop.example"])
        self.assertEqual(diff["effective_added_sample"], ["news.example"])
        self.assertEqual(diff["suffix_narrowed_sample"], ["shop.example"])
        self.assertEqual(diff["suffix_expanded_sample"], ["news.example"])
        self.assertIsNotNone(match_rule("shop.example", exact, suffix))
        self.assertIsNone(match_rule("buy.shop.example", exact, suffix))

    def test_parent_suffix_covers_a_removed_suffix_and_samples_are_bounded(self):
        previous = {"version": 3, "rules": [{"domain_suffix": ["child.site.example", "z.example", "a.example"]}]}
        exact, suffix = {"child.site.example": 1, "z.example": 1, "a.example": 1}, {"site.example": 1}
        diff = build.make_domain_diff(previous, exact, suffix, exact, suffix, [{"id": "test"}], limit=1)
        self.assertEqual(diff["effective_removed"], 2)
        self.assertEqual(diff["suffix_narrowed"], 2)
        self.assertEqual(diff["suffix_narrowed_sample"], ["a.example"])
        self.assertEqual(diff["effective_added_sample"], ["site.example"])
        self.assertEqual(diff["suffix_expanded"], 0)

    def test_exact_registry_ips_never_merge_into_subnets(self):
        networks = build.exact_networks(
            [
                ipaddress.ip_network("1.1.1.1/32"),
                ipaddress.ip_network("1.1.1.2/32"),
                ipaddress.ip_network("1.1.1.1/32"),
                ipaddress.ip_network("2001:db8::1/128"),
            ]
        )
        self.assertEqual({str(n) for n in networks}, {"1.1.1.1/32", "1.1.1.2/32", "2001:db8::1/128"})

    def test_registry_drift_uses_actual_addresses(self):
        policy = {"validation": {"registry_ip": {"max_drop_fraction": 0.25, "max_growth_fraction": 0.5}}}
        previous = {"registry_ip": {"output": {"prefixes": ["1.1.1.1/32", "8.8.8.8/32"]}}}
        current = [ipaddress.ip_network(value) for value in ("1.1.1.1/32", "8.8.8.8/32", "9.9.9.9/32")]
        self.assertEqual(build.validate_registry(previous, current, policy)["added"], 1)
        with self.assertRaises(build.BuildError):
            build.validate_registry(previous, [ipaddress.ip_network("1.1.1.1/32")], policy)

    def test_only_the_legacy_registry_layout_gets_a_new_baseline(self):
        policy = {"validation": {"registry_ip": {"max_drop_fraction": 0.25, "max_growth_fraction": 0.5}}}
        previous = {
            "registry_cidr": None,
            "registry_ip": {
                "sources": [{"id": "antifilter-full"}, {"id": "refilter"}],
                "output": {"prefixes": ["1.1.1.1/32"]},
            },
        }
        current = [ipaddress.ip_network(f"10.{index}.0.1/32") for index in range(100)]
        result = build.validate_registry(previous, current, policy)
        self.assertEqual(result["baseline"], "first-registry-build")
        previous["registry_ip"]["sources"].append({"id": "antifilter-ipresolve"})
        with self.assertRaises(build.BuildError):
            build.validate_registry(previous, current, policy)


class BaselineGuardTests(unittest.TestCase):
    def setUp(self):
        self.now = dt.datetime(2026, 11, 6, tzinfo=dt.UTC)
        self.policy = {
            "validation": {
                "max_previous_age_days": 7,
                "max_source_drop_fraction": 0.2,
                "max_source_growth_fraction": 0.5,
                "max_output_drop_fraction": 0.2,
                "max_output_growth_fraction": 0.5,
            }
        }
        self.previous = {
            "schema_version": 1,
            "built_at": self.now.isoformat(),
            "sources": [{"id": "a", "unique_conditions": 1000}],
            "output": {"total_conditions": 1000},
        }

    def validate(self, count=1001, stats=None, previous=None):
        return build.validate_previous(previous or self.previous, stats or [{"id": "a", "unique_conditions": count}], count, self.policy, self.now)

    def test_normal_update_passes(self):
        self.assertEqual(self.validate()["warnings"], [])

    def test_source_loss_and_growth_stop_update(self):
        for count in [0, 100, 799, 1501, 1000000]:
            with self.subTest(count=count), self.assertRaisesRegex(build.BuildError, "Unexpected source size change: a"):
                self.validate(count)

    def test_small_source_growth_uses_absolute_tolerance(self):
        self.policy["validation"]["source_growth_tolerance"] = 20
        previous = dict(self.previous, sources=[{"id": "service-kinopub", "unique_conditions": 12}])
        for size in (26, 32):
            with self.subTest(size=size):
                result = self.validate(stats=[{"id": "service-kinopub", "unique_conditions": size}], previous=previous)
                self.assertEqual(result["warnings"], [])
        for size in (9, 33):
            with self.subTest(size=size), self.assertRaisesRegex(build.BuildError, f"Unexpected source size change: service-kinopub 12 -> {size}$"):
                self.validate(stats=[{"id": "service-kinopub", "unique_conditions": size}], previous=previous)

    def test_output_loss_and_growth_stop_update(self):
        for count in (700, 1501):
            with self.subTest(count=count), self.assertRaisesRegex(build.BuildError, "Unexpected output size change: 1000 ->"):
                self.validate(count, [{"id": "a", "unique_conditions": 1000}])

    def test_missing_source_or_stale_baseline_requires_review(self):
        with self.assertRaises(build.BuildError):
            self.validate(stats=[{"id": "new", "unique_conditions": 1000}])
        old = dict(self.previous, built_at=(self.now - dt.timedelta(days=8)).isoformat())
        with self.assertRaises(build.BuildError):
            self.validate(previous=old)

    def test_no_previous_version_is_explicit_bootstrap(self):
        result = build.validate_previous(None, [], 1000, self.policy, self.now)
        self.assertEqual(result["baseline"], "first-build")
        self.assertTrue(result["warnings"])

    def test_large_growth_is_staged_only_when_explicitly_allowed(self):
        # By default a large growth is fatal (guarded above). With the opt-in flag it
        # becomes a review candidate instead of an error.
        result = build.validate_previous(self.previous, [{"id": "a", "unique_conditions": 5000}], 5000, self.policy, self.now, allow_large_change=True)
        self.assertEqual(result["baseline"], "large-change-candidate")
        self.assertIn("Large coverage growth staged for review", result["warnings"][0])
        self.assertIn("Unexpected source size change: a 1000 -> 5000", result["warnings"][0])
        self.assertIn("Unexpected output size change: 1000 -> 5000", result["warnings"][0])
        # A drop is fatal even with the flag: it may hide lost coverage.
        with self.assertRaises(build.BuildError):
            build.validate_previous(self.previous, [{"id": "a", "unique_conditions": 100}], 100, self.policy, self.now, allow_large_change=True)

    def test_source_drop_opt_in_requires_evidence_and_does_not_authorize_growth(self):
        for size in (700, 1600):
            with self.subTest(size=size), self.assertRaises(build.BuildError):
                build.validate_previous(
                    self.previous, [{"id": "a", "unique_conditions": size}], 1000, self.policy, self.now, allow_source_drop=True, exact={}, suffix={}
                )
        with self.assertRaisesRegex(build.BuildError, "previous manifest"):
            build.validate_previous(None, [], 1000, self.policy, self.now, allow_source_drop=True)

    def test_source_drop_compares_accepted_rules_and_checks_independent_limits(self):
        source = {"id": "a", "url": "https://example.org/a", "sha256": "a" * 64, "unique_conditions": 3, "filtered_conditions": 1}
        previous = dict(self.previous, sources=[source])
        current = [dict(source, unique_conditions=1, sha256="b" * 64, filtered_conditions=0)]
        snapshot = {"source_id": "a", "url": source["url"], "sha256": source["sha256"], "exact": ["a.shop.example"], "suffix": ["b.shop.example"]}
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "a.domains.json"
            path.write_bytes(json.dumps(snapshot).encode())

            def validate(count=1000, **flags):
                return build.validate_previous(
                    previous, current, count, self.policy, self.now, allow_source_drop=True, cache=path.parent, exact={}, suffix={"shop.example": 1}, **flags
                )

            with self.assertRaisesRegex(build.BuildError, "snapshot"):
                validate()  # Legacy manifests cannot authenticate a cached list.
            source["domain_snapshot_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(validate()["baseline"], "large-change-candidate")
            for count in (700, 1600):
                with self.subTest(count=count), self.assertRaisesRegex(build.BuildError, "Unexpected output size change"):
                    validate(count)
            self.assertEqual(len(validate(1600, allow_large_change=True)["warnings"]), 2)
            with self.assertRaisesRegex(build.BuildError, "Unexpected output size change"):
                validate(700, allow_large_change=True)
            previous["sources"].append({"id": "b", "unique_conditions": 10})
            current.append({"id": "b", "unique_conditions": 16})
            with self.assertRaisesRegex(build.BuildError, "Unexpected source size change: b"):
                validate()
            self.assertEqual(len(validate(allow_large_change=True)["warnings"]), 2)
            current[-1]["unique_conditions"] = 10
            with patch.dict(current[0], url="https://example.org/replacement"), self.assertRaisesRegex(build.BuildError, "snapshot"):
                validate()

    def test_domain_snapshot_rejects_mismatched_metadata_and_invalid_lists(self):
        source = {"id": "a", "url": "https://example.org/a", "sha256": "a" * 64, "unique_conditions": 2, "filtered_conditions": 0}
        snapshot = {"source_id": "a", "url": source["url"], "sha256": source["sha256"], "exact": [], "suffix": ["a.example", "b.example"]}
        invalid = (
            {"source_id": "b"},
            {"url": "https://example.org/b"},
            {"sha256": "0" * 64},
            {"suffix": ["a.example"]},
            {"suffix": ["a.example", "a.example"]},
            {"suffix": "b.example"},
            {"suffix": [None, "b.example"]},
        )
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "a.domains.json"
            for fields in invalid:
                path.write_bytes(json.dumps({**snapshot, **fields}).encode())
                source["domain_snapshot_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
                with self.subTest(fields=fields), self.assertRaisesRegex(build.BuildError, "snapshot"):
                    build._read_domain_snapshot(path, source, source)


class AWGPresetTests(unittest.TestCase):
    def test_vpn_presets_never_route_direct_exceptions_to_vpn(self):
        presets = [
            item for item in build.make_presets("https://example.com/")["presets"] if item["engines"]["singbox"]["action"] == "tunnel"
        ]
        self.assertEqual({item["id"] for item in presets}, {"routing-full", "routing-compact", "routing-smart", "routing-wide-cidr", "routing-services-udp"})
        by_id = {item["id"]: {r["tag"] for r in item["engines"]["singbox"]["ruleSets"]} for item in presets}
        self.assertEqual(by_id["routing-full"], {"routing-services-udp", "routing", "routing-services", "routing-registry-ip"})
        self.assertEqual(by_id["routing-compact"], {"routing-services-udp", "routing-core", "routing-services", "routing-registry-ip"})
        self.assertEqual(by_id["routing-smart"], {"routing-services-udp", "routing-smart", "routing-services", "routing-registry-ip"})
        self.assertEqual(by_id["routing-wide-cidr"], {"routing-registry-ip-cidr"})
        self.assertEqual(by_id["routing-services-udp"], {"routing-services-udp"})
        for preset in presets:
            engine = preset["engines"]["singbox"]
            self.assertEqual(engine["action"], "tunnel")
            self.assertNotIn("routing-direct-exceptions", {item["tag"] for item in engine["ruleSets"]})
            for rule_set in engine["ruleSets"]:
                self.assertTrue(rule_set["url"].startswith("https://example.com/"))
                self.assertTrue(rule_set["url"].endswith(".srs"))

    def test_ru_direct_presets_use_upstream_sets_with_direct_action(self):
        engines = {item["id"]: item["engines"]["singbox"] for item in build.make_presets("https://example.com/")["presets"]}
        release = "https://github.com/kyoresuas/ru-direct/releases/latest/download/"
        for tier in ("lite", "standard", "full"):
            with self.subTest(tier=tier):
                identifier = f"routing-ru-direct-{tier}"
                self.assertEqual(
                    engines[identifier],
                    {"ruleSets": [{"tag": identifier, "url": f"{release}ru-{tier}.singbox.srs"}], "action": "direct"},
                )


class SmartProfileTests(unittest.TestCase):
    def test_registrable_domain_uses_public_suffix(self):
        psl = PublicSuffixes("com\nco.uk\n*.ck\n!www.ck\n")
        self.assertEqual(psl.registrable_domain("example.com"), "example.com")
        self.assertEqual(psl.registrable_domain("a.b.example.com"), "example.com")
        self.assertEqual(psl.registrable_domain("x.example.co.uk"), "example.co.uk")
        # Wildcard *.ck: b.ck is a public suffix, so a.b.ck is the registrable domain.
        self.assertEqual(psl.registrable_domain("a.b.ck"), "a.b.ck")
        # PSL exception: www.ck is registrable itself.
        self.assertEqual(psl.registrable_domain("www.ck"), "www.ck")
        # Unknown suffix falls back to the input unchanged.
        self.assertEqual(psl.registrable_domain("host.internal"), "host.internal")

    def test_parse_popularity_reads_registrable_domains(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "top.csv"
            path.write_text("1,Example.COM\n2,a.b.example.co.uk\nnot-a-domain\n3,\n", encoding="utf-8")
            psl = PublicSuffixes("com\nco.uk\n")
            popular = build.parse_popularity(path, psl, max_domains=100, min_entries=1)
            self.assertEqual(popular, {"example.com", "example.co.uk"})

    def test_parse_popularity_rejects_tiny_list(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "top.csv"
            path.write_text("1,example.com\n", encoding="utf-8")
            with self.assertRaises(build.BuildError):
                build.parse_popularity(path, PublicSuffixes("com\n"), max_domains=100, min_entries=500)

    def test_zip_member_is_extracted_and_hashed(self):
        import hashlib
        import zipfile

        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "src.zip"
            target = Path(temporary) / "out.data"
            payload = b"1,example.com\n2,example.org\n"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("top-1m.csv", payload)
                zf.writestr("other.txt", b"ignore me")
            source = {"id": "tranco", "archive": "zip", "member": "top-1m.csv"}
            size, digest = build._extract_archive(archive, source, target)
            self.assertEqual(target.read_bytes(), payload)
            self.assertEqual(size, len(payload))
            self.assertEqual(digest, hashlib.sha256(payload).hexdigest())
            # Missing member is an explicit error.
            with self.assertRaises(build.BuildError):
                build._extract_archive(archive, {"id": "x", "archive": "zip", "member": "nope.csv"}, target)


class PipelineStageTests(unittest.TestCase):
    def test_load_configs_rejects_duplicate_source_ids(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "config").mkdir()
            duplicate = {"id": "same", "url": "https://example.com/x", "min_entries": 1, "max_bytes": 10}
            build.write_json(root / "config/sources.json", {"sources": [duplicate], "public_suffix_list": dict(duplicate, id="same")})
            build.write_json(root / "config/popularity.json", {"source": dict(duplicate, id="other")})
            build.write_json(root / "config/service-networks.json", {"sources": [], "protocols": {"sources": []}})
            build.write_json(root / "config/registry-ip-sources.json", {"sources": []})
            build.write_json(root / "config/policy.json", {})
            with self.assertRaisesRegex(build.BuildError, "Duplicate input source ID"):
                build.load_configs(root)

    def test_fetch_inputs_collects_service_errors_but_domain_errors_raise(self):
        domain = {"id": "domains", "url": "https://example.com/d"}
        service = {"id": "service", "url": "https://example.com/s"}
        with tempfile.TemporaryDirectory() as temporary:
            cache = Path(temporary)
            with patch("build.fetch_source", side_effect=build.BuildError("boom")):
                # A domain input failure is fatal.
                with self.assertRaises(build.BuildError):
                    build.fetch_inputs([domain], [domain], cache, True, {}, 1)
                # Service and registry failures are collected, not raised.
                fetched, errors = build.fetch_inputs([service], [], cache, True, {}, 1)
                self.assertEqual(errors, {"service": "boom"})
                _, errors = build.fetch_inputs([service], [domain], cache, True, {}, 1, {"service"})
            self.assertEqual(fetched, {})
            self.assertEqual(errors, {"service": "boom"})


if __name__ == "__main__":
    unittest.main()

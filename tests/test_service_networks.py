import argparse
import copy
import datetime as dt
import ipaddress
import json
import random
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build
from service_networks import (
    ServiceNetworkError,
    coverage,
    normalize_networks,
    parse_networks,
    parse_ripe_source,
    prepare_services,
    prepare_udp_sources,
    restore_services,
    validate_previous_services,
)

TELEGRAM = """91.108.56.0/22
91.108.4.0/22
91.108.8.0/22
91.108.16.0/22
91.108.12.0/22
149.154.160.0/20
91.105.192.0/23
91.108.20.0/22
185.76.151.0/24
2001:b28:f23d::/48
2001:b28:f23f::/48
2001:67c:4e8::/48
2001:b28:f23c::/48
2a0a:f280::/32
"""


class ServiceNetworkTests(unittest.TestCase):
    def setUp(self):
        self.config = json.loads((ROOT / "config/service-networks.json").read_text())
        self.source = self.config["sources"][0]
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.input = Path(self.temp.name) / "cidr.txt"

    def parse(self, text=TELEGRAM):
        self.input.write_text(text, encoding="utf-8")
        return parse_networks(self.input, self.source)

    def test_telegram_native_ip_and_ipv6_are_covered_without_domains(self):
        networks, stats = self.parse()
        self.assertEqual(stats["unique_conditions"], 14)
        self.assertEqual(stats["total_prefixes"], 11)
        self.assertEqual(len(stats["raw_prefixes"]), 14)
        for value in ["149.154.167.41", "91.108.8.1", "2001:b28:f23d::1", "2a0a:f280::1"]:
            ip = ipaddress.ip_address(value)
            self.assertTrue(any(ip in n for n in networks if ip.version == n.version), value)
        # Public resolvers, nearby IPs and saved router exceptions are outside it.
        for value in [
            "1.1.1.1",
            "8.8.8.8",
            "91.108.3.255",
            "149.154.176.1",
            "92.255.48.21",
            "82.204.183.100",
            "10.10.8.1",
            "79.182.46.20",
            "2.26.124.137",
            "150.241.87.13",
            "31.76.240.200",
            "2001:b28:f23e::1",
        ]:
            ip = ipaddress.ip_address(value)
            self.assertFalse(any(ip in n for n in networks if ip.version == n.version), value)

    def test_rule_file_source_takes_only_udp_rules(self):
        discord = next(source for source in self.config["protocols"]["sources"] if source["format"] == "rule-fields")
        cidrs = [f"66.22.{n}.192/26" for n in range(12)]
        self.input.write_text(
            json.dumps(
                {
                    "rules": [
                        {"network": ["udp"], "ip_cidr": cidrs, "port_range": ["50000:50099"]},
                        {"network": ["tcp"], "ip_cidr": ["8.8.8.8/32"]},
                        {"network": ["tcp", "udp"], "ip_cidr": ["1.1.1.1/32"]},
                    ]
                }
            ),
            encoding="utf-8",
        )
        networks, stats = parse_networks(self.input, discord)
        self.assertEqual(len(networks), len(cidrs))
        self.assertEqual(stats["protocols"], ["udp"])
        self.assertEqual(stats["rules"], [{"network": "udp", "ip_cidr": cidrs, "port_range": ["50000:50099"]}])

    def test_udp_rule_rejects_missing_or_unsupported_conditions(self):
        source = self.config["protocols"]["sources"][0]
        rule = {"network": ["udp"], "ip_cidr": [f"66.22.{n}.192/26" for n in range(12)]}
        for value in (None, [], [""], [50000], ["50000:"], ["50099:50000"], ["0:50099"], ["50000:65536"]):
            with self.subTest(value=value), self.assertRaises(ServiceNetworkError):
                entry = rule if value is None else dict(rule, port_range=value)
                self.input.write_text(json.dumps({"rules": [entry]}), encoding="utf-8")
                parse_networks(self.input, source)
        valid = dict(rule, port_range=["50000:50099"])
        for invalid in (dict(valid, ip_cidr=[]), dict(valid, invert=True)):
            with self.subTest(invalid=invalid), self.assertRaises(ServiceNetworkError):
                self.input.write_text(json.dumps({"rules": [valid, invalid]}), encoding="utf-8")
                parse_networks(self.input, source)

    def test_udp_roundtrip_rejects_changed_ports_or_networks(self):
        rule = {"network": "udp", "ip_cidr": ["2.0.0.0/24"], "port_range": ["50000:50099"]}
        for changed in (dict(rule, port_range="50000:50100"), dict(rule, ip_cidr="2.0.0.0/23")):
            with (
                self.subTest(changed=changed),
                patch("routing.compiler.subprocess.run"),
                patch("routing.compiler.read_json", side_effect=[{"rules": [rule]}, {"rules": [changed]}]),
                self.assertRaisesRegex(build.BuildError, "changed the routing conditions"),
            ):
                build.compile_and_verify(self.input.parent, Path("sing-box"), 3, "blocked-services-udp")

    def test_every_invalid_or_nonpublic_line_stops_the_whole_source(self):
        for line in [
            "<html>upstream error</html>",
            "not-a-cidr",
            "91.108.8.1/22",
            "1.1.1.1",
            "0.0.0.0/0",
            "::/0",
            "10.0.0.0/24",
            "127.0.0.0/24",
            "169.254.0.0/24",
            "192.0.2.0/24",
            "192.0.0.0/20",
            "224.0.0.0/24",
            "ff00::/8",
            "fc00::/64",
            "fe80::/64",
            "2001:db8::/48",
            "8.0.0.0/8",
        ]:
            with self.subTest(line=line), self.assertRaises(ServiceNetworkError):
                self.parse(TELEGRAM + line + "\n")

    def test_empty_source_and_lost_ip_family_fail(self):
        for text in [
            "",
            "# comments only\n",
            "\n".join(x for x in TELEGRAM.splitlines() if ":" not in x),
            "\n".join(x for x in TELEGRAM.splitlines() if ":" in x),
        ]:
            with self.subTest(text=text), self.assertRaises(ServiceNetworkError):
                self.parse(text)

    def test_duplicates_do_not_expand_coverage_or_hide_missing_entries(self):
        networks, stats = self.parse(TELEGRAM + TELEGRAM)
        self.assertEqual(stats["duplicate_records"], 14)
        self.assertEqual(networks, self.parse()[0])
        with self.assertRaises(ServiceNetworkError):
            self.parse("149.154.160.0/20\n" * 20)

    def test_minimization_preserves_exact_address_coverage(self):
        rng = random.Random(24011)
        original = [ipaddress.ip_network(f"91.108.{n}.0/24") for n in range(32) if rng.random() < 0.7]
        original += [ipaddress.ip_network(f"2001:b28:f23d:{n:x}::/64") for n in range(32) if rng.random() < 0.7]
        merged = normalize_networks(original)
        self.assertEqual(coverage(original), coverage(merged))
        # Check both boundaries and adjacent addresses; gap-filling would fail.
        for n in original:
            for address in [n.network_address - 1, n.network_address, n.broadcast_address, n.broadcast_address + 1]:
                self.assertEqual(
                    any(address in x for x in original if x.version == address.version), any(address in x for x in merged if x.version == address.version)
                )

    def test_normalization_keeps_both_families_from_an_iterator(self):
        values = [ipaddress.ip_network("91.108.4.0/22"), ipaddress.ip_network("2001:b28:f23d::/48")]
        self.assertEqual(normalize_networks(iter(values)), values)

    def test_fixed_address_space_limits_stop_unexpected_growth(self):
        self.source["max_ipv4_addresses"] = 1
        with self.assertRaisesRegex(ServiceNetworkError, "address-space limit"):
            self.parse()

    def baseline(self):
        _, stats = self.parse()
        source = dict(stats, id=self.source["id"], url=self.source["url"])
        return {"service_networks": {"sources": [source]}}, [source]

    def test_upgrade_from_domain_only_manifest_preserves_domain_baseline(self):
        old = {"sources": [{"id": "domain-source"}]}
        self.assertEqual(validate_previous_services(old, [], self.config["validation"]), {"baseline": "first-service-build", "warnings": []})
        self.assertNotIn("service_networks", old)

    def test_unchanged_service_coverage_passes_its_own_baseline(self):
        old, current = self.baseline()
        self.assertEqual(validate_previous_services(old, current, self.config["validation"])["baseline"], "previous-service-build")

    def test_same_count_coverage_replacement_and_source_url_change_fail(self):
        old, current = self.baseline()
        for replacements in [{"prefixes": ["8.8.0.0/16", "2606:4700::/32"]}, {"url": "https://different.example/list"}, {"id": "new-source"}]:
            changed = copy.deepcopy(current)
            changed[0].update(replacements)
            with self.subTest(change=replacements), self.assertRaises(ServiceNetworkError):
                validate_previous_services(old, changed, self.config["validation"])

    def udp_snapshot(self, previous=None, *, subnet=22, timeout=False, now=None):
        config = self.config["protocols"]
        source = config["sources"][0]
        prefixes = [f"66.{subnet}.{n}.192/26" for n in range(12)]
        rules = [{"network": "udp", "ip_cidr": prefixes, "port_range": ["50000:50099"]}]
        self.input.write_text(json.dumps({"rules": rules}), encoding="utf-8")
        metadata = {"id": source["id"], "url": source["url"], "sha256": "a" * 64, "fetched_at": "2026-10-01T10:00:00Z", "not_modified": True}
        fetched = {} if timeout else {source["id"]: (self.input, metadata)}
        errors = {source["id"]: "timeout"} if timeout else {}
        sources, validation = prepare_udp_sources(fetched, config, self.config["validation"], previous, errors, max_stale_hours=24, now=now)
        return {"sources": sources, "validation": validation}

    def test_udp_compares_the_previous_ipv4_only_snapshot_independently(self):
        previous, _ = self.baseline()
        first = self.udp_snapshot(previous)
        self.assertEqual(first["validation"]["baseline"], "first-service-build")
        previous["service_udp"] = first
        self.assertEqual(self.udp_snapshot(previous)["validation"]["baseline"], "previous-service-build")
        with self.assertRaisesRegex(ServiceNetworkError, "IPv4 service coverage"):
            self.udp_snapshot(previous, subnet=23)
        first["sources"][0]["url"] = "https://different.example/voice"
        with self.assertRaisesRegex(ServiceNetworkError, "URL changed"):
            self.udp_snapshot(previous)

    def test_udp_fallback_preserves_the_original_snapshot_and_expires(self):
        start = dt.datetime(2026, 11, 6, tzinfo=dt.UTC)
        first = self.udp_snapshot()
        previous = {"built_at": start.isoformat(), "service_udp": first}
        restored = self.udp_snapshot(previous, timeout=True, now=start + dt.timedelta(hours=20))
        self.assertEqual(restored["sources"], first["sources"])
        self.assertEqual(restored["validation"]["fetch_errors"], {"discord-voice": "timeout"})
        self.assertEqual(restored["validation"]["baseline"], "previous-service-data-stale")
        previous = {"built_at": (start + dt.timedelta(hours=20)).isoformat(), "service_udp": restored}
        boundary = self.udp_snapshot(previous, timeout=True, now=start + dt.timedelta(hours=24))
        self.assertEqual(boundary["validation"]["restored_from_built_at"], start.isoformat())
        self.assertEqual(boundary["validation"]["stale_hours"], 24)
        with self.assertRaisesRegex(ServiceNetworkError, "too old"):
            self.udp_snapshot(previous, timeout=True, now=start + dt.timedelta(hours=24, seconds=1))
        self.assertEqual(self.udp_snapshot(previous), self.udp_snapshot({"service_udp": first}))

    def test_udp_fallback_requires_intact_rules_and_a_known_origin(self):
        now = dt.datetime(2026, 11, 6, tzinfo=dt.UTC)
        previous = {"built_at": now.isoformat(), "service_udp": self.udp_snapshot()}
        with self.assertRaises(ServiceNetworkError):
            self.udp_snapshot(None, timeout=True, now=now)
        for field in ("rules", "port_range", "prefixes", "origin"):
            broken = copy.deepcopy(previous)
            source = broken["service_udp"]["sources"][0]
            if field == "rules":
                del source["rules"]
            elif field == "port_range":
                del source["rules"][0]["port_range"]
            elif field == "prefixes":
                source["prefixes"].pop()
            else:
                broken["service_udp"]["validation"]["fetch_errors"] = {"discord-voice": "previous timeout"}
            with self.subTest(field=field), self.assertRaises(ServiceNetworkError):
                self.udp_snapshot(broken, timeout=True, now=now)

    def test_lost_ipv6_does_not_hide_behind_unchanged_ipv4(self):
        old, current = self.baseline()
        current = copy.deepcopy(current)
        current[0]["prefixes"] = [n for n in current[0]["prefixes"] if ":" not in n]
        with self.assertRaises(ServiceNetworkError):
            validate_previous_services(old, current, self.config["validation"])
        with self.assertRaises(ServiceNetworkError):
            validate_previous_services({"service_networks": {"sources": current}}, old["service_networks"]["sources"], self.config["validation"])

    def test_required_service_download_failure_never_creates_partial_output(self):
        output = Path(self.temp.name) / "not-published"
        args = argparse.Namespace(root=str(ROOT), offline=False, fetch_only=False, previous=None, output=str(output), sing_box=None)

        def fetch(source, *unused):
            if source["id"] == "telegram-networks":
                raise build.BuildError("Required service feed failed")
            return self.input, {}

        with patch("routing.inputs.fetch_source", side_effect=fetch), self.assertRaisesRegex(build.BuildError, "Required service"):
            build.build(args)
        self.assertFalse(output.exists())

    def test_bad_service_data_stops_before_domain_processing_or_publication(self):
        self.input.write_text("<html>error</html>")
        output = Path(self.temp.name) / "not-published"
        args = argparse.Namespace(root=str(ROOT), offline=False, fetch_only=False, previous=None, output=str(output), sing_box=None)
        with patch("routing.inputs.fetch_source", return_value=(self.input, {})), self.assertRaises(ServiceNetworkError):
            build.build(args)
        self.assertFalse(output.exists())

    def ripe_fixture(self, mutate=None):
        source = next(s for s in self.config["sources"] if s.get("asn") == 62041)
        prefixes = {"v4": {"originating": ["149.154.160.0/20", "95.161.64.0/20"]}, "v6": {"originating": ["2001:67c:4e8::/48"]}}
        data = {
            "status": "ok",
            "data": {
                "resource": "62041",
                "types": ["o"],
                "af": ["v4", "v6"],
                "list_prefixes": True,
                "query_time": "2026-11-06T08:00:00",
                "prefixes": prefixes,
                "counts": {"v4": {"originating": 2}, "v6": {"originating": 1}},
            },
        }
        identity = {
            "status": "ok",
            "data": {"resource": "62041", "holder": source["expected_holder"], "announced": True, "query_endtime": "2026-11-06T08:00:00"},
        }
        if mutate:
            mutate(data, identity)
        prefix_path = Path(self.temp.name) / "ripe-prefixes.json"
        identity_path = Path(self.temp.name) / "ripe-identity.json"
        prefix_path.write_text(json.dumps(data))
        identity_path.write_text(json.dumps(identity))
        meta = {"fetched_at": "2026-11-06T12:00:00+00:00"}
        fetched = {source["id"]: (prefix_path, dict(meta)), source["identity_source"]["id"]: (identity_path, dict(meta))}
        return source, fetched

    def test_ripe_adds_confirmed_telegram_infrastructure_beyond_operator_feed(self):
        source, fetched = self.ripe_fixture()
        self.input.write_text(TELEGRAM)
        fetched[self.source["id"]] = (self.input, {"id": self.source["id"], "url": self.source["url"]})
        config = dict(self.config, sources=[self.source, source])
        networks, manifest = prepare_services(fetched, config, None)
        self.assertTrue(any(ipaddress.ip_address("95.161.64.1") in n for n in networks if n.version == 4))
        self.assertFalse(any(ipaddress.ip_address("95.161.80.1") in n for n in networks if n.version == 4))
        self.assertEqual(manifest["output"]["ipv4_addresses"], self.parse()[1]["ipv4_addresses"] + 4096)
        self.assertIn("identity", manifest["sources"][1])

    def test_ripe_identity_resource_status_freshness_and_inventory_are_required(self):
        mutations = [
            lambda d, i: i["data"].update(holder="Unrelated cloud provider"),
            lambda d, i: i["data"].update(resource="12345"),
            lambda d, i: i["data"].update(announced=False),
            lambda d, i: d["data"].update(resource="12345"),
            lambda d, i: d.update(status="error"),
            lambda d, i: d["data"].update(types=["t"]),
            lambda d, i: d["data"].update(query_time="2026-11-01T08:00:00"),
            lambda d, i: i["data"].update(query_endtime="2026-11-01T08:00:00"),
            lambda d, i: d["data"]["counts"]["v4"].update(originating=20),
            lambda d, i: d["data"]["prefixes"]["v4"].update(originating=["8.0.0.0/8", "95.161.64.0/20"]),
        ]
        for mutate in mutations:
            with self.subTest(mutation=mutations.index(mutate)), self.assertRaises(ServiceNetworkError):
                source, fetched = self.ripe_fixture(mutate)
                parse_ripe_source(source, fetched)

    def test_stale_fallback_restores_only_a_complete_fresh_service_set(self):
        _, stats = self.parse()
        now = dt.datetime.now(dt.UTC)
        previous = {"built_at": now.isoformat(), "service_networks": {"sources": [dict(self.source, **stats)]}}
        config = {"sources": [self.source]}
        networks, manifest = restore_services(previous, config, 24, now=now)
        self.assertEqual(networks, self.parse()[0])
        self.assertEqual(manifest["validation"]["baseline"], "previous-service-data-stale")
        self.assertEqual(manifest["output"]["total_prefixes"], stats["total_prefixes"])
        old = dict(previous, built_at="2000-01-01T00:00:00+00:00")
        with self.assertRaises(ServiceNetworkError):
            restore_services(old, config, 24, now=now)
        changed = {"sources": [dict(self.source, url="https://example.com/changed.txt")]}
        with self.assertRaises(ServiceNetworkError):
            restore_services(previous, changed, 24, now=now)
        with self.assertRaises(ServiceNetworkError):
            restore_services(None, config, 24, now=now)

    def test_restored_sources_recheck_raw_limits_and_normalized_coverage(self):
        previous, sources = self.baseline()
        now = dt.datetime.now(dt.UTC)
        previous["built_at"] = now.isoformat()
        # Telegram's 14 raw networks collapse to 11 prefixes.
        config = {"sources": [dict(self.source, min_entries=14)]}
        networks, _ = restore_services(previous, config, 24, now=now)
        self.assertEqual(networks, self.parse()[0])
        sources[0]["prefixes"].pop()
        with self.assertRaisesRegex(ServiceNetworkError, "coverage"):
            restore_services(previous, config, 24, now=now)
        del sources[0]["prefixes"]
        with self.assertRaisesRegex(ServiceNetworkError, "prefixes"):
            restore_services(previous, config, 24, now=now)

    def test_unchanged_release_freshness_is_independent_for_ip_and_udp(self):
        now = dt.datetime.now(dt.UTC)
        old = (now - dt.timedelta(days=8)).isoformat()
        fresh = (now - dt.timedelta(hours=1)).isoformat()
        verification = {"checked_at": fresh, "service_networks": fresh, "service_udp": old}
        config = {"sources": [self.source]}
        previous = {"built_at": old, "service_networks": {"sources": [dict(self.source, **self.parse()[1])]}, "_stable": {"verification": verification}}
        _, manifest = restore_services(previous, config, 24, now=now)
        self.assertEqual(manifest["validation"]["restored_from_built_at"], fresh)
        verification.update(service_networks=old, service_udp=fresh)
        with self.assertRaisesRegex(ServiceNetworkError, "too old"):
            restore_services(previous, config, 24, now=now)

    def test_repeated_service_failures_do_not_renew_the_snapshot(self):
        previous, _ = self.baseline()
        config = {"sources": [self.source]}
        start = dt.datetime(2026, 11, 6, tzinfo=dt.UTC)
        previous["built_at"] = start.isoformat()
        later = start + dt.timedelta(hours=20)
        _, restored = restore_services(previous, config, 24, now=later)
        previous = {"built_at": later.isoformat(), "service_networks": restored}
        _, again = restore_services(previous, config, 24, now=start + dt.timedelta(hours=24))
        self.assertEqual(again["validation"]["restored_from_built_at"], start.isoformat())
        self.assertEqual(again["validation"]["stale_hours"], 24)
        with self.assertRaisesRegex(ServiceNetworkError, "too old"):
            restore_services(previous, config, 24, now=start + dt.timedelta(hours=25))
        for invalid in (None, "invalid", "2026-11-06T00:00:00", (later + dt.timedelta(minutes=1)).isoformat()):
            restored["validation"]["restored_from_built_at"] = invalid
            with self.subTest(invalid=invalid), self.assertRaises(ServiceNetworkError):
                restore_services(previous, config, 24, now=later + dt.timedelta(hours=1))


if __name__ == "__main__":
    unittest.main()

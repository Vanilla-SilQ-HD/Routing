import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from routing.decisions import Destination
from routing.explain import explain, main, parse_rules
from routing.util import write_json


class RoutingDecisionsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        record = {"domain": "1.1.1.1/32", "kind": "ip_cidr", "reason": "DNS", "review_after": "2099-01-01"}
        write_json(self.root / "manifest.json", {"direct_exceptions": {"rules": [record]}})
        self.rules("blocked-domains", {"domain_suffix": ["example.com", "xn--e1afmkfd.xn--p1ai"]})
        self.rules("blocked-domains-core")
        self.rules("blocked-domains-smart", {"domain": ["example.com"]})
        self.rules("blocked-services-ip", {"ip_cidr": ["91.108.4.0/22", "2001:b28:f23d::/48"]})
        self.rules(
            "blocked-services-udp",
            {"network": ["udp"], "ip_cidr": "162.158.0.0/15", "port_range": ["50000:50099", "51000:51001"]},
            {"network": "udp", "ip_cidr": ["1.1.1.1/32"], "port_range": "55001:55001"},
        )
        self.rules("blocked-registry-ip", {"ip_cidr": ["1.1.1.1/32", "83.166.254.184/32", "2001:db8::1/128"]})
        self.rules("blocked-registry-ip-cidr", {"ip_cidr": ["83.166.0.0/16", "83.166.248.0/21", "2001:db8::/32", "::/0"]})
        self.rules("routing-direct-exceptions", {"ip_cidr": ["1.1.1.1/32"], "domain": ["direct.example.com"]})
        self.lite = self.rules("lite", {"ip_cidr": ["83.166.248.0/21", "91.108.4.0/24"]}, {"domain_suffix": ["example.com"]})

    def rules(self, name, *rules):
        path = self.root / (name + ".json")
        write_json(path, {"version": 3, "rules": list(rules)})
        return path

    def test_decision_is_first_match_with_all_lower_priority_sets_visible(self):
        result = explain(self.root, "EXAMPLE.COM.", ip="83.166.254.184", ru_direct=self.lite, wide_cidr=True, profile="smart")
        self.assertEqual(result["winner"], "routing-smart")
        self.assertEqual(result["decision"], "VPN")
        self.assertEqual(
            [(match["tag"], match["kind"]) for match in result["matches"]],
            [
                ("routing-smart", "domain"),
                ("routing-ru-direct-lite", "domain_suffix"),
                ("routing-ru-direct-lite", "ip_cidr"),
                ("routing-registry-ip", "ip_cidr"),
                ("routing-registry-ip-cidr", "ip_cidr"),
            ],
        )
        self.assertEqual(result["matches"][-1]["value"], "83.166.248.0/21")
        self.assertEqual(result["unknown"], ["network", "port"])
        self.assertEqual(result["ru_direct"]["sha256"], hashlib.sha256(self.lite.read_bytes()).hexdigest())
        self.assertEqual(result["compact"], "Direct")
        self.assertEqual(explain(self.root, "direct.example.com", ip="91.108.4.1")["winner"], "routing-direct-exceptions")
        self.assertEqual(explain(self.root, "пример.рф", ip="83.166.254.184", ru_direct=self.lite)["winner"], "routing")

    def test_lite_beats_registry_but_never_beats_service_ips(self):
        self.assertEqual(explain(self.root, "83.166.254.184")["winner"], "routing-registry-ip")
        self.assertEqual(explain(self.root, "83.166.254.184", ru_direct=self.lite)["decision"], "Direct")
        self.assertEqual(explain(self.root, "91.108.4.1", ru_direct=self.lite)["winner"], "routing-services")
        self.assertEqual(explain(self.root, "example.com", profile="compact", ru_direct=self.lite, ru_direct_tier="full")["winner"], "routing-ru-direct-full")

    def test_voice_requires_matching_network_ip_and_port_in_the_same_rule(self):
        for network, port, matches in (
            ("udp", 51001, True),
            ("udp", 55001, False),
            ("udp", 443, False),
            ("tcp", 50001, False),
            ("udp", None, False),
            (None, 50001, False),
        ):
            with self.subTest(network=network, port=port):
                result = explain(self.root, ip="162.158.0.1", network=network, port=port)
                self.assertEqual(result["winner"], "routing-services-udp" if matches else None)
        direct = explain(self.root, "1.1.1.1", network="udp", port=55001, voice=False)
        self.assertEqual(direct["exception"]["reason"], "DNS")
        self.assertEqual(direct["decision"], "Direct")
        voice = explain(self.root, "1.1.1.1", network="udp", port=55001)
        self.assertEqual([m["tag"] for m in voice["matches"]], ["routing-services-udp", "routing-direct-exceptions", "routing-registry-ip"])
        self.assertEqual(voice["matches"][0]["port_range"], "55001:55001")

    def test_ipv6_exact_service_and_optional_networks_are_distinct(self):
        self.assertEqual(explain(self.root, "2001:b28:f23d::1")["winner"], "routing-services")
        self.assertEqual(explain(self.root, "2001:db8::1")["winner"], "routing-registry-ip")
        self.assertIsNone(explain(self.root, "2001:db8::2")["winner"])
        result = explain(self.root, "2001:0db8::2", wide_cidr=True)
        self.assertEqual(result["winner"], "routing-registry-ip-cidr")
        self.assertEqual(result["matched_rule"], "2001:db8::/32")
        self.assertEqual(explain(self.root, "2001:4860::1", wide_cidr=True)["matched_rule"], "::/0")
        self.assertIsNone(explain(self.root, "8.8.8.8", wide_cidr=True)["winner"])

    def test_rejects_bad_inputs_and_unmodeled_conditions(self):
        for kwargs in (
            {},
            {"ip": "not-an-ip"},
            {"ip": "::1%scope"},
            {"domain": "a", "network": "icmp"},
            {"ip": "::1", "port": 0},
            {"ip": "::1", "port": 65536},
            {"ip": "::1", "port": True},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                Destination(**kwargs)
        for rule in ({"domain": ["a"], "port": 443}, {"type": "logical"}, {"ip_cidr": {}}, {"domain_suffix": [".example.com"]}, {}):
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                parse_rules(self.rules("bad", rule).read_bytes(), external=True)
        with self.assertRaises(ValueError):
            explain(self.root, "a", ru_direct_tier="standard")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            write_json(self.root / "manifest.json", {"output": {"files": {"blocked-domains.json": "0" * 64}}})
            explain(self.root, "a")

    def test_cli_prints_a_trace_and_rejects_missing_destination(self):
        out = io.StringIO()
        with (
            patch("sys.argv", ["routing-explain", "--ip", "162.158.0.1", "--protocol", "UDP", "--port", "50000", "--json", "--build-dir", str(self.root)]),
            redirect_stdout(out),
        ):
            main()
        self.assertEqual(json.loads(out.getvalue())["winner"], "routing-services-udp")
        with patch("sys.argv", ["routing-explain"]), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
            main()
        self.assertEqual(exc.exception.code, 2)

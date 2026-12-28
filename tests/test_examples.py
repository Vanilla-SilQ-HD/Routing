import json
import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPILER = ROOT / ".tools" / ("sing-box.exe" if os.name == "nt" else "sing-box")


class ExampleConfigTests(unittest.TestCase):
    def test_examples_are_valid_json_with_expected_structure(self):
        for name, domain_set in (
            ("singbox-router.json", "routing"),
            ("singbox-client.json", "routing-smart"),
        ):
            with self.subTest(name=name):
                data = json.loads((ROOT / "examples" / name).read_text(encoding="utf-8"))
                rule_sets = {rs["tag"]: rs for rs in data["route"]["rule_set"]}
                self.assertGreaterEqual(
                    rule_sets.keys(),
                    {"routing-services-udp", "routing-direct-exceptions", domain_set, "routing-services", "routing-registry-ip"},
                )
                ru_direct = rule_sets["routing-ru-direct-lite"]
                self.assertEqual(ru_direct["url"], "https://github.com/kyoresuas/ru-direct/releases/latest/download/ru-lite.singbox.srs")
                self.assertEqual(ru_direct["format"], "binary")
                self.assertEqual(
                    [(rule["rule_set"], rule["outbound"]) for rule in data["route"]["rules"] if "rule_set" in rule],
                    [
                        (["routing-services-udp"], "vpn"),
                        (["routing-direct-exceptions"], "direct"),
                        ([domain_set, "routing-services"], "vpn"),
                        (["routing-ru-direct-lite"], "direct"),
                        (["routing-registry-ip"], "vpn"),
                    ],
                )
                self.assertEqual(data["route"]["final"], "direct")
                self.assertEqual(data["route"]["default_domain_resolver"], "dns-direct")
                servers = {server["tag"]: server for server in data["dns"]["servers"]}
                self.assertEqual(servers["dns-direct"]["type"], "local")
                self.assertEqual(servers["dns-vpn"]["detour"], "vpn")
                self.assertEqual(data["dns"]["final"], "dns-direct")
                self.assertEqual(
                    data["dns"]["rules"],
                    [
                        {"rule_set": ["routing-direct-exceptions"], "server": "dns-direct"},
                        {"rule_set": [domain_set], "server": "dns-vpn"},
                    ],
                )
                outbounds = {outbound["tag"]: outbound for outbound in data["outbounds"]}
                self.assertEqual(outbounds["direct"]["type"], "direct")
                self.assertEqual(outbounds["vpn"]["type"], "socks")
                self.assertEqual(outbounds["vpn"]["server"], "127.0.0.1")
                self.assertEqual(outbounds["vpn"]["server_port"], 1080)

    @unittest.skipUnless(COMPILER.is_file(), "pinned sing-box compiler is not installed")
    def test_examples_pass_sing_box_check(self):
        for name in ("singbox-router.json", "singbox-client.json"):
            result = subprocess.run([str(COMPILER), "check", "--config", str(ROOT / "examples" / name)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, f"{name}: {result.stdout}{result.stderr}")


if __name__ == "__main__":
    unittest.main()

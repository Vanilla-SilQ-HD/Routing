import json
import tempfile
import unittest
from pathlib import Path

from routing.awg import AWGOutputError, make_catalog, make_presets, release_base, validate_outputs
from routing.policy import routes
from routing.util import write_json
from scripts.gen_routes import ROOT, generated_files
from scripts.validate_outputs import validate_outputs as validate_build


class RoutingPolicyTests(unittest.TestCase):
    def test_examples_and_connection_guide_match_the_same_order(self):
        for path, content in generated_files(ROOT).items():
            with self.subTest(path=path):
                self.assertEqual(path.read_text(encoding="utf-8"), content)
        for profile, tag in (("compact", "routing-core"), ("smart", "routing-smart"), ("full", "routing")):
            for tier in ("lite", "standard", "full"):
                with self.subTest(profile=profile, tier=tier):
                    policy = routes(profile, ru_direct=tier, wide_cidr=True)
                    self.assertEqual(
                        [(r.tags, r.outbound) for r in policy],
                        [
                            (("routing-services-udp",), "vpn"),
                            (("routing-direct-exceptions",), "direct"),
                            ((tag, "routing-services"), "vpn"),
                            ((f"routing-ru-direct-{tier}",), "direct"),
                            (("routing-registry-ip",), "vpn"),
                            (("routing-registry-ip-cidr",), "vpn"),
                        ],
                    )

    def test_optional_rules_can_be_omitted_and_bad_choices_fail(self):
        tags = [tag for group in routes("smart", voice=False) for tag in group.tags]
        self.assertEqual(tags, ["routing-direct-exceptions", "routing-smart", "routing-services", "routing-registry-ip"])
        with self.assertRaises(ValueError):
            routes("unknown")
        with self.assertRaises(ValueError):
            routes("compact", ru_direct="unknown")

    def test_empty_output_is_not_a_valid_complete_build(self):
        with tempfile.TemporaryDirectory() as folder:
            errors = validate_build(Path(folder), ROOT / "schemas/output")
            for name in ("catalog.json", "manifest.json", "presets.user.json", "blocked-domains.srs", "SHA256SUMS"):
                self.assertTrue(any(message.endswith(name) for message in errors), name)
            self.assertFalse(any("monitoring.json" in message for message in errors))


class PresetValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = "owner/fork"
        self.base = release_base(self.repo)
        self.catalog = make_catalog(self.base, "2026-11-06T00:00:00Z")
        write_json(self.root / "catalog.json", self.catalog)
        self.presets = self.root / "presets.user.json"
        write_json(self.presets, make_presets(self.base))

    def test_direct_is_independent_and_every_vpn_profile_keeps_its_order(self):
        self.assertEqual(validate_outputs(self.root, repository=self.repo), {"catalog_datasets": 8, "presets": 9})
        engines = {item["id"]: item["engines"]["singbox"] for item in json.loads(self.presets.read_bytes())["presets"]}
        self.assertEqual(
            engines["routing-direct-exceptions"],
            {"action": "direct", "ruleSets": [{"tag": "routing-direct-exceptions", "url": self.base + "routing-direct-exceptions.srs"}]},
        )
        for profile, domain in (("full", "routing"), ("smart", "routing-smart"), ("compact", "routing-core")):
            engine = engines["routing-" + profile]
            self.assertEqual(engine["action"], "tunnel")
            self.assertEqual([x["tag"] for x in engine["ruleSets"]], ["routing-services-udp", domain, "routing-services", "routing-registry-ip"])

    def test_incomplete_reordered_duplicate_or_foreign_presets_fail(self):
        for fault in ("no_direct", "no_lite", "duplicate_preset", "swapped", "duplicate_tag", "foreign", "direct_to_vpn", "bad_engine"):
            with self.subTest(fault=fault):
                data = make_presets(self.base)
                presets = data["presets"]
                engines = {p["id"]: p["engines"]["singbox"] for p in presets}
                rules = engines["routing-smart"]["ruleSets"]
                if fault == "no_direct":
                    presets.remove(next(p for p in presets if p["id"] == "routing-direct-exceptions"))
                elif fault == "no_lite":
                    presets.remove(next(p for p in presets if p["id"] == "routing-ru-direct-lite"))
                elif fault == "duplicate_preset":
                    presets.append(presets[-1])
                elif fault == "swapped":
                    rules.reverse()
                elif fault == "duplicate_tag":
                    rules.append(rules[-1])
                elif fault == "foreign":
                    rules[1]["url"] = "https://example.com/blocked-domains-smart.srs"
                elif fault == "direct_to_vpn":
                    engines["routing-direct-exceptions"]["action"] = "tunnel"
                elif fault == "bad_engine":
                    presets[0]["engines"] = None
                write_json(self.presets, data)
                with self.assertRaises(AWGOutputError):
                    validate_outputs(self.root, repository=self.repo)

    def test_catalog_requires_exact_repository_and_complete_inventory(self):
        with self.assertRaises(AWGOutputError):
            validate_outputs(self.root, repository="other/fork")
        names = self.catalog["sources"][0]["names"]
        for invalid in (names[1:], [*names, names[0]], list(reversed(names))):
            self.catalog["sources"][0]["names"] = invalid
            write_json(self.root / "catalog.json", self.catalog)
            with self.assertRaises(AWGOutputError):
                validate_outputs(self.root, repository=self.repo)

    def test_repository_is_read_from_the_manifest_and_invalid_values_fail_closed(self):
        manifest = self.root / "manifest.json"
        write_json(manifest, {"environment": {"repository": self.repo}})
        self.assertEqual(validate_outputs(self.root)["presets"], 9)
        for value in (None, {}, {"repository": None}, {"repository": "a/.."}, {"repository": "https://example.com/owner/fork"}):
            with self.subTest(value=value), self.assertRaises(AWGOutputError):
                write_json(manifest, {"environment": value})
                validate_outputs(self.root)

    def test_legacy_is_opt_in_and_accepts_only_complete_historical_presets(self):
        presets = make_presets(self.base)["presets"]
        archived = [p for p in presets if p["id"] != "routing-direct-exceptions"]
        for count in (5, 8):
            with self.subTest(count=count):
                write_json(self.presets, {"presets": archived[:count]})
                with self.assertRaises(AWGOutputError):
                    validate_outputs(self.root, repository=self.repo)
                self.assertEqual(validate_outputs(self.root, repository=self.repo, legacy=True)["presets"], count)
        write_json(self.presets, {"presets": archived[:7]})
        with self.assertRaises(AWGOutputError):
            validate_outputs(self.root, repository=self.repo, legacy=True)

import argparse
import hashlib
import json
import os
import select
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import ExitStack, chdir
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import load_baseline
import publish_release
import validate_awg_outputs
import validate_config

import build
from routing.baseline import BaselineError
from routing.datasets import PRESET_FILES
from routing.explain import explain
from routing.policy import routes

ROOT = Path(__file__).resolve().parents[1]
COMPILER = ROOT / ".tools" / ("sing-box.exe" if os.name == "nt" else "sing-box")
COMMIT = "a" * 40


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for directory in ("config", "scripts", "cache/sources", ".github/workflows"):
            (self.root / directory).mkdir(parents=True, exist_ok=True)
        (self.root / "requirements.txt").write_text("", encoding="utf-8")
        (self.root / "requirements-dev.txt").write_text("", encoding="utf-8")
        (self.root / "pyproject.toml").write_text("", encoding="utf-8")
        (self.root / ".github/workflows/build.yml").write_text("# fixture\n", encoding="utf-8")
        (self.root / "scripts/build.py").write_text("# fixture\n", encoding="utf-8")
        (self.root / "scripts/publish_release.py").write_text("# fixture\n", encoding="utf-8")

    def write_config(self, name, value):
        (self.root / "config" / name).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")

    def cache_source(self, source, text):
        data = text.encode("utf-8")
        path = self.root / "cache/sources" / f"{source['id']}.data"
        path.write_bytes(data)
        metadata = {"id": source["id"], "url": source["url"], "sha256": hashlib.sha256(data).hexdigest(), "fetched_at": "2026-11-13T00:00:00+00:00"}
        (self.root / "cache/sources" / f"{source['id']}.metadata.json").write_text(json.dumps(metadata), encoding="utf-8")

    def prepare_root(self):
        domain_source = {
            "id": "domains",
            "url": "https://example.com/domains.lst",
            "format": "suffix-lines",
            "min_entries": 1000,
            "max_bytes": 1000000,
            "description": "fixture domains",
        }
        psl = {"id": "psl", "url": "https://example.com/psl.dat", "min_entries": 2, "max_bytes": 1000, "description": "fixture PSL"}
        service = {
            "id": "service",
            "service": "Fixture",
            "url": "https://example.com/service.txt",
            "reference": "https://example.com",
            "description": "fixture service",
            "format": "cidr-lines",
            "max_bytes": 1000,
            "min_entries": 2,
            "max_entries": 2,
            "min_ipv4_entries": 1,
            "min_ipv6_entries": 1,
            "min_ipv4_prefix_length": 20,
            "min_ipv6_prefix_length": 32,
            "max_ipv4_addresses": 1000,
            "max_ipv6_addresses": 2**100,
        }
        registry = {
            "id": "registry",
            "url": "https://example.com/registry.txt",
            "format": "cidr-lines",
            "min_entries": 1,
            "max_entries": 10,
            "max_bytes": 1000,
            "min_ipv4_entries": 1,
            "min_ipv6_entries": 0,
            "min_ipv4_prefix_length": 12,
            "min_ipv6_prefix_length": 32,
            "max_ipv4_addresses": 1000,
            "max_ipv6_addresses": 2**64,
            "description": "fixture registry",
        }
        self.write_config("sources.json", {"sources": [domain_source], "core_excluded_sources": [], "public_suffix_list": psl})
        self.write_config(
            "service-networks.json",
            {"schema_version": 1, "sources": [service], "validation": {"max_drop_fraction": 0.25, "max_growth_fraction": 0.5}, "protocols": {"sources": []}},
        )
        self.write_config("registry-ip-sources.json", {"schema_version": 1, "sources": [registry]})
        self.write_config("manual-vpn.json", {"schema_version": 1, "rules": []})
        self.write_config("direct-exceptions.json", {"schema_version": 1, "rules": []})
        self.write_config(
            "policy.json",
            {
                "schema_version": 1,
                "shared_roots": {},
                "service_owned_suffixes": {},
                "validation": {
                    "max_invalid_fraction": 0.01,
                    "minimum_output_domains": 1000,
                    "max_source_drop_fraction": 0.2,
                    "max_source_growth_fraction": 0.5,
                    "max_output_drop_fraction": 0.2,
                    "max_output_growth_fraction": 0.5,
                    "max_previous_age_days": 7,
                    "maximum_registry_ips": 100,
                    "max_service_stale_hours": 24,
                    "registry_ip": {"max_drop_fraction": 0.25, "max_growth_fraction": 0.5},
                },
            },
        )
        self.write_config(
            "probes.json",
            {
                "domains": ["blocked.example", "direct.example"],
                "expectations": {"blocked.example": "VPN", "direct.example": "Direct"},
                "ips": ["1.0.0.7", "2.0.0.1"],
                "ip_expectations": {"1.0.0.7": "VPN", "2.0.0.1": "Direct"},
            },
        )
        self.write_config(
            "monitoring.json",
            {
                "schema_version": 1,
                "provider": {"name": "fixture", "url": "https://example.com", "country": "RU", "probes_per_target": 1, "timeout_seconds": 1},
                "targets": ["blocked.example"],
            },
        )
        popularity = {
            "id": "tranco",
            "url": "https://example.com/top-1m.csv.zip",
            "archive": "zip",
            "member": "top-1m.csv",
            "format": "tranco-csv",
            "max_bytes": 1000000,
            "max_uncompressed_bytes": 1000000,
            "min_entries": 1,
            "description": "fixture popularity",
        }
        self.write_config("popularity.json", {"schema_version": 1, "max_domains": 100, "source": popularity})
        lock = json.loads((ROOT / "config/tools-lock.json").read_text(encoding="utf-8"))
        self.write_config("tools-lock.json", lock)
        domains = ["blocked.example"] + [f"domain{i}.example" for i in range(1000)]
        self.cache_source(domain_source, "\n".join(domains) + "\n")
        self.cache_source(psl, "com\norg\n")
        self.cache_source(service, "1.0.0.0/24\n2606:4700::/32\n")
        self.cache_source(registry, "1.1.1.2/32\n8.8.8.0/24\n")
        self.cache_source(popularity, "1,blocked.example\n2,popular.example\n")

    def build_fixture(self, *, previous=None, offline=True, destination="dist", allow_source_drop=False):
        output = self.root / destination
        args = argparse.Namespace(
            root=str(self.root),
            offline=offline,
            fetch_only=False,
            previous=previous,
            previous_rules=None,
            allow_source_drop=allow_source_drop,
            output=str(output),
            sing_box=str(COMPILER),
            max_workers=1,
            cache_max_age_days=30,
            cache_max_bytes=1024**3,
        )
        with patch.dict(os.environ, {"GITHUB_SHA": COMMIT, "GITHUB_REPOSITORY": "owner/Routing"}, clear=False):
            build.build(args)
        return output

    @unittest.skipUnless(COMPILER.is_file(), "pinned sing-box compiler is not installed")
    def test_pinned_input_reproduces_all_eight_rule_sets_without_a_network(self):
        self.prepare_voice()
        with patch("socket.create_connection", side_effect=AssertionError("unexpected network access")):
            first = self.build_fixture()
            second = self.build_fixture(destination="replayed")
        self.assertEqual(len(PRESET_FILES), 8)
        for binary in PRESET_FILES.values():
            for path in (Path(binary), Path(binary).with_suffix(".json")):
                with self.subTest(file=path):
                    self.assertEqual((first / path).read_bytes(), (second / path).read_bytes())
        self.assertEqual((first / "probes.json").read_bytes(), (second / "probes.json").read_bytes())
        publish_release.verify_candidate(second, self.root, COMMIT, allow_initial_baseline=True, allow_offline=True)

    @unittest.skipUnless(COMPILER.is_file(), "pinned sing-box compiler is not installed")
    def test_offline_build_and_release_dry_run(self):
        self.prepare_root()
        output = self.build_fixture()
        manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(json.loads((output / "blocked-services-udp.json").read_bytes())["rules"], [])
        ip_probes = {probe["ip"]: probe for probe in json.loads((output / "probes.json").read_text(encoding="utf-8")) if "ip" in probe}
        self.assertEqual(ip_probes["1.0.0.7"]["final_decision"], "VPN")
        self.assertEqual(ip_probes["1.0.0.7"]["sources"], ["blocked-services-ip"])
        self.assertEqual(ip_probes["2.0.0.1"]["final_decision"], "Direct")
        self.assertTrue(manifest["offline_replay"])
        self.assertGreaterEqual(manifest["output"]["total_conditions"], 1000)
        for name in publish_release.DATASETS:
            self.assertTrue((output / f"{name}.srs").is_file())
        self.assertEqual(validate_awg_outputs.validate_outputs(output), {"catalog_datasets": 8, "presets": 9})
        import validate_outputs

        self.assertEqual(validate_outputs.validate_outputs(output, ROOT / "schemas" / "output"), [])
        verified = publish_release.verify_candidate(output, self.root, COMMIT, allow_initial_baseline=True, allow_offline=True)
        self.assertEqual(verified["environment"]["github_commit"], COMMIT)

        environment = dict(os.environ)
        environment.update(
            {
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_EVENT_NAME": "push",
                "GITHUB_REPOSITORY": "owner/Routing",
                "GITHUB_SHA": COMMIT,
                "GITHUB_RUN_ID": "123",
                "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_TOKEN": "unused",
            }
        )
        command = [
            sys.executable,
            str(ROOT / "scripts/publish_release.py"),
            "--input",
            str(output),
            "--output",
            str(self.root / "release"),
            "--root",
            str(self.root),
            "--dry-run",
        ]
        with patch.dict(os.environ, environment, clear=True):
            result = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('"status": "dry-run"', result.stderr)
        self.assertFalse((self.root / "release").exists())

    @unittest.skipUnless(COMPILER.is_file(), "pinned sing-box compiler is not installed")
    def test_report_failure_preserves_previous_domain_snapshot(self):
        self.prepare_root()
        cache = self.root / "cache/sources"
        snapshot = cache / "domains.domains.json"
        snapshot.write_bytes(b"previous")
        with patch("routing.builder.make_report", side_effect=build.BuildError("report failed")), self.assertRaisesRegex(build.BuildError, "report failed"):
            self.build_fixture()
        self.assertEqual(snapshot.read_bytes(), b"previous")
        self.assertFalse((self.root / "dist").exists())
        self.assertFalse(list(cache.glob(".domains-*")))

    @unittest.skipUnless(COMPILER.is_file(), "pinned sing-box compiler is not installed")
    def test_source_drop_needs_verified_coverage_before_staging_a_candidate(self):
        self.prepare_root()
        config = json.loads((self.root / "config/sources.json").read_bytes())
        source = config["sources"][0]
        other = dict(source, id="other", url="https://example.com/other.json", format="singbox-domains")
        config["sources"].append(other)
        self.write_config("sources.json", config)
        cache = self.root / "cache/sources"
        retained = (cache / "domains.data").read_text(encoding="utf-8")
        lost = [f"lost{i}.example" for i in range(500)]
        # A second feed keeps the total drop below the independent 20% output limit.
        stable = [f"other{i}.example" for i in range(1600)]
        self.cache_source(other, json.dumps({"version": 3, "rules": [{"domain_suffix": [*stable, "com"]}]}))
        self.cache_source(source, retained + "\n".join(lost))
        first = self.build_fixture()
        previous = first / "manifest.json"
        snapshot = cache / "domains.domains.json"
        original = snapshot.read_bytes()
        self.assertNotIn("com", json.loads((cache / "other.domains.json").read_bytes())["suffix"])
        self.cache_source(source, retained)

        def replay():
            return self.build_fixture(previous=previous, destination="candidate", allow_source_drop=True)

        for _ in range(2):
            with self.assertRaisesRegex(build.BuildError, "500 uncovered"):
                replay()
            self.assertFalse((self.root / "candidate").exists())
            self.assertEqual(snapshot.read_bytes(), original)
        self.cache_source(other, json.dumps({"version": 3, "rules": [{"domain_suffix": stable, "domain": lost}]}))
        with self.assertRaisesRegex(build.BuildError, "500 uncovered"):
            replay()

        self.cache_source(other, json.dumps({"version": 3, "rules": [{"domain_suffix": stable + lost}]}))
        snapshot.unlink()
        with self.assertRaisesRegex(build.BuildError, "snapshot"):
            replay()
        snapshot.write_bytes(original.replace(b"lost0.example", b"other0.example"))
        with self.assertRaisesRegex(build.BuildError, "snapshot"):
            replay()
        snapshot.write_bytes(original)
        candidate = replay()
        manifest = publish_release.verify_candidate(candidate, self.root, COMMIT, allow_offline=True)
        self.assertEqual(manifest["validation"]["baseline"], "large-change-candidate")
        self.assertIn("1501 -> 1001", manifest["validation"]["warnings"][0])
        self.assertEqual(manifest["domain_diff"]["effective_removed"], 0)
        self.assertEqual((first / "blocked-domains.srs").read_bytes(), (candidate / "blocked-domains.srs").read_bytes())
        self.assertEqual(snapshot.read_bytes(), original)
        candidate_snapshot = (cache / "domains.candidate.domains.json").read_bytes()
        self.assertEqual(hashlib.sha256(candidate_snapshot).hexdigest(), manifest["sources"][0]["domain_snapshot_sha256"])

    def prepare_voice(self):
        self.prepare_root()
        services = json.loads((self.root / "config/service-networks.json").read_bytes())
        voice = dict(services["sources"][0], id="discord-voice", format="rule-fields", min_ipv6_entries=0)
        services["protocols"]["sources"] = [voice]
        self.write_config("service-networks.json", services)
        rules = [
            {"network": "udp", "ip_cidr": ["2.0.0.0/24"], "port_range": ["50000:50099"]},
            {"network": "udp", "ip_cidr": ["2.0.1.0/24"], "port_range": ["51000:51099"]},
        ]
        self.cache_source(voice, json.dumps({"version": 2, "rules": rules}))
        return rules

    @unittest.skipUnless(COMPILER.is_file(), "pinned sing-box compiler is not installed")
    def test_service_failures_restore_only_the_affected_dataset(self):
        self.prepare_voice()
        first = self.build_fixture()
        previous = first / "manifest.json"
        baseline = json.loads(previous.read_bytes())
        cached = build.fetch_source

        def fetch(source, cache, offline, network):
            if source["id"] == failed:
                raise build.BuildError("timeout")
            path, metadata = cached(source, cache, offline=True)
            return path, dict(metadata, etag='"second-build"')

        for failed, stale, fresh in (("discord-voice", "service_udp", "service_networks"), ("service", "service_networks", "service_udp")):
            with self.subTest(failed=failed), patch("routing.inputs.fetch_source", side_effect=fetch):
                result = self.build_fixture(previous=previous, offline=False, destination=failed)
                manifest = publish_release.verify_candidate(result, self.root, COMMIT)
                validation = manifest[stale]["validation"]
                self.assertEqual(validation["baseline"], "previous-service-data-stale")
                self.assertEqual(validation["restored_from_built_at"], baseline["built_at"])
                self.assertEqual(validation["fetch_errors"], {failed: "timeout"})
                self.assertEqual(manifest[stale]["sources"], baseline[stale]["sources"])
                self.assertEqual(manifest[fresh]["validation"]["baseline"], "previous-service-build")
                self.assertEqual(manifest[fresh]["sources"][0]["etag"], '"second-build"')
                self.assertFalse(manifest[fresh]["validation"].get("fetch_errors"))
                for name in ("blocked-services-ip.srs", "blocked-services-udp.srs"):
                    self.assertEqual((result / name).read_bytes(), (first / name).read_bytes())

    @unittest.skipUnless(COMPILER.is_file(), "pinned sing-box compiler is not installed")
    def test_discord_voice_matches_only_the_right_network_protocol_and_ports(self):
        rules = self.prepare_voice()
        output = self.build_fixture()
        self.assertEqual(json.loads((output / "blocked-services-udp.json").read_bytes())["rules"], rules)
        manifest = json.loads((output / "manifest.json").read_bytes())
        self.assertEqual(manifest["service_udp"]["sources"][0]["rules"], rules)
        cases = [
            ("tcp", "2.0.0.1", 50001, "direct"),
            ("udp", "2.0.0.1", 443, "direct"),
            ("udp", "2.0.0.1", 49999, "direct"),
            ("udp", "2.0.0.1", 50000, "vpn"),
            ("udp", "2.0.0.1", 50099, "vpn"),
            ("udp", "2.0.0.1", 50100, "direct"),
            ("udp", "2.0.1.1", 50001, "direct"),
            ("udp", "2.0.1.1", 51001, "vpn"),
            ("udp", "2.0.2.1", 50001, "direct"),
        ]
        for network, ip, port, expected in cases:
            result = explain(output, ip=ip, network=network, port=port)
            self.assertEqual(result["decision"].lower(), expected, (network, ip, port))
        route = {
            "rule_set": [{"type": "local", "format": "binary", "tag": "voice", "path": str(output / "blocked-services-udp.srs")}],
            "rules": [{"rule_set": ["voice"], "outbound": "vpn"}],
            "final": "direct",
        }
        self.assert_routes(route, cases)

    @unittest.skipUnless(COMPILER.is_file(), "pinned sing-box compiler is not installed")
    def test_build_probes_and_explain_agree_with_real_sing_box_on_overlaps(self):
        self.prepare_voice()
        direct = [
            {"kind": kind, "domain": name, "reason": "fixture", "review_after": "2099-12-01"}
            for kind, name in (("domain", "domain0.example"), ("ip_cidr", "1.0.0.8/32"), ("ip_cidr", "2.0.0.1/32"))
        ]
        self.write_config("direct-exceptions.json", {"schema_version": 1, "rules": direct})
        self.write_config(
            "probes.json",
            {
                "domains": ["domain0.example", "blocked.example"],
                "expectations": {"domain0.example": "Direct", "blocked.example": "VPN"},
                "ips": ["1.0.0.8", "1.1.1.2", "8.8.8.8"],
                "ip_expectations": {"1.0.0.8": "Direct", "1.1.1.2": "VPN", "8.8.8.8": "Direct"},
                "connections": [{"ip": "2.0.0.1", "network": "udp", "port": 50001, "expected": "VPN"}],
            },
        )
        output = self.build_fixture()
        for item in json.loads((output / "probes.json").read_bytes()):
            target = {key: item.get(key) for key in ("ip", "domain", "network", "port")}
            for profile, trace in item["profiles"].items():
                result = explain(output, profile=profile, **target)
                self.assertEqual({key: result[key] for key in trace}, trace)
                self.assertEqual(result["decision"], item["expected"])

        lite = output / "lite.json"
        lite.write_text(
            json.dumps({"version": 3, "rules": [{"ip_cidr": ["1.0.0.0/24", "1.1.1.2/32"]}, {"domain_suffix": ["blocked.example"]}]}),
            encoding="utf-8",
        )
        build.compile_and_verify(output, COMPILER, 3, "lite")
        for enabled in (False, True):
            with self.subTest(lite_and_wide=enabled):
                cases = [
                    ("tcp", "1.1.1.2", 443, "direct" if enabled else "vpn"),
                    ("tcp", "8.8.8.8", 443, "vpn" if enabled else "direct"),
                    ("tcp", "1.0.0.7", 443, "vpn"),
                    ("tcp", "1.0.0.8", 443, "direct"),
                    ("tcp", "blocked.example", 443, "vpn"),
                    ("tcp", "domain0.example", 443, "direct"),
                    ("udp", "2.0.0.1", 50001, "vpn"),
                    ("udp", "2.0.0.1", 443, "direct"),
                ]
                for network, target, port, expected in cases:
                    result = explain(output, target, network=network, port=port, profile="smart", ru_direct=lite if enabled else None, wide_cidr=enabled)
                    self.assertEqual(result["decision"].lower(), expected, target)
                groups = routes("smart", ru_direct="lite" if enabled else None, wide_cidr=enabled)
                route = {
                    "rule_set": [
                        {"type": "local", "format": "binary", "tag": tag, "path": str(output / PRESET_FILES.get(tag, "lite.srs"))}
                        for group in groups
                        for tag in group.tags
                    ],
                    "rules": [{"rule_set": list(group.tags), "outbound": group.outbound} for group in groups],
                    "final": "direct",
                }
                self.assert_routes(route, cases)

    def assert_routes(self, route, cases):
        # Both exits end at local SOCKS listeners. Observe the choice before any traffic can leave the host.
        listeners = {}
        outbounds = []
        for tag in ("vpn", "direct"):
            listener = self.enterContext(socket.socket())
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listeners[tag] = listener
            outbounds.append({"type": "socks", "tag": tag, "server": "127.0.0.1", "server_port": listener.getsockname()[1]})
        inbounds = []
        with ExitStack() as reservations:
            for index, (network, ip, port, _) in enumerate(cases):
                sock = reservations.enter_context(socket.socket(type=socket.SOCK_DGRAM if network == "udp" else socket.SOCK_STREAM))
                sock.bind(("127.0.0.1", 0))
                address, listen_port = sock.getsockname()
                inbounds.append(
                    dict(type="direct", tag=str(index), network=network, listen=address, listen_port=listen_port, override_address=ip, override_port=port)
                )
            config = self.root / "router.json"
            config.write_text(json.dumps({"log": {"level": "info"}, "inbounds": inbounds, "outbounds": outbounds, "route": route}), encoding="utf-8")
        log = config.with_suffix(".log")
        with ExitStack() as running:
            stream = running.enter_context(log.open("wb"))
            process = running.enter_context(subprocess.Popen([str(COMPILER), "run", "-c", str(config)], stdout=stream, stderr=subprocess.STDOUT))
            running.callback(process.kill)
            # The inbound port can already accept traffic while the rule sets are still loading.
            deadline = time.monotonic() + 5
            while b"sing-box started" not in log.read_bytes():
                if process.poll() is not None or time.monotonic() > deadline:
                    self.fail(f"sing-box did not finish starting: {log.read_text(encoding='utf-8', errors='replace')}")
                time.sleep(0.01)
            self.probe_routes(inbounds, cases, listeners)

    def probe_routes(self, inbounds, cases, listeners):
        for inbound, (network, ip, port, expected) in zip(inbounds, cases, strict=True):
            address = ("127.0.0.1", inbound["listen_port"])
            if network == "tcp":
                with socket.create_connection(address, timeout=1) as client:
                    client.sendall(b"probe")
            else:
                with socket.socket(type=socket.SOCK_DGRAM) as client:
                    client.sendto(b"probe", address)
            ready, _, _ = select.select(list(listeners.values()), [], [], 3)
            self.assertEqual(ready, [listeners[expected]], (network, ip, port, expected))
            ready[0].accept()[0].close()

    @unittest.skipUnless(COMPILER.is_file(), "pinned sing-box compiler is not installed")
    def test_pr_restores_one_verified_release_and_builds_against_it(self):
        self.prepare_root()
        cached = build.fetch_source
        with patch("routing.inputs.fetch_source", side_effect=lambda source, cache, offline, network: cached(source, cache, offline=True)):
            first = self.build_fixture(offline=False)
        manifest = publish_release.verify_candidate(first, self.root, COMMIT, allow_initial_baseline=True)
        assets = self.root / "release"
        publish_release.prepare_assets(first, assets, manifest, "owner/Routing", "42", "1")
        files = {i: p for i, p in enumerate(sorted(assets.iterdir()), start=1)}
        tag = "v" + manifest["built_at"][:10].replace("-", ".") + "-42-1"
        release = {
            "id": 9,
            "tag_name": tag,
            "draft": False,
            "prerelease": False,
            "target_commitish": COMMIT,
            "assets": [{"name": p.name, "id": i, "size": p.stat().st_size, "digest": "sha256:" + build.file_sha256(p)} for i, p in files.items()],
        }

        def request(method, url, **kwargs):
            self.assertEqual(method, "GET")
            if url.endswith("/releases/latest"):
                return release
            if "/actions/workflows/" in url:
                self.assertIn("branch=main", url)
                return {"workflow_runs": []}
            self.assertIn("/releases/assets/", url)
            return files[int(url.rsplit("/", 1)[1])].read_bytes()

        env = {"GITHUB_REPOSITORY": "owner/Routing", "GITHUB_EVENT_NAME": "pull_request", "GITHUB_REF": "refs/pull/42/merge", "GITHUB_TOKEN": "fixture"}
        with chdir(self.root), patch.dict(os.environ, env, RESET_BASELINE="false"), patch.object(load_baseline.GitHub, "request", side_effect=request):
            with patch.dict(release["assets"][0], digest="sha256:" + "0" * 64), self.assertRaises(BaselineError):
                load_baseline.main()
            self.assertFalse(Path("previous").exists())
            load_baseline.main()
        previous = self.root / "previous"
        for name in ("manifest.json", "blocked-domains.json"):
            self.assertEqual((previous / name).read_bytes(), (first / name).read_bytes())
        replay = self.build_fixture(previous=previous / "manifest.json", destination="preview")
        result = json.loads((replay / "manifest.json").read_bytes())
        self.assertEqual(result["validation"]["baseline_release"]["tag"], tag)
        self.assertEqual(result["validation"]["baseline_built_at"], manifest["built_at"])
        self.assertEqual(result["domain_diff"]["effective_removed"], 0)
        rules = previous / "blocked-domains.json"
        rules.write_bytes(b"{}")
        with self.assertRaisesRegex(build.BuildError, "Full domain"):
            self.build_fixture(previous=previous / "manifest.json", destination="bad")
        rules.write_bytes((first / rules.name).read_bytes())
        (previous / "manifest.json").write_bytes((first / "manifest.json").read_bytes() + b" ")
        with self.assertRaisesRegex(build.BuildError, "selected release"):
            self.build_fixture(previous=previous / "manifest.json", destination="bad")

    def test_real_configuration_schemas_and_rejection(self):
        self.assertEqual(validate_config.validate_all(ROOT), [])
        self.prepare_root()
        config_path = self.root / "config/manual-vpn.json"
        invalid = json.loads(config_path.read_text(encoding="utf-8"))
        invalid["rules"].append({"kind": "ip_cidr", "domain": "1.1.1.1/32", "reason": "not allowed"})
        config_path.write_text(json.dumps(invalid), encoding="utf-8")
        errors = validate_config.validate_all(self.root)
        self.assertTrue(any("manual-vpn.json" in error for error in errors))

    def test_shared_roots_require_a_direct_probe(self):
        check = validate_config.validate_shared_root_probes
        policy = {"shared_roots": {"cloudflare.com": "cdn", "pages.dev": "hosting"}}
        # A Direct probe for a subdomain covers the root.
        ok = {"expectations": {"ordinary-project.pages.dev": "Direct", "cloudflare.com": "Direct"}}
        self.assertEqual(check(policy, ok), [])
        # A VPN-routed or missing root is reported.
        missing = {"expectations": {"pages.dev": "Direct"}}
        errors = check(policy, missing)
        self.assertEqual(len(errors), 1)
        self.assertIn("cloudflare.com", errors[0])
        # The real repository configuration must satisfy the invariant.
        import json as _json

        real_policy = _json.loads((ROOT / "config/policy.json").read_text(encoding="utf-8"))
        real_probes = _json.loads((ROOT / "config/probes.json").read_text(encoding="utf-8"))
        self.assertEqual(check(real_policy, real_probes), [])

    def test_cache_is_pruned_by_age_and_size(self):
        cache = self.root / "cache/sources"
        old = cache / "old.data"
        old.write_bytes(b"12345")
        new = cache / "new.data"
        new.write_bytes(b"67890")
        now = 2_000_000_000
        os.utime(old, (now - 40 * 86400, now - 40 * 86400))
        os.utime(new, (now, now))
        result = build.prune_cache(cache, max_age_days=30, max_bytes=1024, now=now)
        self.assertEqual(result["removed_files"], 1)
        self.assertFalse(old.exists())
        os.utime(new, (now - 100, now - 100))
        result = build.prune_cache(cache, max_age_days=30, max_bytes=1, now=now)
        self.assertEqual(result["removed_files"], 1)
        self.assertFalse(new.exists())

    def test_public_package_api(self):
        package_root = str(ROOT)
        if package_root not in sys.path:
            sys.path.insert(0, package_root)
        import routing

        self.assertEqual(routing.normalize_domain("EXAMPLE.COM."), "example.com")
        self.assertTrue(issubclass(routing.BuildError, routing.RoutingError))
        self.assertTrue(issubclass(routing.PublishError, routing.RoutingError))
        self.assertTrue(issubclass(routing.ServiceNetworkError, routing.RoutingError))


if __name__ == "__main__":
    unittest.main()

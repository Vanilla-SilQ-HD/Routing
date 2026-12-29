import functools
import http.server
import json
import os
import re
import subprocess
import tempfile
import threading
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import patch
from urllib.parse import unquote, urlsplit

from routing.awg import DEFAULT_REPOSITORY, make_catalog, make_presets, release_base
from routing.datasets import DATASET_NAMES
from routing.decisions import Destination, RuleSet, decide
from routing.policy import EXCEPTIONS, PROFILE_TAGS
from routing.site import MAX_START_BYTES
from routing.util import file_sha256, write_json
from scripts.prepare_pages import CORE_FILES, prepare_pages

ROOT = Path(__file__).resolve().parents[1]


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.ids = []

    def handle_starttag(self, tag, attrs):
        info = dict(attrs)
        if "id" in info:
            self.ids.append(info["id"])
        for attr in ("href", "src"):
            if attr in info and not info[attr].startswith("data:"):
                self.links.append(info[attr])


class QuietServer(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


class PagesTests(unittest.TestCase):
    def setUp(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.build, self.site = tmp / "dist", tmp / "site"
        self.build.mkdir()
        (self.build / "report.html").write_text('<section id="probes"></section>Full technical report', encoding="utf-8")
        for name in CORE_FILES:
            write_json(self.build / name, {})
        for name in DATASET_NAMES:
            (self.build / (name + ".srs")).write_bytes(name.encode())
        manifest = {
            "built_at": "2026-12-29T12:00:00+00:00",
            "environment": {"repository": DEFAULT_REPOSITORY},
            "direct_exceptions": {"rules": [{"kind": "domain", "domain": "direct.example.com"}]},
            "registry_ip": {"prefixes": ["DO_NOT_INLINE_IP_REGISTRY"]},
        }
        write_json(self.build / "catalog.json", make_catalog(release_base(DEFAULT_REPOSITORY), manifest["built_at"]))
        write_json(self.build / "presets.user.json", make_presets(release_base(DEFAULT_REPOSITORY)))
        exact = ["chatgpt.com", "xn--e1afmkfd.xn--p1ai"]
        for stem in ("blocked-domains", "blocked-domains-smart", "blocked-domains-core"):
            suffix = ["example.com"] if stem != "blocked-domains-core" else []
            write_json(self.build / (stem + ".json"), {"version": 3, "rules": [{"domain": exact, "domain_suffix": suffix}]})
        manifest["output"] = {"files": {p.name: file_sha256(p) for p in self.build.glob("blocked-domains*.json")}}
        write_json(self.build / "manifest.json", manifest)
        sets = {tag: RuleSet(exact) for tag in PROFILE_TAGS.values()}
        sets[EXCEPTIONS] = RuleSet()
        probes = [{"domain": "chatgpt.com", "profiles": {p: decide(Destination("chatgpt.com"), sets, profile=p).trace() for p in PROFILE_TAGS}}]
        write_json(self.build / "probes.json", probes)

    def test_setup_budget_and_mirrors(self):
        prepare_pages(self.build, self.site)
        total = sum((self.site / name).stat().st_size for name in ("index.html", "start.css", "start.js"))
        self.assertLessEqual(total, MAX_START_BYTES)
        page = (self.site / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("DO_NOT_INLINE_IP_REGISTRY", page)
        self.assertNotIn("Full technical report", page)
        self.assertNotIn("{{", page)
        for name in (*CORE_FILES, "report.html", *(n + ".srs" for n in DATASET_NAMES)):
            self.assertEqual((self.site / name).read_bytes(), (self.build / name).read_bytes())
        for part in ("domains", "domains/compact", "domains/smart"):
            self.assertTrue((self.site / part / "index.json").is_file())
            self.assertTrue((self.site / part / "x.json").is_file())
        self.assertTrue(json.loads((self.site / "monitoring.json").read_bytes())["unavailable"])
        with patch("routing.site.MAX_START_BYTES", 10), self.assertRaisesRegex(ValueError, "100 KiB"):
            prepare_pages(self.build, self.site)

    def test_lookup_rejects_a_profile_from_another_build(self):
        source = self.build / "blocked-domains-smart.json"
        source.write_bytes(source.read_bytes().replace(b"example.com", b"expired.com"))
        with self.assertRaisesRegex(ValueError, "blocked-domains-smart.json"):
            prepare_pages(self.build, self.site)

    def test_existing_monitoring_is_published_and_a_missing_binary_is_an_error(self):
        for name in ("monitoring.json", "monitoring.html", "stale-candidates.json"):
            (self.build / name).write_bytes(b"existing")
        prepare_pages(self.build, self.site)
        for name in ("monitoring.json", "monitoring.html", "stale-candidates.json"):
            self.assertEqual((self.site / name).read_bytes(), b"existing")
        (self.build / "blocked-services-udp.srs").unlink()
        with self.assertRaisesRegex(FileNotFoundError, "blocked-services-udp.srs"):
            prepare_pages(self.build, self.site)

    def test_setup_links_and_public_markdown_targets(self):
        prepare_pages(self.build, self.site)
        parser = Links()
        parser.feed((self.site / "index.html").read_text(encoding="utf-8"))
        self.assertEqual(len(parser.ids), len(set(parser.ids)))
        links = [(self.site, href) for href in parser.links]
        for doc in ("README.md", "README.en.md", "docs/USER_GUIDE.md"):
            path = ROOT / doc
            links.extend((path.parent, href) for href in re.findall(r"\]\(([^)]+)\)", path.read_text(encoding="utf-8")))
        for directory, href in links:
            with self.subTest(href=href):
                url = urlsplit(unquote(href))
                if url.hostname == "vanilla-silq-hd.github.io":
                    target = self.site / url.path.removeprefix("/Routing/")
                elif url.hostname == "github.com" and "/blob/main/" in url.path:
                    target = ROOT / url.path.split("/blob/main/", 1)[1]
                elif url.hostname == "github.com" and "/releases/latest/download/" in url.path:
                    target = self.site / url.path.split("/")[-1]
                elif url.hostname:
                    self.assertEqual(url.scheme, "https")
                    continue
                else:
                    target = directory / url.path
                if target.is_dir():
                    target /= "index.html"
                self.assertTrue(target.is_file(), str(target))
                if url.fragment:
                    body = target.read_text(encoding="utf-8")
                    if target.suffix == ".md":
                        headings = re.findall(r"^#+ (.+)$", body, re.MULTILINE)
                        self.assertIn(url.fragment, [h.lower().replace(" ", "-") for h in headings])
                    else:
                        self.assertIn('id="' + url.fragment + '"', body)

    @unittest.skipUnless(os.environ.get("ROUTING_BROWSER_TESTS") == "1", "opt-in Chromium check")
    def test_browser(self):
        from routing.monitor_report import html_report

        snapshot = {
            "release": "v2026.12.29-123-1",
            "observed_at": "2026-12-29T04:05:06+00:00",
            "sha256": "a" * 64,
            "metrics": {label: {"count": 2, "delta": 1} for label in ("compact", "smart", "full", "manual", "registry")},
        }
        data = {"history": [], "lite": {"status": "verified", "snapshot": snapshot}}
        (self.build / "monitoring.html").write_text(html_report(data), encoding="utf-8")
        (self.build / "monitoring.json").write_text(json.dumps(data), encoding="utf-8")
        prepare_pages(self.build, self.site)
        handler = functools.partial(QuietServer, directory=str(self.site))
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                url = f"http://127.0.0.1:{server.server_port}/"
                subprocess.run(["node", str(ROOT / "tests/browser/setup.cjs"), url], check=True, timeout=90)
            finally:
                server.shutdown()
                thread.join(5)

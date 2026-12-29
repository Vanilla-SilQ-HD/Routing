import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from routing.recipe import recipe_hashes
from routing.util import file_sha256


class RecipeTests(unittest.TestCase):
    def test_existing_cli_paths_work_outside_the_checkout_in_isolated_mode(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as folder:
            for name in ("build", "explain", "gen_routes", "publish_release", "monitor", "restore_release", "check_mirrors"):
                with self.subTest(script=name):
                    run = subprocess.run(
                        [sys.executable, "-I", str(root / "scripts" / (name + ".py")), "--help"], cwd=folder, text=True, capture_output=True, timeout=30
                    )
                    self.assertEqual(run.returncode, 0, run.stderr)
                    self.assertIn("usage: ", run.stdout)

    def test_legacy_imports_reference_the_library_implementations(self):
        from routing import BuildError, builder, compiler, inputs, report
        from scripts import build
        from scripts import report as legacy_report

        self.assertIs(build.BuildError, BuildError)
        self.assertIs(build.build, builder.build)
        self.assertIs(build.compile_and_verify, compiler.compile_and_verify)
        self.assertIs(build.fetch_source, inputs.fetch_source)
        self.assertIs(legacy_report.make_report, report.make_report)

    def test_importing_public_api_never_imports_a_cli_or_overwrites_top_level_modules(self):
        root = Path(__file__).resolve().parents[1]
        code = """
import sys, types
sys.path.insert(0,sys.argv[1])
names = ('build','monitor','errors','publish_release','service_networks','logging_utils','report')
sentinels = {name:types.ModuleType(name) for name in names}
sys.modules.update(sentinels)
import routing
assert all(getattr(routing, key) for key in routing.__all__)
assert all(sys.modules[key] is module for key, module in sentinels.items())
assert not any(key.startswith('scripts.') for key in sys.modules)
"""
        subprocess.run([sys.executable, "-I", "-c", code, str(root)], check=True, timeout=30)

    def test_artifact_inputs_include_nested_modules_schemas_and_report_assets(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            inputs = [
                "routing/compiler.py",
                "routing/steps/compile.py",
                "scripts/ci/publish.py",
                "schemas/output/presets_schema.json",
                "schemas/probes_schema.json",
                "config/probes.json",
                "routing/web/report.html",
                "routing/web/report.js",
                "routing/web/lookup.js",
                "routing/web/report.css",
                "requirements.txt",
                "requirements-dev.txt",
                "pyproject.toml",
                ".github/workflows/build.yml",
            ]
            ignored = ["config/example-config/example.json", "routing/web/start.css", "routing/__pycache__/stale.pyc", "tests/test_data.py", "docs/user.md"]
            for name in inputs + ignored:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(name.encode())
            original = recipe_hashes(root)
            self.assertEqual(original, {name: file_sha256(root / name) for name in inputs})
            for name in inputs + ignored:
                with self.subTest(path=name):
                    path = root / name
                    path.write_bytes(b"edited")
                    current = recipe_hashes(root)
                    self.assertEqual({key for key in original if original[key] != current[key]}, {name} if name in inputs else set())
                    path.write_bytes(name.encode())
            (root / "routing/steps/compile.py").unlink()
            self.assertNotEqual(recipe_hashes(root), original)

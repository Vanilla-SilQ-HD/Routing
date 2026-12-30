import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import install_tools
import measure_memory
import publish_release
import validate_awg_outputs


class FakeResponse:
    def __init__(self, data, url="https://github.com/compiler.tar.gz"):
        self.data = data
        self.url = url

    def read(self, _limit):
        return self.data

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class FakeOpener:
    def __init__(self, data):
        self.data = data

    def open(self, _request, timeout):
        return FakeResponse(self.data)


class ToolTests(unittest.TestCase):
    def make_archive(self, executable=b"compiler"):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w:gz") as archive:
            info = tarfile.TarInfo("sing-box")
            info.size = len(executable)
            archive.addfile(info, io.BytesIO(executable))
        return stream.getvalue()

    def test_compiler_is_installed_only_after_hash_verification(self):
        data = self.make_archive()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "config").mkdir()
            lock = {
                "sing_box_version": "1.14.4",
                "assets": {"linux-amd64": {"url": "https://github.com/compiler.tar.gz", "sha256": hashlib.sha256(data).hexdigest(), "member": "sing-box"}},
            }
            (root / "config/tools-lock.json").write_text(json.dumps(lock), encoding="utf-8")
            with (
                patch.object(install_tools, "ROOT", root),
                patch("install_tools.platform.system", return_value="linux"),
                patch("install_tools.platform.machine", return_value="x86_64"),
                patch("install_tools.urllib.request.build_opener", return_value=FakeOpener(data)),
            ):
                install_tools.main()
            self.assertEqual((root / ".tools/sing-box").read_bytes(), b"compiler")
            with (
                patch.object(install_tools, "ROOT", root),
                patch("install_tools.platform.system", return_value="linux"),
                patch("install_tools.platform.machine", return_value="x86_64"),
                patch("install_tools.urllib.request.build_opener", return_value=FakeOpener(data + b"corrupt")),
                self.assertRaises(SystemExit),
            ):
                install_tools.main()

    def test_linux_rss_is_read_from_proc(self):
        process = type("Process", (), {"pid": 123})()
        for high_water, expected in (("", 456), ("VmHWM: 789 kB\n", 789), ("VmHWM: 123 kB\n", 456)):
            status = f"Name:\tsing-box\n{high_water}VmRSS:\t  456 kB\n"
            with self.subTest(high_water=high_water), patch("measure_memory.os.name", "posix"), patch("measure_memory.Path.read_text", return_value=status):
                self.assertEqual(measure_memory.rss_bytes(process), expected * 1024)

    def test_profile_summary_compares_each_domain_set_to_an_empty_process(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            executable = root / "sing-box"
            executable.touch()
            peaks = {None: 87, "blocked-domains.srs": 128, "blocked-domains-core.srs": 89, "blocked-domains-smart.srs": 86.5}
            for name in peaks:
                if name:
                    (root / name).touch()
            summary = root / "summary.md"
            summary.write_text("Earlier step\n", encoding="utf-8")

            def sample(binary, rulesets, seconds):
                self.assertEqual((binary, seconds), (executable.resolve(), 6))
                (path,) = rulesets or [None]
                return {"startup_ms": 25, "max_rss_bytes": int(peaks[path.name if path else None] * 1024**2)}

            with (
                patch.object(sys, "argv", ["measure_memory.py", "--sing-box", str(executable), "--profiles", str(root), "--seconds", "6"]),
                patch.dict(os.environ, GITHUB_STEP_SUMMARY=str(summary)),
                patch.object(measure_memory, "measure", side_effect=sample) as measure,
                patch("sys.stdout", new_callable=io.StringIO) as stdout,
            ):
                measure_memory.main()
            self.assertEqual(measure.call_count, 4)
            self.assertEqual(measure.call_args_list[0].args[1], [])
            report = summary.read_text(encoding="utf-8")
            self.assertTrue(report.startswith("Earlier step\n"))
            self.assertIn("| No rules | 87.0 MiB | — | 25 ms |", report)
            self.assertIn("| full | 128.0 MiB | +41.0 MiB | 25 ms |", report)
            self.assertIn("| compact | 89.0 MiB | +2.0 MiB | 25 ms |", report)
            self.assertIn("| smart | 86.5 MiB | -0.5 MiB | 25 ms |", report)
            self.assertIn("::warning::Compact RSS 89.0 MiB exceeds the 64 MiB advisory limit (87.0 MiB without rules)", stdout.getvalue())

    def test_unconfirmed_startup_does_not_produce_a_misleading_difference(self):
        for failed in (None, "blocked-domains-core.srs"):
            with self.subTest(failed=failed):
                def sample(binary, rulesets, seconds):
                    name = rulesets[0].name if rulesets else None
                    return {"startup_ms": None if name == failed else 0, "max_rss_bytes": 64 * 1024**2}

                with (
                    patch.object(Path, "is_file", return_value=True),
                    patch.object(measure_memory, "measure", side_effect=sample),
                    patch("sys.stdout", new_callable=io.StringIO) as stdout,
                ):
                    report = measure_memory.profile_summary(Path("sing-box"), Path("dist"), 6)
                self.assertIn("startup not observed", stdout.getvalue())
                self.assertNotIn("exceeds", stdout.getvalue())
                self.assertIn("| compact | 64.0 MiB | n/a |", report)
                self.assertEqual(report.count("+0.0 MiB"), 0 if failed is None else 2)

    def test_measurement_distinguishes_startup_from_a_running_process(self):
        for line, started in ((b"sing-box started (0.01s)", True), (b"loading rules", False)):
            with self.subTest(line=line), tempfile.TemporaryDirectory() as folder:
                rule = Path(folder) / "fixture.srs"
                rule.write_bytes(b"fixture")

                def process(*args, **kwargs):
                    kwargs["stdout"].write(line)
                    kwargs["stdout"].flush()
                    return child

                with patch.object(measure_memory.subprocess, "Popen") as popen, patch.object(measure_memory, "rss_bytes", return_value=4096):
                    child = popen.return_value
                    child.poll.return_value = None
                    popen.side_effect = process
                    with patch.object(measure_memory.time, "monotonic", side_effect=[0, 0.1, 0.2, 1, 1, 1]), patch.object(measure_memory.time, "sleep"):
                        result = measure_memory.measure(Path("sing-box"), [rule], 0.15)
                    self.assertEqual(result["max_rss_bytes"], 4096)
                    self.assertEqual(result["startup_ms"], 200 if started else None)
                    child.terminate.assert_called_once()

    def test_awg_output_validation_rejects_bad_presets(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "catalog.json").write_text(
                json.dumps({"sources": [{"id": "routing", "url": "https://example.com/{}", "names": sorted(validate_awg_outputs.EXPECTED_DATASETS)}]}),
                encoding="utf-8",
            )
            (root / "presets.user.json").write_text(json.dumps({"presets": []}), encoding="utf-8")
            with self.assertRaises(validate_awg_outputs.AWGOutputError):
                validate_awg_outputs.validate_outputs(root)

    def test_previous_release_tag_is_recorded_in_metadata(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            candidate = root / "candidate"
            candidate.mkdir()
            for name in publish_release.BUILD_FILES:
                (candidate / name).write_bytes(b"fixture")
            manifest = {
                "built_at": "2026-11-13T00:00:00+00:00",
                "configuration_sha256": {},
                "environment": {"github_commit": "a" * 40},
                "output": {"files": {name + ".srs": "0" * 64 for name in publish_release.DATASETS}},
            }
            metadata = publish_release.prepare_assets(candidate, root / "release", manifest, "owner/Routing", "1", "1", previous_release_tag="rules-old")
            self.assertEqual(metadata["previous_release_tag"], "rules-old")
            saved = json.loads((root / "release/release.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["previous_release_tag"], "rules-old")


if __name__ == "__main__":
    unittest.main()

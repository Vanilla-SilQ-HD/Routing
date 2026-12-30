"""Measure sing-box startup time and RSS while loading local rule sets, without inbounds."""

from __future__ import annotations

import argparse
import ctypes
import json
import logging
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

if str(Path(__file__).resolve().parents[1]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from routing.datasets import PRESET_FILES
from routing.policy import PROFILE_TAGS

try:
    from .logging_utils import configure_logging
except ImportError:
    from logging_utils import configure_logging  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parents[1]
MIB = 1024 * 1024
logger = logging.getLogger(__name__)


def rss_bytes(process: Any) -> int:
    """Include peaks between samples when the OS exposes a high-water mark."""
    if os.name == "nt":

        class ProcessMemoryCounters(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_ulong),
                ("PageFaultCount", ctypes.c_ulong),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        windll = getattr(ctypes, "windll", None)
        if windll is None:
            raise OSError("Windows windll is unavailable")
        if not windll.psapi.GetProcessMemoryInfo(ctypes.c_void_p(process._handle), ctypes.byref(counters), counters.cb):
            raise OSError("GetProcessMemoryInfo failed")
        return int(max(counters.WorkingSetSize, counters.PeakWorkingSetSize))
    status = Path(f"/proc/{process.pid}/status").read_text(encoding="utf-8")
    readings = [int(line.split()[1]) for line in status.splitlines() if line.startswith(("VmRSS:", "VmHWM:"))]
    if not readings:
        raise OSError("Process RSS is unavailable")
    return max(readings) * 1024


def measure(executable: Path, rulesets: list[Path], seconds: float) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="routing-memory-") as temporary:
        config = Path(temporary) / "config.json"
        config.write_text(
            json.dumps(
                {
                    "log": {"level": "info"},
                    "outbounds": [{"type": "direct", "tag": "direct"}],
                    "route": {
                        "rule_set": [
                            {"type": "local", "tag": f"set-{index}", "format": "binary", "path": str(path.resolve())} for index, path in enumerate(rulesets)
                        ],
                        "rules": [{"rule_set": [f"set-{index}"], "action": "route", "outbound": "direct"} for index in range(len(rulesets))],
                        "final": "direct",
                    },
                }
            ),
            encoding="utf-8",
        )
        log = Path(temporary) / "sing-box.log"
        peak = 0
        startup_ms: int | None = None
        started = time.monotonic()
        with log.open("wb") as stream:
            process = subprocess.Popen([str(executable), "run", "--config", str(config)], stdout=stream, stderr=subprocess.STDOUT)
        try:
            while time.monotonic() - started < seconds:
                if process.poll() is not None:
                    raise RuntimeError("sing-box exited: " + log.read_text(encoding="utf-8", errors="replace"))
                peak = max(peak, rss_bytes(process))
                if startup_ms is None and b"sing-box started" in log.read_bytes():
                    startup_ms = round((time.monotonic() - started) * 1000)
                time.sleep(0.01 if startup_ms is None else 0.1)
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
        return {
            "startup_ms": startup_ms,
            "max_rss_bytes": peak,
            "seconds": round(time.monotonic() - started, 2),
            "rule_sets": [{"path": str(path.resolve()), "bytes": path.stat().st_size} for path in rulesets],
        }


def profile_summary(executable: Path, directory: Path, seconds: float) -> str:
    """Compare independent process peaks using the same binary and measurement window."""
    lines = [
        "## sing-box, local domain rule sets",
        "| Profile | Peak RSS | Change vs no rules | Startup |",
        "| --- | ---: | ---: | ---: |",
    ]
    baseline: int | None = None
    profiles: dict[str, list[Path]] = {"No rules": []}
    for name, tag in PROFILE_TAGS.items():
        path = directory / PRESET_FILES[tag]
        if not path.is_file():
            raise FileNotFoundError(f"Missing domain rule set: {path}")
        profiles[name] = [path]
    for name, rulesets in profiles.items():
        result = measure(executable, rulesets, seconds)
        print(name, json.dumps(result))
        peak = result["max_rss_bytes"]
        startup = result["startup_ms"]
        change = "n/a"
        if startup is None:
            print(f"::warning::{name} startup not observed within {seconds:g} seconds")
        elif not rulesets:
            baseline = peak
            change = "—"
        elif baseline is not None:
            change = f"{(peak - baseline) / MIB:+.1f} MiB"
        if name == "compact" and peak > 64 * MIB:
            context = f" ({baseline / MIB:.1f} MiB without rules)" if baseline is not None else ""
            print(f"::warning::Compact RSS {peak / MIB:.1f} MiB exceeds the 64 MiB advisory limit{context}")
        label = f"{startup} ms" if startup is not None else "n/a"
        lines.append(f"| {name} | {peak / MIB:.1f} MiB | {change} | {label} |")
    lines.extend(["", "Each row uses a separate process. Differences include run-to-run variation."])
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ruleset", nargs="*", type=Path)
    parser.add_argument("--profiles", type=Path, metavar="DIR", help="Compare the domain profiles in DIR with a run without rules")
    parser.add_argument("--sing-box", type=Path)
    parser.add_argument("--seconds", type=float, default=5)
    args = parser.parse_args()
    configure_logging()
    executable = args.sing_box or ROOT / ".tools" / ("sing-box.exe" if os.name == "nt" else "sing-box")
    if bool(args.ruleset) == bool(args.profiles):
        parser.error("provide either one or more rulesets or --profiles DIR")
    if not executable.is_file() or any(not path.is_file() for path in args.ruleset) or args.seconds <= 0:
        parser.error("sing-box and every ruleset must exist; seconds must be positive")
    try:
        if args.profiles:
            summary = profile_summary(executable.resolve(), args.profiles, args.seconds)
            print(summary, end="")
            if output := os.environ.get("GITHUB_STEP_SUMMARY"):
                with Path(output).open("a", encoding="utf-8") as stream:
                    stream.write(summary)
        else:
            logger.info(json.dumps(measure(executable.resolve(), args.ruleset, args.seconds), ensure_ascii=False))
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"MEMORY MEASUREMENT FAILED: {exc}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()

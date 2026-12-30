"""Small external availability probe. Never changes routing rules."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import logging
import os
import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Collection
from pathlib import Path
from typing import Any

if str(Path(__file__).resolve().parents[1]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from routing.awg import DEFAULT_REPOSITORY
from routing.errors import RoutingError
from routing.github import GitHub
from routing.monitor_report import html_report as html_report
from routing.monitoring import classify_result as classify_result
from routing.monitoring import previous_report, retained_lite, usable_history
from routing.net import CredentialSafeRedirect
from routing.release import is_project_tag
from routing.util import utc_now
from scripts.logging_utils import configure_logging

USER_AGENT = "Routing-Monitor/1 (public availability checks)"
logger = logging.getLogger(__name__)


def request_json(url: str, *, payload: dict[str, Any] | None = None, timeout: float = 30) -> Any:
    if urllib.parse.urlsplit(url).scheme != "https":
        raise ValueError("Monitoring API URL must use HTTPS")
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
        "Content-Type": "application/json" if data else "application/x-www-form-urlencoded",
    }
    # Optional token raises the Globalping rate limit when provided via secrets.
    token = os.environ.get("GLOBALPING_TOKEN")
    request = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    endpoint = urllib.parse.urlsplit(url)
    if token and endpoint.netloc == "api.globalping.io" and (endpoint.path == "/v1/measurements" or endpoint.path.startswith("/v1/measurements/")):
        request.add_unredirected_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.build_opener(CredentialSafeRedirect()).open(request, timeout=timeout) as response:
            raw = response.read(4 * 1024 * 1024 + 1)
        if len(raw) > 4 * 1024 * 1024:
            raise ValueError("Oversized monitoring response")
        return json.loads(raw)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise
        exc.close()
        raise RuntimeError(f"Monitoring HTTP {exc.code}") from exc


def create_measurement(config: dict[str, Any], target: str) -> Any:
    provider = config["provider"]
    return request_json(
        provider["url"],
        payload={
            "limit": provider["probes_per_target"],
            "locations": [{"country": provider["country"]}],
            "target": target,
            "type": "http",
            "measurementOptions": {
                "request": {"method": "HEAD", "path": "/", "headers": {}},
                "protocol": "HTTPS",
                "ipVersion": 4,
            },
        },
    )


def wait_for_measurement(config: dict[str, Any], measurement_id: str) -> Any:
    started = time.monotonic()
    url = config["provider"]["url"] + "/" + measurement_id
    while time.monotonic() - started < config["provider"]["timeout_seconds"]:
        measurement = request_json(url)
        if measurement.get("status") in {"finished", "failed", "aborted"}:
            return measurement
        time.sleep(2)
    raise TimeoutError(f"Globalping measurement timed out: {measurement_id}")


def load_previous(url: str) -> dict[str, Any]:
    """Load prior monitoring history.

    A 404 simply means the first run (empty history is fine). Any other failure
    (network error, 5xx, invalid JSON) must not silently wipe the stored history:
    we mark it as unrestored so the caller can avoid overwriting good data.
    """
    try:
        data = request_json(url)
        if not usable_history(data):
            raise ValueError("Invalid monitoring history")
        return data
    except urllib.error.HTTPError as exc:
        exc.close()
        if exc.code == 404:
            return {"history": [], "history_restored": True}
        logger.warning("Could not load previous monitoring history (HTTP %s); keeping it unrestored", exc.code)
        return {"history": [], "history_restored": False}
    except (RoutingError, OSError, ValueError, RuntimeError, urllib.error.URLError) as exc:
        logger.warning("Could not load previous monitoring history (%s); keeping it unrestored", exc)
        return {"history": [], "history_restored": False}


def load_compact_domains(url: str) -> list[str]:
    """Load the published Compact domain list for sample rotation. Best-effort:
    any failure simply disables rotation for this run."""
    try:
        if urllib.parse.urlsplit(url).scheme != "https":
            raise ValueError("Compact source URL must use HTTPS")
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.build_opener().open(request, timeout=30) as response:
            text = response.read(64 * 1024 * 1024).decode("utf-8", errors="replace")
    except (OSError, ValueError, urllib.error.URLError) as exc:
        logger.warning("Could not load Compact domains for rotation: %s", exc)
        return []
    return compact_domains(text)


def compact_domains(text: str) -> list[str]:
    domains = []
    for line in text.splitlines():
        line = line.strip()
        for prefix in ("full:", "domain:"):
            if line.startswith(prefix):
                domains.append(line[len(prefix) :])
                break
    return domains


def select_rotation_targets(domains: Collection[str], sample_size: int, seed: str) -> list[str]:
    """Deterministically pick a daily-rotating sample so different runs probe
    different Compact domains without any randomness in the published artifact."""
    if not domains:
        return []
    ordered = sorted(domains)
    digest = hashlib.sha256(seed.encode("utf-8")).digest()
    rng = random.Random(int.from_bytes(digest, "big"))
    return sorted(rng.sample(ordered, min(sample_size, len(ordered))))


def update_stale_candidates(previous: dict[str, Any], results: list[dict[str, Any]], threshold: int) -> list[dict[str, Any]]:
    """Track domains that answer works_direct from RU probes for several runs in a
    row. These are only *candidates* for review: routes are never changed here."""
    successful = {item["target"] for item in results}
    for item in results:
        if item.get("expected") == "Direct" or item.get("status") != "works_direct":
            successful.discard(item["target"])
    old = previous.get("stale_streaks", {})
    streaks = {target: old.get(target, 0) + 1 for target in sorted(successful)}
    candidates = [{"domain": target, "consecutive_works_direct": count} for target, count in streaks.items() if count >= threshold]
    previous["stale_streaks"] = streaks
    return candidates


def summarize_results(target: str, results: list[dict[str, Any]]) -> dict[str, Any]:
    observations = []
    for result in results:
        nested = result.get("result", {})
        probe = result.get("probe", {})
        observations.append(
            {
                "status": classify_result(result),
                "http_status": result.get("statusCode", nested.get("statusCode")),
                "error": result.get("error", nested.get("error")),
                "asn": probe.get("asn"),
                "network": probe.get("network"),
            }
        )
    statuses = [item["status"] for item in observations]
    errors = [str(item["error"])[:300] for item in observations if item["error"]]
    if len(set(statuses)) > 1:
        errors.insert(0, "inconsistent probe results")
    return {
        "target": target,
        "status": statuses[0] if len(set(statuses)) == 1 else "unknown",
        "http_status": next((item["http_status"] for item in observations if item["http_status"] is not None), None),
        "error": "; ".join(dict.fromkeys(errors)) or None,
        "probe_statuses": statuses,
        "observations": observations,
        "networks": sorted({str(item["network"]) for item in observations if item.get("network")}),
        "asns": sorted({item["asn"] for item in observations if item.get("asn") is not None}),
    }


def run_probe(config: dict[str, Any], target: str) -> dict[str, Any]:
    try:
        created = create_measurement(config, target)
        measurement = wait_for_measurement(config, created["id"])
        results = measurement.get("results", [])
        if not results:
            return {"target": target, "status": "unknown", "http_status": None, "error": "empty result", "probe_statuses": [], "observations": []}
        return summarize_results(target, results)
    except (RoutingError, OSError, ValueError, KeyError, RuntimeError, TimeoutError, urllib.error.URLError) as exc:
        return {"target": target, "status": "unknown", "http_status": None, "error": str(exc)[:300], "probe_statuses": [], "observations": []}


def history_source(pages_url: str | None, *, check_daily: bool = False) -> dict[str, Any]:
    token = os.environ.get("GITHUB_TOKEN")
    repository = os.environ.get("GITHUB_REPOSITORY")
    artifact_failed = False
    if repository and token:
        try:
            report = previous_report(GitHub(repository, token))
            if report is not None:
                return report
        except (RoutingError, OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as exc:
            if check_daily:
                # Pages can still show yesterday's measurements until the next deployment.
                raise RoutingError("Cannot check Actions for today's measurements. Retry later.") from exc
            artifact_failed = True
            logger.warning("Cannot restore the monitoring artifact (%s). Trying Pages.", type(exc).__name__)
    if not pages_url:
        owner, project = (repository or DEFAULT_REPOSITORY).split("/", 1)
        pages_url = f"https://{owner.lower()}.github.io/{project}/monitoring.json"
    report = load_previous(pages_url)
    if artifact_failed and not report["history"] and not report.get("lite"):
        # A missing Pages file proves nothing when Actions could not be queried.
        report["history_restored"] = False
    return report


def daily_check_due() -> bool:
    """Only real Globalping observations count. Rendering Pages or checking Lite does not."""
    now = dt.datetime.fromisoformat(utc_now())
    if now.time() < dt.time(3, 17):
        print("Before the daily monitoring window (03:17 UTC).")
        return False
    previous = history_source(None, check_daily=True)
    if not usable_history(previous):
        raise RoutingError("Cannot check previous measurements safely. Retry when monitoring history is available.")
    for measurement in reversed(previous["history"]):
        measured = dt.datetime.fromisoformat(measurement["generated_at"])
        if measured.tzinfo is None or measured > now or measured.astimezone(dt.UTC).date() != now.date():
            continue
        if any(result.get("observations") for result in measurement["results"]):
            print(f"Globalping already measured at {measured.isoformat()}. Skipping duplicate probes.")
            return False
    print("No Globalping observations today. Starting monitoring.")
    return True


def lite_observation(args: argparse.Namespace, previous: dict[str, Any], checked_at: str) -> dict[str, Any] | None:
    policy = json.loads((Path(__file__).resolve().parents[1] / "config/policy.json").read_bytes())["validation"]
    now = dt.datetime.fromisoformat(checked_at)
    observation = previous.get("lite")
    snapshot = retained_lite(observation, now, policy["max_previous_age_days"])
    if args.build_dir and not args.offline:
        from routing.lite import observe

        if not is_project_tag(args.release_tag):
            raise ValueError("A verified release tag is required with --build-dir")
        observation = observe(args.build_dir, args.release_tag, args.sing_box.resolve(), snapshot, checked_at)
        if observation["status"] != "verified":
            print(f"::warning::Lite verification failed ({observation['error']}). Status: {observation['status']}")
        return observation
    if not isinstance(observation, dict):
        return None
    status = observation.get("status", "unavailable")
    if not snapshot:
        status = "unavailable"
    elif now - dt.datetime.fromisoformat(snapshot["observed_at"]) > dt.timedelta(hours=policy["max_service_stale_hours"]):
        status = "stale"
    return {**observation, "snapshot": snapshot, "status": status}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--debug", action="store_true")
    parser.add_argument("--config", default=str(Path(__file__).resolve().parents[1] / "config/monitoring.json"))
    parser.add_argument("--pages-url", help="Fallback monitoring JSON URL (defaults to this repository's Pages)")
    parser.add_argument("--output", required=True)
    parser.add_argument("--html", required=True)
    parser.add_argument("--offline", action="store_true", help="Render previous observations without starting measurements")
    parser.add_argument("--build-dir", type=Path, help="Verified, restored release for Lite and the rotating Compact sample")
    parser.add_argument("--release-tag", default="")
    parser.add_argument("--sing-box", type=Path, default=Path(".tools") / ("sing-box.exe" if os.name == "nt" else "sing-box"))
    args = parser.parse_args()
    configure_logging(args.debug)
    config = json.loads(Path(args.config).read_text(encoding="utf-8"))
    previous = history_source(args.pages_url)
    if not usable_history(previous):
        raise RoutingError("Cannot restore monitoring history. Retry without replacing the previous report.")
    checked_at = utc_now()
    history = previous["history"][-30:]
    # Keep historical classifications without republishing HTTP headers or cookies.
    for measurement in history:
        for result in measurement["results"]:
            result.pop("raw_output", None)
            for item in result.get("observations", []):
                item.pop("raw_output", None)
    lite = lite_observation(args, previous, checked_at)
    stale_candidates: list[dict[str, Any]] = previous.get("stale_candidates", [])
    if not args.offline and os.environ.get("RUN_MONITOR", "true").lower() == "true":
        # Fixed VPN targets, control Direct targets, plus a daily-rotating Compact sample.
        direct_targets = list(config.get("direct_targets", []))
        targets = [target for target in config["targets"] if target not in direct_targets]
        rotation = config.get("rotation")
        rotated: list[str] = []
        if rotation:
            if args.build_dir:
                domains = compact_domains((args.build_dir / "blocked-domains-core.txt").read_text(encoding="utf-8"))
            else:
                domains = load_compact_domains(rotation["source_url"])
            available = set(domains).difference(targets, direct_targets)
            rotated = select_rotation_targets(available, rotation["sample_size"], dt.datetime.now(dt.UTC).date().isoformat())
        results = [run_probe(config, target) for target in targets + rotated]
        direct_results = [dict(run_probe(config, target), expected="Direct") for target in direct_targets]
        results.extend(direct_results)
        if rotation:
            stale_candidates = update_stale_candidates(previous, results, rotation["stale_threshold"])
        history.append({"generated_at": utc_now(), "results": results, "rotated_sample": rotated})
    data = {
        "schema_version": 1,
        "generated_at": (previous.get("generated_at") or checked_at) if args.offline else checked_at,
        "run_id": previous.get("run_id") if args.offline else os.environ.get("GITHUB_RUN_ID"),
        "github_commit": previous.get("github_commit") if args.offline else os.environ.get("GITHUB_SHA"),
        "lite": lite,
        "provider": config["provider"]["name"],
        "vpn_measurement": "not_performed",
        "automatic_route_changes": False,
        "history_restored": True,
        "stale_candidates": stale_candidates,
        "stale_streaks": previous.get("stale_streaks", {}),
        "history": history[-30:],
    }
    page = html_report(data)
    Path(args.html).write_text(page, encoding="utf-8")
    Path(args.output).write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    stale_path = Path(args.output).with_name("stale-candidates.json")
    stale_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "generated_at": data["generated_at"],
                "note": "Домены, которые несколько запусков подряд отвечают works_direct из RU. "
                "Кандидаты на ручной пересмотр. Маршруты автоматически не меняются.",
                "candidates": stale_candidates,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    logger.info("Measurements in history: %d. Lite verification: %s", len(data["history"]), (lite or {}).get("status", "unavailable"))


if __name__ == "__main__":
    try:
        main()
    except RoutingError as exc:
        logger.error("%s", exc)
        raise SystemExit(1)

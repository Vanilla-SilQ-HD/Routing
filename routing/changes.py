"""Compare a candidate with its baseline and preserve evidence for the next build."""

from __future__ import annotations

import collections
import datetime as dt
import hashlib
import json
from itertools import pairwise
from pathlib import Path
from typing import Any

from .domains import parents, uncovered_domains
from .errors import BuildError
from .pipeline import ParsedSource
from .util import file_sha256, read_json, utc_now


def read_previous(path: Path, rules: Path) -> dict[str, Any]:
    """Keep local --previous builds compatible and bind CI to the downloaded release."""
    payload = path.read_bytes()
    previous: dict[str, Any] = json.loads(payload)
    if not rules.is_file() or file_sha256(rules) != previous.get("output", {}).get("files", {}).get("blocked-domains.json"):
        raise BuildError("Previous Full domain rules are missing or do not match the previous manifest")
    previous.pop("_stable", None)
    info_path = path.with_name("baseline.json")
    if info_path.is_file():
        info = read_json(info_path)
        if hashlib.sha256(payload).hexdigest() != info["release"]["manifest_sha256"]:
            raise BuildError("Previous manifest does not match the selected release")
        previous["_stable"] = info
    return previous


def validate_previous(
    previous: dict[str, Any] | None,
    stats: list[dict[str, Any]],
    count: int,
    policy: dict[str, Any],
    now: dt.datetime | None = None,
    allow_large_change: bool = False,
    allow_source_drop: bool = False,
    exact: dict[str, int] | None = None,
    suffix: dict[str, int] | None = None,
    cache: Path | None = None,
) -> dict[str, Any]:
    if previous is None:
        if allow_source_drop:
            raise BuildError("--allow-source-drop requires a previous manifest and verified domain snapshots")
        return {"baseline": "first-build", "warnings": ["First build has no previous published version to compare."]}
    if previous.get("schema_version") != 1:
        raise BuildError("Unsupported previous manifest version")
    v = policy["validation"]
    current_time = now or dt.datetime.now(dt.UTC)
    stable = previous.get("_stable", {})
    verification = stable.get("verification") or {}
    checked_at = verification.get("checked_at", previous["built_at"])
    age = (current_time - dt.datetime.fromisoformat(checked_at)).total_seconds() / 86400
    if age < -0.1 or age > v["max_previous_age_days"]:
        raise BuildError("Previous baseline is stale or from the future; review before resuming publication")
    previous_sources = {s["id"]: s for s in previous["sources"]}
    if set(previous_sources) != {s["id"] for s in stats}:
        raise BuildError("Source composition changed; explicit baseline review required")
    growth, covered_drops = [], []
    source_growth_tolerance = v.get("source_growth_tolerance", 0)
    for current in stats:
        source_id = current["id"]
        before = previous_sources[source_id]["unique_conditions"]
        after = current["unique_conditions"]
        source_size_change = f"Unexpected source size change: {source_id} {before} -> {after}"
        if not before or after < before * (1 - v["max_source_drop_fraction"]):
            if not before or not allow_source_drop:
                raise BuildError(source_size_change)
            if cache is None or exact is None or suffix is None:
                raise BuildError(f"{source_size_change}; missing domain snapshot or current rules")
            path = cache / _snapshot_name(source_id, previous.get("validation", {}))
            old_exact, old_suffix = _read_domain_snapshot(path, previous_sources[source_id], current)
            # Checking against Full accounts for both retained rules and compensation by other sources.
            uncovered = sum(1 for _ in uncovered_domains(old_exact, old_suffix, exact, suffix))
            if uncovered:
                raise BuildError(f"{source_size_change}; {uncovered} uncovered domain conditions")
            covered_drops.append(f"{source_id} {before} -> {after}")
        if after - before > max(source_growth_tolerance, before * v["max_source_growth_fraction"]):
            growth.append(source_size_change)
    before = previous["output"]["total_conditions"]
    output_size_change = f"Unexpected output size change: {before} -> {count}"
    if not before or count < before * (1 - v["max_output_drop_fraction"]):
        raise BuildError(output_size_change)
    if count > before * (1 + v["max_output_growth_fraction"]):
        growth.append(output_size_change)
    if growth and not allow_large_change:
        raise BuildError(", ".join(growth))
    warnings = []
    if growth:
        warnings.append("Large coverage growth staged for review: " + ", ".join(growth))
    if covered_drops:
        warnings.append("Covered source drop staged for review: " + ", ".join(covered_drops))
    result: dict[str, Any] = {
        "baseline": "large-change-candidate" if warnings else "previous-successful-or-approved-manifest",
        "baseline_built_at": previous["built_at"],
        "warnings": warnings,
    }
    if stable:
        result.update(baseline_release=stable["release"], baseline_checked_at=checked_at)
    return result


def _snapshot_name(source_id: str, validation: dict[str, Any]) -> str:
    # A review candidate must leave the stable baseline available for retries.
    marker = ".candidate" if validation.get("baseline") == "large-change-candidate" else ""
    return f"{source_id}{marker}.domains.json"


def _write_domain_snapshot(path: Path, item: ParsedSource, exclusions: dict[tuple[str, str], dict[str, Any]]) -> str:
    snapshot = {
        "source_id": item.source["id"],
        "url": item.source["url"],
        "sha256": item.metadata["sha256"],
        "exact": sorted(name for name in item.exact if ("domain", name) not in exclusions),
        "suffix": sorted(name for name in item.suffix if ("domain_suffix", name) not in exclusions),
    }
    payload = json.dumps(snapshot, separators=(",", ":")).encode("utf-8")
    path.write_bytes(payload)
    return hashlib.sha256(payload).hexdigest()


def _read_domain_snapshot(path: Path, previous: dict[str, Any], current: dict[str, Any]) -> tuple[list[str], list[str]]:
    error = f"Missing or invalid previous domain snapshot for {current['id']}"
    if not previous.get("domain_snapshot_sha256") or not previous.get("sha256") or not current.get("url") or previous.get("url") != current["url"]:
        raise BuildError(error)
    try:
        payload = path.read_bytes()
        if hashlib.sha256(payload).hexdigest() != previous.get("domain_snapshot_sha256"):
            raise BuildError(error)
        snapshot = json.loads(payload)
    except (OSError, ValueError) as exc:
        raise BuildError(error) from exc
    if (
        not isinstance(snapshot, dict)
        or snapshot.get("source_id") != current["id"]
        or snapshot.get("url") != current["url"]
        or snapshot.get("sha256") != previous["sha256"]
    ):
        raise BuildError(error)
    for kind in ("exact", "suffix"):
        names = snapshot.get(kind)
        if not isinstance(names, list) or not all(isinstance(name, str) and name for name in names) or any(a >= b for a, b in pairwise(names)):
            raise BuildError(error)
    filtered = previous.get("filtered_conditions")
    if type(filtered) is not int or filtered < 0 or len(snapshot["exact"]) + len(snapshot["suffix"]) != previous["unique_conditions"] - filtered:
        raise BuildError(error)
    return snapshot["exact"], snapshot["suffix"]


def domain_groups(data: dict[str, Any]) -> dict[str, set[str]]:
    groups: dict[str, set[str]] = {"domain": set(), "domain_suffix": set()}
    if set(data) != {"version", "rules"} or not isinstance(data["rules"], list):
        raise BuildError("Unexpected domain rule-set for semantic diff")
    for rule in data["rules"]:
        if not isinstance(rule, dict) or set(rule) - groups.keys():
            raise BuildError("Non-domain condition in semantic diff baseline")
        for kind, values in rule.items():
            if not isinstance(values, list):
                raise BuildError("Unexpected domain list in semantic diff baseline")
            groups[kind].update(values)
    return groups


def make_domain_diff(
    previous_rules: dict[str, Any] | None,
    exact: dict[str, int],
    suffix: dict[str, int],
    original_exact: dict[str, int],
    original_suffix: dict[str, int],
    sources: list[dict[str, Any]],
    limit: int = 1000,
) -> dict[str, Any]:
    current: dict[str, set[str]] = {"domain": set(exact), "domain_suffix": set(suffix)}
    previous: dict[str, set[str]]
    if previous_rules is None:
        previous = {"domain": set(), "domain_suffix": set()}
        baseline = "first-build"
    else:
        previous = domain_groups(previous_rules)
        baseline = "previous-successful-or-approved-manifest"
    changes: dict[str, Any] = {"baseline": baseline, "observed_at": utc_now(), "sample_limit": limit, "by_kind": {}}
    added = {kind: current[kind] - previous[kind] for kind in current}
    removed = {kind: previous[kind] - current[kind] for kind in current}
    for kind in current:
        changes["by_kind"][kind] = {
            "added": len(added[kind]),
            "removed": len(removed[kind]),
            "added_sample": sorted(added[kind])[:limit],
            "removed_sample": sorted(removed[kind])[:limit],
        }
    masks: collections.Counter[int] = collections.Counter()
    for name in added["domain"] | added["domain_suffix"]:
        mask = original_exact.get(name, 0) | original_suffix.get(name, 0)
        for parent in parents(name):
            mask |= original_suffix.get(parent, 0)
        masks[mask] += 1
    changes["added_by_sources"] = [
        {"sources": [source["id"] for i, source in enumerate(sources) if mask & (1 << i)], "conditions": amount} for mask, amount in sorted(masks.items())
    ]
    changes["total_added"] = sum(item["added"] for item in changes["by_kind"].values())
    changes["total_removed"] = sum(item["removed"] for item in changes["by_kind"].values())
    for delta, other, effective, scope in (
        (removed, current, "effective_removed", "suffix_narrowed"),
        (added, previous, "effective_added", "suffix_expanded"),
    ):
        uncovered = set(uncovered_domains(delta["domain"], delta["domain_suffix"], other["domain"], other["domain_suffix"]))
        # If the root still matches exactly, only its subdomains changed coverage.
        changed_suffixes = uncovered & other["domain"]
        changes[effective] = len(uncovered)
        changes[effective + "_sample"] = sorted(uncovered)[:limit]
        changes[scope] = len(changed_suffixes)
        changes[scope + "_sample"] = sorted(changed_suffixes)[:limit]
    return changes

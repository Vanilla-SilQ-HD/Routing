"""Build domain and reviewed service-network VPN rule sets. No router access."""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import datetime as dt
import hashlib
import ipaddress
import json
import logging
import os
import random
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Set as AbstractSet
from itertools import pairwise
from pathlib import Path
from typing import Any, cast

import idna

# Make the project root importable regardless of the current working directory.
if str(Path(__file__).resolve().parents[1]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from routing.datasets import DATASET_NAMES, PRESETS
from routing.domains import PublicSuffixes, match_rule, normalize_domain, parents, uncovered_domains
from routing.net import HTTPSRedirect
from routing.networks import coverage, normalize_networks, parse_networks, prepare_services, prepare_udp_sources, restore_services, udp_rule
from routing.pipeline import ParsedSource, apply_policy, minimize_domains, parse_domains
from routing.recipe import recipe_hashes
from routing.util import file_sha256, read_json, utc_now, write_json

try:
    from .errors import RoutingError
    from .logging_utils import configure_logging
    from .report import make_report
except ImportError:
    from errors import RoutingError  # type: ignore[no-redef]
    from logging_utils import configure_logging  # type: ignore[no-redef]

    from report import make_report  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parents[1]
USER_AGENT = "Routing/2 (public routing data only)"
logger = logging.getLogger(__name__)


class BuildError(RoutingError):
    pass


DEFAULT_NETWORK = {"timeout_seconds": 30, "total_timeout_seconds": 150, "retries": 3, "backoff_base": 1.0, "backoff_max": 30.0, "max_workers": 3}


def _cached_metadata(target: Path, metadata_path: Path, source: dict[str, Any]) -> dict[str, Any] | None:
    """Return verified cached metadata for a conditional GET, or None if unusable."""
    if not target.exists() or not metadata_path.exists():
        return None
    try:
        metadata = read_json(metadata_path)
    except (OSError, ValueError):
        return None
    if metadata.get("url") != source["url"] or file_sha256(target) != metadata.get("sha256"):
        return None
    return cast(dict[str, Any], metadata)


def _retry_delay(attempt: int, network: dict[str, Any]) -> float:
    base = float(network["backoff_base"]) * (2**attempt)
    capped: float = min(float(network["backoff_max"]), base)
    return capped * (0.5 + random.random() / 2)


def _extract_archive(archive_path: Path, source: dict[str, Any], target: Path) -> tuple[int, str]:
    """Extract a single member from a downloaded zip archive into target (.data).

    Returns the uncompressed size and SHA-256 of the extracted text. Extraction is
    bounded so a malicious archive cannot exhaust disk or memory."""
    if source.get("archive") != "zip":
        raise BuildError(f"Unsupported archive type: {source.get('archive')}")
    member = source.get("member")
    if not member:
        raise BuildError(f"Archive source {source['id']} must declare a member")
    max_uncompressed = int(source.get("max_uncompressed_bytes", 64 * 1024 * 1024))
    with zipfile.ZipFile(archive_path) as archive:
        names = archive.namelist()
        if member not in names:
            raise BuildError(f"Archive member {member!r} not found in {source['id']}")
        info = archive.getinfo(member)
        if info.file_size > max_uncompressed:
            raise BuildError(f"Archive member exceeds size limit: {source['id']}")
        digest = hashlib.sha256()
        size = 0
        with archive.open(info) as src, target.open("wb") as dst:
            while chunk := src.read(1024 * 1024):
                size += len(chunk)
                if size > max_uncompressed:
                    raise BuildError(f"Archive member exceeds size limit: {source['id']}")
                digest.update(chunk)
                dst.write(chunk)
    if not size:
        raise BuildError(f"Empty archive member: {source['id']}")
    return size, digest.hexdigest()


def fetch_source(source: dict[str, Any], cache: str | Path, offline: bool = False, network: dict[str, Any] | None = None) -> tuple[Path, dict[str, Any]]:
    net = {**DEFAULT_NETWORK, **(network or {})}
    cache = Path(cache)
    cache.mkdir(parents=True, exist_ok=True)
    target = cache / (source["id"] + ".data")
    metadata_path = cache / (source["id"] + ".metadata.json")
    if offline:
        if not target.exists() or not metadata_path.exists():
            raise BuildError(f"Missing offline source: {source['id']}")
        metadata = read_json(metadata_path)
        if metadata["url"] != source["url"] or file_sha256(target) != metadata["sha256"]:
            raise BuildError(f"Offline cache hash/URL mismatch: {source['id']}")
        return target, metadata
    if urllib.parse.urlsplit(source["url"]).scheme != "https":
        raise BuildError("All input URLs must use HTTPS")
    opener = urllib.request.build_opener(HTTPSRedirect())
    cached = _cached_metadata(target, metadata_path, source)
    retries = int(net["retries"])
    error: Exception | None = None
    for attempt in range(retries):
        temporary = target.with_suffix(".partial")
        try:
            started = time.monotonic()
            headers = {"User-Agent": USER_AGENT}
            if cached:
                # Conditional GET: avoid re-downloading an unchanged source.
                if cached.get("etag"):
                    headers["If-None-Match"] = cached["etag"]
                if cached.get("last_modified"):
                    headers["If-Modified-Since"] = cached["last_modified"]
            request = urllib.request.Request(source["url"], headers=headers)
            with opener.open(request, timeout=float(net["timeout_seconds"])) as response, temporary.open("wb") as stream:
                digest, size = hashlib.sha256(), 0
                while chunk := response.read(1024 * 1024):
                    size += len(chunk)
                    if size > source["max_bytes"]:
                        raise BuildError(f"Source exceeds size limit: {source['id']}")
                    if time.monotonic() - started > float(net["total_timeout_seconds"]):
                        raise BuildError(f"Source download exceeded time limit: {source['id']}")
                    digest.update(chunk)
                    stream.write(chunk)
                if not size:
                    raise BuildError(f"Empty source: {source['id']}")
                metadata = {
                    "id": source["id"],
                    "url": source["url"],
                    "effective_url": response.url,
                    "fetched_at": utc_now(),
                    "sha256": digest.hexdigest(),
                    "last_modified": response.headers.get("Last-Modified"),
                    "etag": response.headers.get("ETag"),
                    "not_modified": False,
                }
            if source.get("archive"):
                # The .data file always holds the extracted text; the raw archive is kept
                # separately so offline replay and the cache hash stay consistent.
                archive_target = cache / (source["id"] + ".archive")
                os.replace(temporary, archive_target)
                uncompressed, text_sha256 = _extract_archive(archive_target, source, target)
                metadata["archive_sha256"] = metadata["sha256"]
                metadata["sha256"] = text_sha256
                metadata["uncompressed_bytes"] = uncompressed
            else:
                os.replace(temporary, target)
            write_json(metadata_path, metadata)
            logger.info("Fetched %s: %s bytes", source["id"], f"{size:,}")
            return target, metadata
        except urllib.error.HTTPError as exc:
            try:
                temporary.unlink(missing_ok=True)
                if exc.code == 304 and cached is not None:
                    # Not modified: reuse the verified cache without touching the network again.
                    cached = dict(cached, not_modified=True)
                    write_json(metadata_path, cached)
                    logger.info("Source %s not modified (304); using cache", source["id"])
                    return target, cached
                error = exc
                if attempt < retries - 1:
                    retry_after = exc.headers.get("Retry-After") if exc.code in {429, 503} else None
                    try:
                        delay = float(retry_after) if retry_after else _retry_delay(attempt, net)
                    except ValueError:
                        delay = _retry_delay(attempt, net)
                    time.sleep(delay)
            finally:
                exc.close()
        except (OSError, urllib.error.URLError, BuildError) as exc:
            error = exc
            temporary.unlink(missing_ok=True)
            if attempt < retries - 1:
                time.sleep(_retry_delay(attempt, net))
    raise BuildError(f"Cannot fetch required source {source['id']}: {error}")


def parse_popularity(path: str | Path, psl: PublicSuffixes, *, max_domains: int, min_entries: int) -> set[str]:
    """Parse a Tranco CSV (rank,domain) into a set of popular registrable domains.

    Only popularity is read here; this never produces VPN rules by itself."""
    popular: set[str] = set()
    with Path(path).open(encoding="utf-8-sig", errors="strict") as stream:
        for line in stream:
            line = line.strip()
            if not line or "," not in line:
                continue
            _rank, _, domain = line.partition(",")
            candidate = domain.strip()
            if not candidate:
                continue
            try:
                name = normalize_domain(candidate)
            except ValueError:
                continue
            popular.add(psl.registrable_domain(name))
            if len(popular) >= max_domains:
                break
    if len(popular) < min_entries:
        raise BuildError(f"Popularity list is unexpectedly small: {len(popular)} < {min_entries}")
    return popular


def parse_source(
    path: str | Path, source: dict[str, Any], max_invalid_fraction: float, ip_networks: set[Any] | None = None
) -> tuple[set[str], set[str], dict[str, Any]]:
    exact: set[str] = set()
    suffix: set[str] = set()
    source_ips: set[Any] = set()
    invalid, records, ip_records = 0, 0, 0
    samples: list[dict[str, str]] = []
    invalid_reasons: collections.Counter[str] = collections.Counter()

    def reject(value: Any, reason: str) -> None:
        nonlocal invalid
        invalid += 1
        invalid_reasons[reason] += 1
        if len(samples) < 30:
            samples.append({"value": str(value)[:200], "reason": reason})

    def accept(value: Any, kind: str) -> None:
        nonlocal records, ip_records
        records += 1
        if kind == "domain_suffix" and isinstance(value, str):
            try:
                address = ipaddress.ip_address(value.strip())
            except ValueError:
                pass
            else:
                if not address.is_global:
                    reject(value, "non-public IP address")
                    return
                source_ips.add(ipaddress.ip_network(f"{address}/{address.max_prefixlen}"))
                ip_records += 1
                return
        try:
            name = normalize_domain(value)
        except ValueError as exc:
            reject(value, str(exc))
        else:
            (exact if kind == "domain" else suffix).add(name)

    if source["format"] == "suffix-lines":
        with Path(path).open(encoding="utf-8-sig") as stream:
            for line in stream:
                value = line.strip()
                if not value or value.startswith(("#", "//")):
                    continue
                if value.startswith("*."):
                    value = value[2:]
                elif value.startswith("."):
                    value = value[1:]
                accept(value, "domain_suffix")
    elif source["format"] == "singbox-domains":
        data = read_json(path)
        if set(data) != {"version", "rules"} or data["version"] not in {1, 2, 3, 4} or not isinstance(data["rules"], list):
            raise BuildError(f"Unexpected rule-set schema: {source['id']}")
        for rule in data["rules"]:
            if not isinstance(rule, dict) or not rule or set(rule) - {"domain", "domain_suffix"}:
                raise BuildError(f"Non-domain or logical condition in {source['id']}; refusing to flatten it")
            if not any(rule.values()):
                raise BuildError(f"Empty match-all rule in {source['id']}")
            for kind, values in rule.items():
                if not isinstance(values, list):
                    raise BuildError(f"Unexpected domain list in {source['id']}")
                for value in values:
                    accept(value, kind)
    else:
        raise BuildError(f"Unsupported source format: {source['format']}")
    count = len(exact) + len(suffix)
    if count < source["min_entries"]:
        raise BuildError(f"Source {source['id']} has only {count} unique conditions; minimum {source['min_entries']}")
    if records and invalid / records > max_invalid_fraction:
        raise BuildError(f"Too many invalid records in {source['id']}: {invalid}/{records}; examples: {samples[:3]}")
    if ip_networks is not None:
        ip_networks.update(source_ips)
    return (
        exact,
        suffix,
        {
            "unique_conditions": count,
            "exact": len(exact),
            "suffix": len(suffix),
            "records": records,
            "invalid": invalid,
            "invalid_samples": samples,
            "invalid_by_reason": dict(sorted(invalid_reasons.items())),
            "ip_records": ip_records,
            "ip_addresses": len(source_ips),
            "duplicate_records": records - invalid - ip_records - count,
        },
    )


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


def read_manual_rules(
    path: str | Path,
    psl: PublicSuffixes,
    *,
    require_review: bool = False,
    allow_ip: bool = False,
    now: dt.date | None = None,
    strict_review: bool = True,
    review_warnings: list[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], list[Any], list[dict[str, Any]]]:
    path = Path(path)
    data = read_json(path)
    if data.get("schema_version") != 1 or not isinstance(data.get("rules"), list):
        raise BuildError(f"Unexpected manual rule schema: {path.name}")
    exact: dict[str, Any] = {}
    suffix: dict[str, Any] = {}
    ip_rules: list[Any] = []
    records: list[dict[str, Any]] = []
    for item in data["rules"]:
        if not isinstance(item, dict) or set(item) - {"kind", "domain", "reason", "review_after"}:
            raise BuildError(f"Unexpected manual rule fields in {path.name}")
        kind = item.get("kind")
        if kind not in {"domain", "domain_suffix", "ip_cidr"} or not isinstance(item.get("reason"), str) or not item["reason"].strip():
            raise BuildError(f"Manual rule kind and reason are required in {path.name}")
        if require_review:
            try:
                review_after = dt.date.fromisoformat(item.get("review_after", ""))
            except ValueError as exc:
                raise BuildError(f"Direct exception review_after must be an ISO date in {path.name}") from exc
            current_date = now or dt.datetime.now(dt.UTC).date()
            if review_after < current_date:
                message = f"Direct exception review is overdue: {item['domain']} ({review_after})"
                if strict_review:
                    raise BuildError(message)
                if review_warnings is not None:
                    review_warnings.append(message)
        if kind == "ip_cidr":
            if not allow_ip:
                raise BuildError(f"IP rules are supported only for Direct exceptions: {path.name}")
            network = ipaddress.ip_network(item["domain"], strict=True)
            if not network.is_global or network.prefixlen != network.max_prefixlen:
                raise BuildError(f"Direct IP exceptions must be public exact /32 or /128 addresses: {network}")
            if network in ip_rules:
                raise BuildError(f"Duplicate manual rule: {network}")
            ip_rules.append(network)
            records.append({**item, "kind": kind, "domain": str(network)})
            continue
        name = normalize_domain(item.get("domain"))
        if kind == "domain_suffix" and psl.is_broad_routing_suffix(name):
            raise BuildError(f"Manual public-suffix rule is forbidden: {name}")
        target = exact if kind == "domain" else suffix
        if name in exact or name in suffix:
            raise BuildError(f"Duplicate manual rule: {name}")
        target[name] = dict(item)
        records.append({**item, "kind": kind, "domain": name})
    return exact, suffix, ip_rules, records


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


def exact_networks(networks: Any) -> list[Any]:
    return sorted(set(networks), key=lambda n: (n.version, int(n.network_address), n.prefixlen))


def prune_cache(cache: str | Path, *, max_age_days: int = 30, max_bytes: int = 1024**3, now: float | None = None) -> dict[str, int]:
    """Delete expired source files, then oldest files until the cache fits its budget."""
    root = Path(cache)
    if not root.exists():
        return {"removed_files": 0, "removed_bytes": 0}
    current_time = time.time() if now is None else now
    files = [path for path in root.iterdir() if path.is_file()]
    expired = [path for path in files if current_time - path.stat().st_mtime > max_age_days * 86400]
    removed_files, removed_bytes = 0, 0

    def remove(path: Path) -> None:
        nonlocal removed_files, removed_bytes
        size = path.stat().st_size
        path.unlink()
        removed_files += 1
        removed_bytes += size
        logger.info("Removed cached source %s (%d bytes)", path.name, size)

    for path in expired:
        remove(path)
    remaining = [path for path in files if path.exists()]
    total = sum(path.stat().st_size for path in remaining)
    for path in sorted(remaining, key=lambda item: item.stat().st_mtime):
        if total <= max_bytes:
            break
        size = path.stat().st_size
        remove(path)
        total -= size
    return {"removed_files": removed_files, "removed_bytes": removed_bytes}


def validate_registry(
    previous: dict[str, Any] | None, networks: list[Any], policy: dict[str, Any], now: dt.datetime | None = None, section: str = "registry_ip"
) -> dict[str, Any]:
    current = {str(network) for network in networks}
    registry = previous.get(section) if previous else None
    if not registry:
        return {"baseline": "first-registry-build", "warnings": []}
    source_ids = {source.get("id") for source in registry.get("sources", [])}
    if section == "registry_ip" and previous is not None and previous.get("registry_cidr") is None and source_ids == {"antifilter-full", "refilter"}:
        return {"baseline": "first-registry-build", "warnings": []}
    old = set(registry["output"]["prefixes"])
    removed, added = old - current, current - old
    limits = policy["validation"]["registry_ip"]
    if len(removed) > len(old) * limits["max_drop_fraction"] or len(added) > len(old) * limits["max_growth_fraction"]:
        raise BuildError(f"Unexpected registry IP coverage change: +{len(added)} -{len(removed)}")
    return {"baseline": "previous-registry-build", "warnings": [], "added": len(added), "removed": len(removed)}


def compile_and_verify(
    directory: Path, executable: Path, source_format_version: int, basename: str = "blocked-domains", networks_only: bool = False
) -> dict[str, Any]:
    version = subprocess.run([str(executable), "version"], capture_output=True, text=True, check=True, timeout=15).stdout.splitlines()[0]
    source, binary, decoded = (directory / name for name in (basename + ".json", basename + ".srs", "roundtrip.json"))
    subprocess.run([str(executable), "rule-set", "compile", "--output", str(binary), str(source)], check=True, capture_output=True, text=True, timeout=180)
    subprocess.run([str(executable), "rule-set", "decompile", "--output", str(decoded), str(binary)], check=True, capture_output=True, text=True, timeout=180)
    original, result = read_json(source), read_json(decoded)

    def conditions(data: dict[str, Any]) -> Any:
        if basename == "blocked-services-udp":
            rules = []
            for entry in data.get("rules", []):
                rule = udp_rule(entry)
                prefixes = normalize_networks(ipaddress.ip_network(n) for n in rule["ip_cidr"])
                rules.append((rule["port_range"], prefixes))
            return rules
        if networks_only:
            networks: list[Any] = []
            for rule in data.get("rules", []):
                if set(rule) != {"ip_cidr"}:
                    raise BuildError("Compiler roundtrip introduced a non-CIDR condition")
                values = rule["ip_cidr"]
                if isinstance(values, str):
                    values = [values]
                if not isinstance(values, list) or not values:
                    raise BuildError("Compiler roundtrip introduced an empty CIDR condition")
                networks.extend(ipaddress.ip_network(n, strict=True) for n in values)
            return normalize_networks(networks)
        groups: dict[str, set[Any]] = {"domain": set(), "domain_suffix": set(), "ip_cidr": set()}
        for rule in data.get("rules", []):
            if set(rule) - groups.keys():
                raise BuildError("Compiler roundtrip introduced a non-domain condition")
            for kind, values in rule.items():
                if isinstance(values, str):
                    values = [values]
                if kind == "ip_cidr":
                    groups[kind].update(normalize_networks(ipaddress.ip_network(n, strict=True) for n in values))
                else:
                    groups[kind].update(values)
        return groups

    if conditions(original) != conditions(result):
        raise BuildError("SRS compile/decompile changed the routing conditions")
    decoded.unlink()
    config = directory / "validation-config.json"
    write_json(
        config,
        {
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {
                "rule_set": [{"type": "local", "tag": "generated", "format": "binary", "path": str(binary.resolve())}],
                "rules": [{"rule_set": ["generated"], "outbound": "direct"}],
                "final": "direct",
            },
        },
    )
    subprocess.run([str(executable), "check", "--config", str(config)], check=True, capture_output=True, text=True, timeout=180)
    config.unlink()
    return {
        "version": version,
        "executable_sha256": file_sha256(executable),
        "source_format_version": source_format_version,
        "roundtrip": "passed",
        "sing_box_check": "passed",
        "network_service_started": False,
    }


def load_configs(root: Path) -> dict[str, Any]:
    """Load and cross-check every input configuration, returning one bundle."""
    sources_config = read_json(root / "config/sources.json")
    service_config = read_json(root / "config/service-networks.json")
    registry_config = read_json(root / "config/registry-ip-sources.json")
    policy = read_json(root / "config/policy.json")
    popularity_config = read_json(root / "config/popularity.json")
    sources = sources_config["sources"]
    psl_source = sources_config["public_suffix_list"]
    popularity_source = popularity_config["source"]
    domain_inputs = [*sources, psl_source, popularity_source]
    registry_inputs = registry_config["sources"]
    service_inputs = (
        service_config["sources"] + service_config["protocols"]["sources"] + [s["identity_source"] for s in service_config["sources"] if "identity_source" in s]
    )
    all_sources = domain_inputs + registry_inputs + service_inputs
    if len({s["id"] for s in all_sources}) != len(all_sources):
        raise BuildError("Duplicate input source ID")
    return {
        "sources_config": sources_config,
        "service_config": service_config,
        "registry_config": registry_config,
        "policy": policy,
        "popularity_config": popularity_config,
        "sources": sources,
        "psl_source": psl_source,
        "popularity_source": popularity_source,
        "domain_inputs": domain_inputs,
        "all_sources": all_sources,
    }


def fetch_inputs(
    all_sources: list[dict[str, Any]],
    domain_inputs: list[dict[str, Any]],
    cache: Path,
    offline: bool,
    network: dict[str, Any],
    max_workers: int,
    registry_ids: AbstractSet[str] = frozenset(),
) -> tuple[dict[str, Any], dict[str, str]]:
    """Download every input source in parallel; collect per-service and per-registry fetch errors."""
    fetched: dict[str, Any] = {}
    service_errors: dict[str, str] = {}
    domain_ids = {s["id"] for s in domain_inputs}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {s["id"]: pool.submit(fetch_source, s, cache, offline, network) for s in all_sources}
        for key, future in futures.items():
            try:
                fetched[key] = future.result()
            except BuildError as exc:
                if key in registry_ids or key not in domain_ids:
                    service_errors[key] = str(exc)
                else:
                    raise
    return fetched, service_errors


def build(args: Any) -> None:
    started = time.monotonic()
    root = Path(args.root).resolve()
    configs = load_configs(root)
    sources_config = configs["sources_config"]
    service_config = configs["service_config"]
    registry_config = configs["registry_config"]
    registry_ids = {source["id"] for source in registry_config["sources"]}
    policy = configs["policy"]
    popularity_config = configs["popularity_config"]
    sources = configs["sources"]
    psl_source = configs["psl_source"]
    popularity_source = configs["popularity_source"]
    domain_inputs = configs["domain_inputs"]
    all_sources = configs["all_sources"]
    previous_rules_path = Path(args.previous_rules) if getattr(args, "previous_rules", None) else None
    previous = None
    if args.previous:
        previous_rules_path = previous_rules_path or Path(args.previous).with_name("blocked-domains.json")
        previous = read_previous(Path(args.previous), previous_rules_path)
    cache = root / "cache/sources"
    if not args.offline:
        logger.info(
            "Cache maintenance: %s",
            prune_cache(cache, max_age_days=getattr(args, "cache_max_age_days", 30), max_bytes=getattr(args, "cache_max_bytes", 1024**3)),
        )
    network = policy.get("network", DEFAULT_NETWORK)
    max_workers = getattr(args, "max_workers", None) or int(network.get("max_workers", 3))
    fetched, service_errors = fetch_inputs(all_sources, domain_inputs, cache, args.offline, network, max_workers, registry_ids)
    if args.fetch_only:
        if service_errors:
            raise BuildError(f"Cannot cache every service input: {service_errors}")
        logger.info("All required public inputs cached and hashed. No compilation performed.")
        return
    if service_errors and args.offline:
        raise BuildError(f"Offline replay is missing service inputs: {sorted(service_errors)}")
    if registry_ids & service_errors.keys():
        raise BuildError(f"Registry IP download failed: {service_errors}")
    udp_ids = {source["id"] for source in service_config["protocols"]["sources"]}
    udp_errors = {key: error for key, error in service_errors.items() if key in udp_ids}
    ip_errors = {key: error for key, error in service_errors.items() if key not in udp_ids}
    max_stale_hours = policy["validation"]["max_service_stale_hours"]
    if ip_errors:
        try:
            service_networks, service_manifest = restore_services(previous, service_config, max_stale_hours)
        except ValueError as exc:
            raise BuildError(f"Service download failed and stale fallback is unavailable: {ip_errors}; {exc}") from exc
        service_manifest["validation"]["fetch_errors"] = ip_errors
    else:
        service_networks, service_manifest = prepare_services(fetched, service_config, previous)
    udp_sources, udp_validation = prepare_udp_sources(
        fetched, service_config["protocols"], service_config["validation"], previous, udp_errors, max_stale_hours=max_stale_hours
    )
    udp_networks = normalize_networks(n for source in udp_sources for n in (ipaddress.ip_network(p) for p in source["prefixes"]))
    psl = PublicSuffixes(fetched[psl_source["id"]][0].read_text(encoding="utf-8-sig"))
    if psl.count < psl_source["min_entries"]:
        raise BuildError("Public Suffix List is unexpectedly small")
    # Overdue Direct-exception reviews are fatal on PR/push (a new stale rule must not
    # be merged), but only a warning on scheduled/manual runs so planned updates keep working.
    strict_review = os.environ.get("GITHUB_EVENT_NAME") in {"pull_request", "push"}
    review_warnings: list[str] = []
    manual_exact, manual_suffix, _, manual_records = read_manual_rules(root / "config/manual-vpn.json", psl)
    direct_exact, direct_suffix, direct_ip_rules, direct_records = read_manual_rules(
        root / "config/direct-exceptions.json", psl, require_review=True, allow_ip=True, strict_review=strict_review, review_warnings=review_warnings
    )
    parsed_domains = parse_domains(sources, fetched, policy["validation"]["max_invalid_fraction"], parse_source)
    try:
        selected = apply_policy(parsed_domains, sources_config, policy, psl, manual_exact, manual_suffix)
    except ValueError as exc:
        raise BuildError(str(exc)) from exc
    for item, metadata in zip(parsed_domains.sources, selected.stats):
        logger.info(
            "Parsed %s: %s conditions, %s exact IPs, %s broad rules excluded",
            item.source["id"],
            f"{metadata['unique_conditions']:,}",
            metadata["ip_addresses"],
            metadata["filtered_conditions"],
        )
    popular = parse_popularity(
        fetched[popularity_source["id"]][0], psl, max_domains=popularity_config["max_domains"], min_entries=popularity_source["min_entries"]
    )
    try:
        domains = minimize_domains(selected, psl, popular, policy["validation"]["minimum_output_domains"], manual_suffix)
    except ValueError as exc:
        raise BuildError(str(exc)) from exc
    exact, suffix = domains.exact, domains.suffix
    core_exact, core_suffix = domains.core_exact, domains.core_suffix
    smart_exact, smart_suffix = domains.smart_exact, domains.smart_suffix
    original_exact, original_suffix = domains.original_exact, domains.original_suffix
    count, before_minimize = domains.count, domains.before_minimize
    stats, total_conditions, skipped = selected.stats, selected.total_conditions, selected.skipped
    exclusions, domain_registry_ips, core_excluded = selected.exclusions, selected.registry_ips, selected.core_excluded
    sources_with_manual = [*sources, {"id": "manual-vpn"}]
    logger.info("Smart set: %s conditions (Compact %s, popular Full rules promoted)", len(smart_exact) + len(smart_suffix), len(core_exact) + len(core_suffix))
    validation = validate_previous(
        previous,
        stats,
        count,
        policy,
        allow_large_change=getattr(args, "allow_large_change", False),
        allow_source_drop=getattr(args, "allow_source_drop", False),
        exact=exact,
        suffix=suffix,
        cache=cache,
    )
    if review_warnings:
        validation.setdefault("warnings", []).extend(review_warnings)
        logger.warning("Direct exception review: %s", "; ".join(review_warnings))
    registry_by_network: dict[Any, int] = {}
    registry_cidr_by_network: dict[Any, int] = {}
    registry_source_stats = []
    for i, source in enumerate(registry_config["sources"]):
        _, parsed = parse_networks(fetched[source["id"]][0], source)
        exact_count, cidr_count = 0, 0
        for network in map(ipaddress.ip_network, parsed["raw_prefixes"]):
            if network.prefixlen == network.max_prefixlen:
                registry_by_network[network] = registry_by_network.get(network, 0) | (1 << i)
                exact_count += 1
            else:
                registry_cidr_by_network[network] = registry_cidr_by_network.get(network, 0) | (1 << i)
                cidr_count += 1
        registry_source_stats.append(
            dict(fetched[source["id"]][1], **parsed, exact_prefixes=exact_count, cidr_prefixes=cidr_count, description=source["description"])
        )
    for network, mask in domain_registry_ips:
        registry_by_network[network] = registry_by_network.get(network, 0) | mask
    registry_networks = exact_networks(registry_by_network)
    registry_cidr_networks = normalize_networks(registry_cidr_by_network)
    if not 1 <= len(registry_networks) <= policy["validation"]["maximum_registry_ips"]:
        raise BuildError(f"Unexpected registry IP count: {len(registry_networks)}")
    if any(network.prefixlen != network.max_prefixlen for network in registry_networks):
        raise BuildError("Registry IP set may contain only exact /32 and /128 addresses")
    registry_validation = validate_registry(previous, registry_networks, policy)
    registry_cidr_validation = validate_registry(previous, registry_cidr_networks, policy, section="registry_cidr")
    probe_config = read_json(root / "config/probes.json")
    expectations = probe_config.get("expectations", {})
    probes = []
    for domain in probe_config["domains"]:
        name = normalize_domain(domain)
        match = match_rule(name, exact, suffix)
        direct_match = match_rule(name, direct_exact, direct_suffix)
        mask = original_exact.get(name, 0) | original_suffix.get(name, 0)
        for parent in parents(name):
            mask |= original_suffix.get(parent, 0)
        final_decision = "Direct" if direct_match else ("VPN" if match else "Direct")
        expected = expectations.get(name)
        if expected is not None and expected not in {"VPN", "Direct"}:
            raise BuildError(f"Unexpected probe expectation for {name}: {expected}")
        if expected is not None and final_decision != expected:
            raise BuildError(f"Probe regression for {name}: expected {expected}, got {final_decision}")
        # Smart must never demote a VPN decision made by Compact to Direct.
        if match_rule(name, core_exact, core_suffix) and not direct_match and not match_rule(name, smart_exact, smart_suffix):
            raise BuildError(f"Smart probe regression for {name}: Compact routes to VPN but Smart does not")
        probes.append(
            {
                "domain": name,
                "base_decision": "VPN" if match else "Direct",
                "final_decision": final_decision,
                "expected": expected,
                "matched_type": match[0] if match else None,
                "matched_rule": match[1] if match else None,
                "direct_exception": direct_match[1] if direct_match else None,
                "sources": [s["id"] for i, s in enumerate(sources_with_manual) if mask & (1 << i)],
            }
        )
    ip_expectations = probe_config.get("ip_expectations", {})
    if set(ip_expectations) - set(probe_config.get("ips", [])):
        raise BuildError("IP probe expectations missing from probes.json ips")
    # An IP alone cannot match a rule that requires a protocol and destination port.
    ip_sets = [
        ("blocked-services-ip", service_networks),
        ("blocked-registry-ip", [*registry_networks, *registry_cidr_networks]),
    ]
    for value in probe_config.get("ips", []):
        address = ipaddress.ip_address(value)
        found = [name for name, networks in ip_sets if any(address in network for network in networks if network.version == address.version)]
        if ip_expectations.get(value) == "VPN" and not found:
            raise BuildError(f"IP probe regression for {value}: expected VPN, no IP set contains it")
        if ip_expectations.get(value) == "Direct" and found:
            raise BuildError(f"IP probe regression for {value}: expected Direct, routed by {found}")
        probes.append(
            {
                "ip": value,
                "base_decision": "VPN" if found else "Direct",
                "final_decision": "VPN" if found else "Direct",
                "expected": ip_expectations.get(value),
                "sources": found,
            }
        )
    lock = read_json(root / "config/tools-lock.json")
    compiler = Path(args.sing_box).resolve() if args.sing_box else root / ".tools" / ("sing-box.exe" if os.name == "nt" else "sing-box")
    if not compiler.is_file():
        raise BuildError("Compiler missing. Run scripts/install_tools.py first.")
    previous_rules = read_json(previous_rules_path) if previous_rules_path else None
    domain_diff = make_domain_diff(previous_rules, exact, suffix, original_exact, original_suffix, sources_with_manual)
    target = Path(args.output).resolve() if args.output else root / "dist"
    if target.exists() and any(target.iterdir()):
        raise BuildError(f"Output is not empty; refusing to overwrite a previous build: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    with (
        tempfile.TemporaryDirectory(prefix=".rules-candidate-", dir=target.parent) as temporary,
        tempfile.TemporaryDirectory(prefix=".domains-", dir=cache) as snapshots,
    ):
        stage = Path(temporary)
        rules = {}
        if exact:
            rules["domain"] = sorted(exact)
        if suffix:
            rules["domain_suffix"] = sorted(suffix)
        write_json(stage / "blocked-domains.json", {"version": lock["source_format_version"], "rules": [rules]})
        with (stage / "blocked-domains.txt").open("w", encoding="utf-8", newline="\n") as stream:
            for name in sorted(exact):
                stream.write("full:" + name + "\n")
            for name in sorted(suffix):
                stream.write("domain:" + name + "\n")
        compilation = compile_and_verify(stage, compiler, lock["source_format_version"])
        if compilation["version"] != "sing-box version " + lock["sing_box_version"]:
            raise BuildError("Unexpected compiler version; update the tool lock explicitly")
        core_rules = {}
        if core_exact:
            core_rules["domain"] = sorted(core_exact)
        if core_suffix:
            core_rules["domain_suffix"] = sorted(core_suffix)
        write_json(stage / "blocked-domains-core.json", {"version": lock["source_format_version"], "rules": [core_rules]})
        with (stage / "blocked-domains-core.txt").open("w", encoding="utf-8", newline="\n") as stream:
            for name in sorted(core_exact):
                stream.write("full:" + name + "\n")
            for name in sorted(core_suffix):
                stream.write("domain:" + name + "\n")
        core_compilation = compile_and_verify(stage, compiler, lock["source_format_version"], "blocked-domains-core")
        smart_rules = {}
        if smart_exact:
            smart_rules["domain"] = sorted(smart_exact)
        if smart_suffix:
            smart_rules["domain_suffix"] = sorted(smart_suffix)
        write_json(stage / "blocked-domains-smart.json", {"version": lock["source_format_version"], "rules": [smart_rules]})
        with (stage / "blocked-domains-smart.txt").open("w", encoding="utf-8", newline="\n") as stream:
            for name in sorted(smart_exact):
                stream.write("full:" + name + "\n")
            for name in sorted(smart_suffix):
                stream.write("domain:" + name + "\n")
        smart_compilation = compile_and_verify(stage, compiler, lock["source_format_version"], "blocked-domains-smart")
        udp_rules = [rule for source in udp_sources for rule in source["rules"]]
        write_json(stage / "blocked-services-udp.json", {"version": lock["source_format_version"], "rules": udp_rules})
        (stage / "blocked-services-udp.txt").write_text("".join(str(n) + "\n" for n in udp_networks), encoding="utf-8")
        udp_compilation = compile_and_verify(stage, compiler, lock["source_format_version"], "blocked-services-udp")
        udp_output = {**coverage(udp_networks), "srs_bytes": (stage / "blocked-services-udp.srs").stat().st_size}
        write_json(stage / "blocked-services-ip.json", {"version": lock["source_format_version"], "rules": [{"ip_cidr": [str(n) for n in service_networks]}]})
        (stage / "blocked-services-ip.txt").write_text("".join(str(n) + "\n" for n in service_networks), encoding="utf-8")
        service_manifest["compiler"] = compile_and_verify(stage, compiler, lock["source_format_version"], "blocked-services-ip", networks_only=True)
        service_manifest["output"]["srs_bytes"] = (stage / "blocked-services-ip.srs").stat().st_size
        write_json(stage / "blocked-registry-ip.json", {"version": lock["source_format_version"], "rules": [{"ip_cidr": [str(n) for n in registry_networks]}]})
        (stage / "blocked-registry-ip.txt").write_text("".join(str(n) + "\n" for n in registry_networks), encoding="utf-8")
        registry_compiler = compile_and_verify(stage, compiler, lock["source_format_version"], "blocked-registry-ip", networks_only=True)
        write_json(
            stage / "blocked-registry-ip-cidr.json",
            {"version": lock["source_format_version"], "rules": [{"ip_cidr": [str(n) for n in registry_cidr_networks]}]},
        )
        (stage / "blocked-registry-ip-cidr.txt").write_text("".join(str(n) + "\n" for n in registry_cidr_networks), encoding="utf-8")
        registry_cidr_compiler = compile_and_verify(stage, compiler, lock["source_format_version"], "blocked-registry-ip-cidr", networks_only=True)
        direct_rules = {}
        if direct_exact:
            direct_rules["domain"] = sorted(direct_exact)
        if direct_suffix:
            direct_rules["domain_suffix"] = sorted(direct_suffix)
        if direct_ip_rules:
            direct_rules["ip_cidr"] = [str(n) for n in normalize_networks(direct_ip_rules)]
        write_json(stage / "routing-direct-exceptions.json", {"version": lock["source_format_version"], "rules": [direct_rules] if direct_rules else []})
        direct_lines = ["full:" + name for name in sorted(direct_exact)]
        direct_lines += ["domain:" + name for name in sorted(direct_suffix)]
        direct_lines += [str(n) for n in normalize_networks(direct_ip_rules)]
        (stage / "routing-direct-exceptions.txt").write_text("".join(line + "\n" for line in direct_lines), encoding="utf-8")
        direct_compiler = compile_and_verify(stage, compiler, lock["source_format_version"], "routing-direct-exceptions")
        excluded = [exclusions[key] for key in sorted(exclusions)]
        write_json(stage / "excluded.json", excluded)
        write_json(stage / "probes.json", probes)
        write_json(stage / "domain-changes.json", domain_diff)
        write_json(stage / "manual-rules.json", {"vpn": manual_records, "direct_exceptions": direct_records})
        config_hashes = recipe_hashes(root)
        source_bits = collections.Counter(mask for mask in original_exact.values())
        source_bits.update(original_suffix.values())
        # An aggregator that merely re-publishes other configured sources must not count
        # as an independent confirmation of the same record.
        aggregates = {s["id"]: set(s.get("aggregates", [])) for s in sources_with_manual if s.get("aggregates")}
        intersections = []
        for mask, amount in sorted(source_bits.items()):
            ids = [s["id"] for i, s in enumerate(sources_with_manual) if mask & (1 << i)]
            remaining = set(ids)
            for agg_id, members in aggregates.items():
                if agg_id in remaining and remaining - {agg_id} <= members:
                    # Every other source is already contained in this aggregator.
                    remaining = {agg_id}
            intersections.append(
                {"sources": ids, "unique_conditions": amount, "independent_sources": sorted(remaining), "independent_confirmation": len(remaining) > 1}
            )
        registry_output = {
            "total_prefixes": len(registry_networks),
            "ipv4_prefixes": sum(n.version == 4 for n in registry_networks),
            "ipv6_prefixes": sum(n.version == 6 for n in registry_networks),
            "prefixes": [str(n) for n in registry_networks],
            "srs_bytes": (stage / "blocked-registry-ip.srs").stat().st_size,
        }
        registry_cidr_output = {
            "total_prefixes": len(registry_cidr_networks),
            "ipv4_prefixes": sum(n.version == 4 for n in registry_cidr_networks),
            "ipv6_prefixes": sum(n.version == 6 for n in registry_cidr_networks),
            "prefixes": [str(n) for n in registry_cidr_networks],
            "srs_bytes": (stage / "blocked-registry-ip-cidr.srs").stat().st_size,
        }
        core_output = {
            "total_conditions": len(core_exact) + len(core_suffix),
            "exact": len(core_exact),
            "suffix": len(core_suffix),
            "source_ids": [s["id"] for s in sources if s["id"] not in core_excluded] + ["manual-vpn"],
            "srs_bytes": (stage / "blocked-domains-core.srs").stat().st_size,
        }
        smart_output = {
            "total_conditions": len(smart_exact) + len(smart_suffix),
            "exact": len(smart_exact),
            "suffix": len(smart_suffix),
            "popularity_source": popularity_source["id"],
            "popular_domains": len(popular),
            "srs_bytes": (stage / "blocked-domains-smart.srs").stat().st_size,
        }
        built_at = utc_now()
        repository = os.environ.get("GITHUB_REPOSITORY", "Vanilla-SilQ-HD/Routing")
        release_base = f"https://github.com/{repository}/releases/latest/download/"
        catalog_names = list(DATASET_NAMES)
        write_json(stage / "catalog.json", {"generated": built_at, "sources": [{"id": "routing", "url": release_base + "{}", "names": catalog_names}]})
        write_json(stage / "presets.user.json", make_presets(release_base))
        write_json(stage / "status.json", {"schemaVersion": 1, "label": "domains", "message": f"{count:,}".replace(",", " "), "color": "brightgreen"})
        write_json(stage / "updated.json", {"schemaVersion": 1, "label": "updated", "message": built_at.replace("T", " "), "color": "blue"})
        output_files = [path.name for path in stage.iterdir() if path.is_file()]
        for item, metadata in zip(parsed_domains.sources, stats, strict=True):
            path = Path(snapshots) / _snapshot_name(item.source["id"], validation)
            metadata["domain_snapshot_sha256"] = _write_domain_snapshot(path, item, exclusions)
        manifest = {
            "schema_version": 1,
            "built_at": built_at,
            "offline_replay": args.offline,
            "sources": stats,
            "public_suffix_list": dict(fetched[psl_source["id"]][1], parsed_rules=psl.count),
            "service_networks": service_manifest,
            "service_udp": {
                "sources": udp_sources,
                "validation": udp_validation,
                "output": udp_output,
                "compiler": udp_compilation,
            },
            "core": {"output": core_output, "compiler": core_compilation},
            "smart": {"output": smart_output, "compiler": smart_compilation},
            "registry_ip": {
                "sources": [{"id": s["id"], "ip_addresses": s["ip_addresses"]} for s in stats if s["ip_addresses"]]
                + [{key: value for key, value in source.items() if key not in {"prefixes", "raw_prefixes"}} for source in registry_source_stats],
                "output": registry_output,
                "validation": registry_validation,
                "compiler": registry_compiler,
            },
            "registry_cidr": {
                "sources": registry_source_stats,
                "output": registry_cidr_output,
                "validation": registry_cidr_validation,
                "compiler": registry_cidr_compiler,
            },
            "direct_exceptions": {
                "rules": direct_records,
                "compiler": direct_compiler,
                "output": {
                    "total_conditions": len(direct_exact) + len(direct_suffix) + len(direct_ip_rules),
                    "prefixes": [str(n) for n in normalize_networks(direct_ip_rules)],
                    "srs_bytes": (stage / "routing-direct-exceptions.srs").stat().st_size,
                },
            },
            "manual_vpn": {"rules": manual_records},
            "domain_diff": {
                "added": domain_diff["total_added"],
                "removed": domain_diff["total_removed"],
                "effective_added": domain_diff["effective_added"],
                "effective_removed": domain_diff["effective_removed"],
                "suffix_narrowed": domain_diff["suffix_narrowed"],
                "suffix_expanded": domain_diff["suffix_expanded"],
            },
            "domain_changes": domain_diff,
            "configuration_sha256": config_hashes,
            "compiler": compilation,
            "environment": {
                "python": sys.version.split()[0],
                "idna": idna.__version__,
                "github_commit": os.environ.get("GITHUB_SHA"),
                "repository": os.environ.get("GITHUB_REPOSITORY", "Vanilla-SilQ-HD/Routing"),
            },
            "counts": {
                "source_unique_conditions_sum": total_conditions,
                "filtered_source_conditions_sum": skipped,
                "unique_filtered_conditions": before_minimize,
                "duplicate_conditions_across_sources": total_conditions - skipped - before_minimize,
                "redundant_conditions_removed": before_minimize - count,
            },
            "exact_intersections_before_minimization": intersections,
            "output": {
                "total_conditions": count,
                "exact": len(exact),
                "suffix": len(suffix),
                "srs_bytes": (stage / "blocked-domains.srs").stat().st_size,
                "files": {name: file_sha256(stage / name) for name in output_files},
            },
            "validation": validation,
            "elapsed_seconds": round(time.monotonic() - started, 2),
            "scope": {
                "domains_only": False,
                "personal_rules_included": False,
                "router_access": False,
                "broad_ai_category_included": False,
                "ru_direct_category_included": False,
                "ip_rules_included": True,
                "registry_ip_rules_included": True,
                "direct_exceptions_included": True,
                "dns_configuration_included": False,
            },
        }
        write_json(stage / "manifest.json", manifest)
        (stage / "report.html").write_text(make_report(manifest, excluded, probes), encoding="utf-8")
        (stage / "SHA256SUMS").write_bytes("".join(f"{file_sha256(path)}  {path.name}\n" for path in sorted(stage.iterdir()) if path.is_file()).encode("ascii"))
        if target.exists():
            target.rmdir()
        stage.rename(target)
        for path in Path(snapshots).iterdir():
            path.replace(cache / path.name)
    logger.info(
        json.dumps(
            {
                "output": str(target),
                "domains": count,
                "service_networks": service_manifest["output"],
                "registry_ip": registry_output,
                "direct_exceptions": len(direct_records),
                "srs_bytes": manifest["output"]["srs_bytes"],
                "excluded_broad_conditions": len(excluded),
                "validation": compilation,
            },
            ensure_ascii=False,
        )
    )


def make_presets(release_base: str) -> dict[str, Any]:
    presets = [
        {
            "id": preset.identifier,
            "name": preset.title,
            "iconSlug": "router",
            "category": "custom",
            "notice": preset.notice,
            "engines": {"singbox": {"ruleSets": preset.rule_sets(release_base), "action": preset.action}},
        }
        for preset in PRESETS
    ]
    return {"presets": presets}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(ROOT))
    parser.add_argument("--offline", action="store_true", help="Replay only SHA-256-verified cached inputs; no network")
    parser.add_argument("--fetch-only", action="store_true")
    parser.add_argument("--previous", help="Previous successful/approved manifest.json for drift guards")
    parser.add_argument("--allow-large-change", action="store_true", help="Stage a large coverage growth as a candidate pre-release instead of failing")
    parser.add_argument(
        "--allow-source-drop",
        action="store_true",
        help="Stage a large source drop for review only if Full still covers every rule in the verified previous snapshot",
    )
    parser.add_argument("--previous-rules", help="Previous blocked-domains.json for the semantic diff")
    parser.add_argument("--output", help="A new, empty output directory")
    parser.add_argument("--sing-box", help="Path to the pinned sing-box compiler")
    parser.add_argument("--max-workers", type=int, default=None, choices=range(1, 17), metavar="1..16")
    parser.add_argument("--cache-max-age-days", type=int, default=30)
    parser.add_argument("--cache-max-bytes", type=int, default=1024**3)
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()
    configure_logging(args.debug)
    if args.cache_max_age_days < 1 or args.cache_max_bytes < 1:
        parser.error("cache limits must be positive")
    try:
        build(args)
    except (BuildError, ValueError, OSError, KeyError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        logger.error("BUILD FAILED: %s", exc)
        if isinstance(exc, subprocess.CalledProcessError):
            logger.error("%s", exc.stderr or "")
        raise SystemExit(1)


if __name__ == "__main__":
    main()

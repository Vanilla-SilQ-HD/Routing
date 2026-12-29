"""Strict service-owned CIDR inputs, independent of the domain dataset and DNS."""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .errors import RoutingError


class ServiceNetworkError(RoutingError, ValueError):
    pass


# Conservative exclusions for special-purpose space, including protocol anycasts.
# Test overlap: Network.is_global alone only classifies its boundary addresses.
SPECIAL_NETWORKS = {
    4: [
        ipaddress.ip_network(n)
        for n in (
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.0.0.0/24",
            "192.0.2.0/24",
            "192.168.0.0/16",
            "198.18.0.0/15",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "224.0.0.0/4",
            "240.0.0.0/4",
        )
    ],
    6: [ipaddress.ip_network(n) for n in ("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20")],
}


def normalize_networks(networks: Iterable[Any]) -> list[Any]:
    """Merge exact unions only, never approximate or widen the address space."""
    networks = list(networks)
    return [network for version in (4, 6) for network in ipaddress.collapse_addresses(n for n in networks if n.version == version)]


def coverage(networks: Iterable[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> dict[str, int]:
    networks = normalize_networks(networks)
    return {
        "total_prefixes": len(networks),
        **{f"ipv{version}_prefixes": sum(n.version == version for n in networks) for version in (4, 6)},
        **{f"ipv{version}_addresses": sum(n.num_addresses for n in networks if n.version == version) for version in (4, 6)},
    }


def udp_rule(rule: dict[str, Any]) -> dict[str, Any]:
    """Keep destination networks and ports together, including after SRS decompilation."""
    if set(rule) != {"network", "ip_cidr", "port_range"} or rule["network"] not in ("udp", ["udp"]):
        raise ServiceNetworkError("Expected a UDP rule with only network, ip_cidr and port_range")
    cidrs, ranges = rule["ip_cidr"], rule["port_range"]
    if isinstance(cidrs, str):
        cidrs = [cidrs]
    if isinstance(ranges, str):
        ranges = [ranges]
    if not isinstance(cidrs, list) or not cidrs or not all(isinstance(c, str) and "/" in c for c in cidrs):
        raise ServiceNetworkError("Missing or invalid UDP ip_cidr")
    if not isinstance(ranges, list) or not ranges:
        raise ServiceNetworkError("Missing UDP port_range")
    for value in ranges:
        match = re.fullmatch(r"([0-9]{1,5}):([0-9]{1,5})", value) if isinstance(value, str) else None
        if not match or not 1 <= int(match[1]) <= int(match[2]) <= 65535:
            raise ServiceNetworkError(f"Invalid UDP port_range: {value!r}")
    return {"network": "udp", "ip_cidr": cidrs, "port_range": ranges}


def _parse_udp_source(source: dict[str, Any], rules: Any) -> tuple[list[Any], dict[str, Any]]:
    if not isinstance(rules, list) or not all(isinstance(rule, dict) for rule in rules):
        raise ServiceNetworkError(f"Missing or invalid UDP rules in {source['id']}")
    selected = [udp_rule(rule) for rule in rules if rule.get("network") in ("udp", ["udp"])]
    # Apply source-wide limits to the union, but never combine ports across rules.
    networks, stats = _parse_cidrs((cidr for rule in selected for cidr in rule["ip_cidr"]), source)
    return networks, dict(stats, protocols=["udp"], rules=selected)


def parse_networks(path: Path | None, source: dict[str, Any], *, values: Iterable[str] | None = None) -> tuple[list[Any], dict[str, Any]]:
    if values is not None:
        return _parse_cidrs(values, source)
    if path is None:
        raise ServiceNetworkError("A source path is required when values are not provided")
    if source["format"] == "rule-fields":
        document = json.loads(path.read_text(encoding="utf-8-sig"))
        return _parse_udp_source(source, document.get("rules") if isinstance(document, dict) else None)
    if source["format"] != "cidr-lines":
        raise ServiceNetworkError("Unsupported service network format")
    return _parse_cidrs(path.read_text(encoding="utf-8-sig").splitlines(), source)


def _parse_cidrs(values: Iterable[str], source: dict[str, Any]) -> tuple[list[Any], dict[str, Any]]:
    networks, records = set(), 0
    for line in values:
        if not isinstance(line, str):
            raise ServiceNetworkError("Service prefix must be a string")
        value = line.strip()
        if source["format"] != "rule-fields" and (not value or value.startswith(("#", "//"))):
            continue
        records += 1
        try:
            if "/" not in value:
                raise ValueError("CIDR prefix is required")
            network = ipaddress.ip_network(value, strict=True)
        except ValueError as exc:
            raise ServiceNetworkError(f"Invalid CIDR in {source['id']}: {value[:120]}") from exc
        # is_global alone includes multicast in Python's IP classification.
        if (
            not network.is_global
            or network.is_multicast
            or network.is_reserved
            or network.is_loopback
            or network.is_link_local
            or network.is_unspecified
            or any(network.overlaps(special) for special in SPECIAL_NETWORKS[network.version])
            or (network.version == 6 and not network.subnet_of(ipaddress.ip_network("2000::/3")))  # type: ignore[arg-type]
            or network.prefixlen < source[f"min_ipv{network.version}_prefix_length"]
        ):
            raise ServiceNetworkError(f"Non-public or overly broad network in {source['id']}: {network}")
        networks.add(network)
    if not source["min_entries"] <= len(networks) <= source["max_entries"]:
        raise ServiceNetworkError(f"Unexpected service network count in {source['id']}: {len(networks)}")
    for version in (4, 6):
        if sum(n.version == version for n in networks) < source[f"min_ipv{version}_entries"]:
            raise ServiceNetworkError(f"Missing or incomplete IPv{version} coverage in {source['id']}")
    raw_prefixes = [str(n) for n in sorted(networks, key=lambda n: (n.version, int(n.network_address), n.prefixlen))]
    normalized = normalize_networks(networks)
    stats = coverage(normalized)
    for version in (4, 6):
        if stats[f"ipv{version}_addresses"] > source[f"max_ipv{version}_addresses"]:
            raise ServiceNetworkError(f"Service IPv{version} address-space limit exceeded: {source['id']}")
    return normalized, {
        "records": records,
        "unique_conditions": len(networks),
        "duplicate_records": records - len(networks),
        "invalid": 0,
        "prefixes": [str(n) for n in normalized],
        "raw_prefixes": raw_prefixes,
        **stats,
    }


def intersection_size(left: Iterable[Any], right: Iterable[Any]) -> int:
    return sum(
        int(min(a.broadcast_address, b.broadcast_address)) - int(max(a.network_address, b.network_address)) + 1
        for a in left
        for b in right
        if a.version == b.version and a.overlaps(b)
    )


def validate_previous_services(previous: dict[str, Any] | None, sources: list[dict[str, Any]], policy: dict[str, Any]) -> dict[str, Any]:
    previous = previous.get("service_networks") if previous else None
    if previous is None:
        return {"baseline": "first-service-build", "warnings": []}
    old_sources = {source["id"]: source for source in previous["sources"]}
    if set(old_sources) != {source["id"] for source in sources}:
        raise ServiceNetworkError("Service source composition changed; explicit baseline review required")
    for current in sources:
        old = old_sources[current["id"]]
        if old["url"] != current["url"]:
            raise ServiceNetworkError("Service source URL changed; explicit baseline review required")
        before = [ipaddress.ip_network(n) for n in old["prefixes"]]
        after = [ipaddress.ip_network(n) for n in current["prefixes"]]
        for version in (4, 6):
            left, right = ([n for n in group if n.version == version] for group in (before, after))
            size = sum(n.num_addresses for n in left)
            new_size = sum(n.num_addresses for n in right)
            intersection = intersection_size(left, right)
            # Coverage changes catch same-count swaps, not just prefix-count drift.
            if not size or size - intersection > size * policy["max_drop_fraction"] or new_size - intersection > size * policy["max_growth_fraction"]:
                raise ServiceNetworkError(f"Unexpected IPv{version} service coverage change: {current['id']}")
        before_count, after_count = len(before), len(after)
        if not (before_count * (1 - policy["max_drop_fraction"]) <= after_count <= before_count * (1 + policy["max_growth_fraction"])):
            raise ServiceNetworkError(f"Unexpected service prefix-count change: {current['id']}")
    return {"baseline": "previous-service-build", "warnings": []}


def parse_ripe_source(source: dict[str, Any], fetched: dict[str, tuple[Path, dict[str, Any]]]) -> tuple[list[Any], dict[str, Any]]:
    path, metadata = fetched[source["id"]]
    identity_path, identity_metadata = fetched[source["identity_source"]["id"]]
    response = json.loads(path.read_text(encoding="utf-8-sig"))
    identity_response = json.loads(identity_path.read_text(encoding="utf-8-sig"))
    if not isinstance(response, dict) or not isinstance(identity_response, dict):
        raise ServiceNetworkError("RIPE response must be an object")
    data, identity = response.get("data", {}), identity_response.get("data", {})
    if not isinstance(data, dict) or not isinstance(identity, dict):
        raise ServiceNetworkError("RIPE data must be an object")
    if (
        response.get("status") != "ok"
        or identity_response.get("status") != "ok"
        or str(data.get("resource")) != str(source["asn"])
        or str(identity.get("resource")) != str(source["asn"])
        or identity.get("holder") != source["expected_holder"]
        or identity.get("announced") is not True
        or data.get("types") != ["o"]
        or set(data.get("af", [])) != {"v4", "v6"}
        or data.get("list_prefixes") is not True
    ):
        raise ServiceNetworkError(f"RIPE resource or service identity verification failed: {source['id']}")
    # Fetch time is fixed in hashed metadata, making offline replay reproducible.
    for snapshot, evidence in ((data.get("query_time"), metadata), (identity.get("query_endtime"), identity_metadata)):
        if not isinstance(snapshot, str):
            raise ServiceNetworkError("RIPE snapshot time is missing")
        moment = dt.datetime.fromisoformat(snapshot)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=dt.UTC)
        age = (dt.datetime.fromisoformat(evidence["fetched_at"]) - moment).total_seconds() / 3600
        if not -1 <= age <= source["max_snapshot_age_hours"]:
            raise ServiceNetworkError(f"RIPE snapshot is stale or in the future: {source['id']}")
    values = []
    for af, version in (("v4", 4), ("v6", 6)):
        prefixes = data.get("prefixes", {}).get(af, {}).get("originating")
        count = data.get("counts", {}).get(af, {}).get("originating")
        if (
            not isinstance(prefixes, list)
            or type(count) is not int
            or count != len(prefixes)
            or any(not isinstance(p, str) or ipaddress.ip_network(p, strict=True).version != version for p in prefixes)
        ):
            raise ServiceNetworkError(f"RIPE prefix inventory is inconsistent: {source['id']}")
        values.extend(prefixes)
    networks, parsed = parse_networks(path, source, values=values)
    return networks, dict(parsed, asn=source["asn"], snapshot_at=data["query_time"], identity=dict(identity_metadata, holder=identity["holder"]))


def prepare_udp_sources(
    fetched: dict[str, tuple[Path, dict[str, Any]]],
    config: dict[str, Any],
    policy: dict[str, Any],
    previous: dict[str, Any] | None,
    fetch_errors: dict[str, str],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Networks of rule JSON files, limited to UDP-only rules; they have their own source baseline."""
    previous_udp: dict[str, Any] = (previous or {}).get("service_udp") or {}
    stats = []
    for source in config["sources"]:
        if source["id"] in fetched:
            path, fetched_metadata = fetched[source["id"]]
            _, parsed = parse_networks(path, source)
        elif source["id"] in fetch_errors and previous_udp.get("sources"):
            # Legacy snapshots contain only prefixes and cannot safely restore port restrictions.
            fetched_metadata = next((s for s in previous_udp["sources"] if s.get("id") == source["id"] and s.get("url") == source["url"]), {})
            if not fetched_metadata:
                raise ServiceNetworkError(f"No matching UDP snapshot for {source['id']}")
            _, parsed = _parse_udp_source(source, fetched_metadata.get("rules"))
        else:
            raise ServiceNetworkError(f"UDP service source is unavailable: {source['id']}")
        stats.append(dict(fetched_metadata, **parsed, service=source["service"], description=source["description"], reference=source["reference"]))
    return stats, dict(validate_previous_services(previous_udp, stats, policy), fetch_errors=dict(fetch_errors))


def prepare_services(
    fetched: dict[str, tuple[Path, dict[str, Any]]], config: dict[str, Any], previous: dict[str, Any] | None
) -> tuple[list[Any], dict[str, Any]]:
    if config.get("schema_version") != 1 or not config.get("sources"):
        raise ServiceNetworkError("Missing service source configuration")
    ids = [s["id"] for s in config["sources"]]
    if len(set(ids)) != len(ids):
        raise ServiceNetworkError("Duplicate service source ID")
    all_networks, stats = [], []
    for source in config["sources"]:
        path, fetched_metadata = fetched[source["id"]]
        if source["format"] == "ripe-ris-prefixes":
            networks, parsed = parse_ripe_source(source, fetched)
        else:
            networks, parsed = parse_networks(path, source)
        all_networks.extend(networks)
        stats.append(dict(fetched_metadata, **parsed, service=source["service"], description=source["description"], reference=source["reference"]))
    validation = validate_previous_services(previous, stats, config["validation"])
    networks = normalize_networks(all_networks)
    return networks, {"sources": stats, "validation": validation, "output": coverage(networks)}


def restore_services(
    previous: dict[str, Any] | None, config: dict[str, Any], max_stale_hours: float, now: dt.datetime | None = None
) -> tuple[list[Any], dict[str, Any]]:
    if not previous or not isinstance(previous.get("service_networks"), dict):
        raise ServiceNetworkError("Service download failed and no previous complete service set is available")
    previous_services = previous["service_networks"]
    built_at = dt.datetime.fromisoformat(previous["built_at"])
    current_time = now or dt.datetime.now(dt.UTC)
    age = (current_time - built_at).total_seconds() / 3600
    if not 0 <= age <= max_stale_hours:
        raise ServiceNetworkError("Previous complete service set is too old for stale fallback")
    old_sources = {source["id"]: source for source in previous_services.get("sources", [])}
    if set(old_sources) != {source["id"] for source in config["sources"]}:
        raise ServiceNetworkError("Service source composition changed; stale fallback is forbidden")
    all_networks, stats = [], []
    for source in config["sources"]:
        old = old_sources[source["id"]]
        if old.get("url") != source["url"]:
            raise ServiceNetworkError("Service source URL changed; stale fallback is forbidden")
        networks, _ = parse_networks(None, source, values=old["prefixes"])
        all_networks.extend(networks)
        stats.append(old)
    networks = normalize_networks(all_networks)
    return networks, {
        "sources": stats,
        "validation": {
            "baseline": "previous-service-data-stale",
            "warnings": [],
            "restored_from_built_at": previous["built_at"],
            "stale_hours": round(age, 2),
        },
        "output": coverage(networks),
    }

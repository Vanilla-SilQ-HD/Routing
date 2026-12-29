"""Build the service sets and the exact and broad IP registries independently."""

from __future__ import annotations

import datetime as dt
import ipaddress
from dataclasses import dataclass
from typing import Any

from .errors import BuildError
from .networks import normalize_networks, parse_networks, prepare_services, prepare_udp_sources, restore_services

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True)
class Services:
    networks: list[Network]
    manifest: dict[str, Any]
    udp_sources: list[dict[str, Any]]
    udp_networks: list[Network]
    udp_validation: dict[str, Any]
    udp_rules: list[dict[str, Any]]


def build_services(
    fetched: dict[str, Any],
    service_config: dict[str, Any],
    service_errors: dict[str, str],
    previous: dict[str, Any] | None,
    max_stale_hours: int,
) -> Services:
    udp_ids = {source["id"] for source in service_config["protocols"]["sources"]}
    udp_errors = {key: error for key, error in service_errors.items() if key in udp_ids}
    ip_errors = {key: error for key, error in service_errors.items() if key not in udp_ids}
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
    udp_rules = [rule for source in udp_sources for rule in source["rules"]]
    return Services(service_networks, service_manifest, udp_sources, udp_networks, udp_validation, udp_rules)


@dataclass(frozen=True)
class Registry:
    exact: list[Network]
    broad: list[Network]
    sources: list[dict[str, Any]]
    exact_validation: dict[str, Any]
    broad_validation: dict[str, Any]


def exact_networks(networks: Any) -> list[Any]:
    return sorted(set(networks), key=lambda n: (n.version, int(n.network_address), n.prefixlen))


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


def build_registry(
    fetched: dict[str, Any],
    registry_config: dict[str, Any],
    domain_registry_ips: list[tuple[Any, int]],
    previous: dict[str, Any] | None,
    policy: dict[str, Any],
) -> Registry:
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
    return Registry(registry_networks, registry_cidr_networks, registry_source_stats, registry_validation, registry_cidr_validation)

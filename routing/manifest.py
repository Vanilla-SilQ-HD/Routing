"""Describe validated inputs and compiled files in the release manifest."""

from __future__ import annotations

import collections
import os
import sys
import time
from pathlib import Path
from typing import Any

import idna

from .artifacts import Compiled, registry_output
from .build_domains import DomainResult
from .ip_sets import Registry, Services
from .networks import coverage
from .policy import EXCEPTIONS, PROFILE_TAGS, REGISTRY, SERVICES, VOICE, WIDE_CIDR
from .recipe import recipe_hashes
from .util import file_sha256


def _intersections(original_exact: dict[str, int], original_suffix: dict[str, int], sources_with_manual: list[dict[str, Any]]) -> list[dict[str, Any]]:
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
    return intersections


def create_manifest(
    root: Path,
    stage: Path,
    result: DomainResult,
    services: Services,
    registry: Registry,
    compiled: dict[str, Compiled],
    *,
    offline: bool,
    started: float,
    built_at: str,
) -> dict[str, Any]:
    domains, selected = result.sets, result.selected
    exact, suffix = domains.exact, domains.suffix
    core_exact, core_suffix = domains.core_exact, domains.core_suffix
    smart_exact, smart_suffix = domains.smart_exact, domains.smart_suffix
    original_exact, original_suffix = domains.original_exact, domains.original_suffix
    count, before_minimize = domains.count, domains.before_minimize
    stats, total_conditions, skipped = selected.stats, selected.total_conditions, selected.skipped
    sources_with_manual, core_excluded = result.sources, selected.core_excluded
    domain_diff = result.changes
    full = compiled[PROFILE_TAGS["full"]]
    compact = compiled[PROFILE_TAGS["compact"]]
    smart = compiled[PROFILE_TAGS["smart"]]
    ip, udp = compiled[SERVICES], compiled[VOICE]
    direct = compiled[EXCEPTIONS]
    exact_ips, broad = compiled[REGISTRY], compiled[WIDE_CIDR]
    service_manifest = dict(services.manifest, compiler=ip.compiler, output=dict(services.manifest["output"], srs_bytes=ip.srs_bytes))
    udp_output = {**coverage(services.udp_networks), "srs_bytes": udp.srs_bytes}
    config_hashes = recipe_hashes(root)
    intersections = _intersections(original_exact, original_suffix, sources_with_manual)
    exact_output = registry_output(registry.exact, exact_ips)
    broad_output = registry_output(registry.broad, broad)
    core_output = {
        "total_conditions": len(core_exact) + len(core_suffix),
        "exact": len(core_exact),
        "suffix": len(core_suffix),
        "source_ids": [s["id"] for s in result.sources if s["id"] not in core_excluded],
        "srs_bytes": compact.srs_bytes,
    }
    smart_output = {
        "total_conditions": len(smart_exact) + len(smart_suffix),
        "exact": len(smart_exact),
        "suffix": len(smart_suffix),
        "popularity_source": result.popularity_id,
        "popular_domains": len(domains.popular),
        "srs_bytes": smart.srs_bytes,
    }
    output_files = [path.name for path in stage.iterdir() if path.is_file()]
    return {
        "schema_version": 1,
        "built_at": built_at,
        "offline_replay": offline,
        "sources": stats,
        "public_suffix_list": result.psl,
        "service_networks": service_manifest,
        "service_udp": {
            "sources": services.udp_sources,
            "validation": services.udp_validation,
            "output": udp_output,
            "compiler": udp.compiler,
        },
        "core": {"output": core_output, "compiler": compact.compiler},
        "smart": {"output": smart_output, "compiler": smart.compiler},
        "registry_ip": {
            "sources": [{"id": s["id"], "ip_addresses": s["ip_addresses"]} for s in stats if s["ip_addresses"]]
            + [{key: value for key, value in source.items() if key not in {"prefixes", "raw_prefixes"}} for source in registry.sources],
            "output": exact_output,
            "validation": registry.exact_validation,
            "compiler": exact_ips.compiler,
        },
        "registry_cidr": {
            "sources": registry.sources,
            "output": broad_output,
            "validation": registry.broad_validation,
            "compiler": broad.compiler,
        },
        "direct_exceptions": {
            "rules": result.direct.records,
            "compiler": direct.compiler,
            "output": {
                "total_conditions": len(result.direct.records),
                "prefixes": [str(n) for n in result.direct.networks],
                "srs_bytes": direct.srs_bytes,
            },
        },
        "manual_vpn": {"rules": result.manual},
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
        "compiler": full.compiler,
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
            "srs_bytes": full.srs_bytes,
            "files": {name: file_sha256(stage / name) for name in output_files},
        },
        "validation": result.validation,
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

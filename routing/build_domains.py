"""Prepare the three domain profiles and validate their coverage before compilation."""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network
from pathlib import Path
from typing import Any

from .changes import make_domain_diff, validate_previous
from .domains import PublicSuffixes
from .errors import BuildError
from .inputs import Configs
from .networks import normalize_networks
from .parsers import parse_popularity, parse_source, read_manual_rules
from .pipeline import DomainPolicy, DomainSets, ParsedDomains, apply_policy, minimize_domains, parse_domains
from .util import read_json

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Exceptions:
    exact: dict[str, Any]
    suffix: dict[str, Any]
    networks: list[IPv4Network | IPv6Network]
    records: list[dict[str, Any]]


@dataclass(frozen=True)
class DomainResult:
    parsed: ParsedDomains
    selected: DomainPolicy
    sets: DomainSets
    sources: list[dict[str, Any]]
    psl: dict[str, Any]
    popularity_id: str
    manual: list[dict[str, Any]]
    direct: Exceptions
    validation: dict[str, Any]
    changes: dict[str, Any]


def build_domains(
    root: Path,
    configs: Configs,
    fetched: dict[str, Any],
    previous: dict[str, Any] | None,
    previous_rules_path: Path | None,
    *,
    allow_large_change: bool,
    allow_source_drop: bool,
) -> DomainResult:
    sources_config = configs["sources_config"]
    policy = configs["policy"]
    popularity_config = configs["popularity_config"]
    sources = configs["sources"]
    psl_source = configs["psl_source"]
    popularity_source = configs["popularity_source"]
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
    sources_with_manual = [*sources, {"id": "manual-vpn"}]
    logger.info("Smart set: %s conditions (Compact %s, popular Full rules promoted)", len(smart_exact) + len(smart_suffix), len(core_exact) + len(core_suffix))
    validation = validate_previous(
        previous,
        selected.stats,
        domains.count,
        policy,
        allow_large_change=allow_large_change,
        allow_source_drop=allow_source_drop,
        exact=exact,
        suffix=suffix,
        cache=root / "cache/sources",
    )
    if review_warnings:
        validation.setdefault("warnings", []).extend(review_warnings)
        logger.warning("Direct exception review: %s", "; ".join(review_warnings))
    previous_rules = read_json(previous_rules_path) if previous_rules_path else None
    domain_diff = make_domain_diff(previous_rules, exact, suffix, original_exact, original_suffix, sources_with_manual)
    return DomainResult(
        parsed=parsed_domains,
        selected=selected,
        sets=domains,
        sources=sources_with_manual,
        psl=dict(fetched[psl_source["id"]][1], parsed_rules=psl.count),
        popularity_id=popularity_source["id"],
        manual=manual_records,
        direct=Exceptions(direct_exact, direct_suffix, normalize_networks(direct_ip_rules), direct_records),
        validation=validation,
        changes=domain_diff,
    )

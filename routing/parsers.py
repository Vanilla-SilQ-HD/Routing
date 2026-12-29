"""Parse domain sources, popularity data and the two manual rule lists."""

from __future__ import annotations

import collections
import datetime as dt
import ipaddress
from pathlib import Path
from typing import Any

from .domains import PublicSuffixes, normalize_domain
from .errors import BuildError
from .util import read_json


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

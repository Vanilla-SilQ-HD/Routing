"""Build-time regression checks and examples for Pages, using the CLI's decision engine."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict
from typing import Any

from .datasets import PRESET_FILES
from .decisions import Decision, Destination, RuleSet, decide
from .domains import parents
from .pipeline import DomainSets
from .policy import EXCEPTIONS, PROFILE_TAGS


def _probe(dest: Destination, rules: Mapping[str, RuleSet], expected: str | None, sources: list[str] | None = None) -> dict[str, Any]:
    profiles = {profile: decide(dest, rules, profile=profile) for profile in PROFILE_TAGS}
    full = profiles["full"]
    base = Decision(tuple(m for m in full.matches if m.tag != EXCEPTIONS))
    direct = next((m for m in full.matches if m.tag == EXCEPTIONS), None)
    if expected is not None and full.decision != expected:
        raise ValueError(f"Probe regression for {dest.domain or dest.ip}: expected {expected}, got {full.decision}")
    if profiles["compact"].decision == "VPN" and profiles["smart"].decision != "VPN":
        raise ValueError(f"Smart probe regression for {dest.domain or dest.ip}: Compact routes to VPN but Smart does not")
    return {
        **{key: value for key, value in asdict(dest).items() if value is not None},
        "base_decision": base.decision,
        "final_decision": full.decision,
        "expected": expected,
        "matched_type": full.winner.kind if full.winner else None,
        "matched_rule": full.winner.value if full.winner else None,
        "direct_exception": direct.value if direct else None,
        "sources": sources if sources is not None else [PRESET_FILES[m.tag].removesuffix(".srs") for m in base.matches],
        "profiles": {key: value.trace() for key, value in profiles.items()},
    }


def check_probes(config: dict[str, Any], rules: Mapping[str, RuleSet], domains: DomainSets, sources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Evaluate the default policy, with optional ru-direct and broad CIDRs disabled."""
    expectations = config.get("expectations", {})
    ip_expectations = config.get("ip_expectations", {})
    if set(expectations) - set(config["domains"]) or set(ip_expectations) - set(config.get("ips", [])):
        raise ValueError("Probe expectation without a matching domain or IP")
    probes = []
    for value in config["domains"]:
        dest = Destination(domain=value)
        name = dest.domain or value
        mask = domains.original_exact.get(name, 0) | domains.original_suffix.get(name, 0)
        for parent in parents(name):
            mask |= domains.original_suffix.get(parent, 0)
        ids = [source["id"] for i, source in enumerate(sources) if mask & (1 << i)]
        probes.append(_probe(dest, rules, expectations.get(value), ids))
    for ip in config.get("ips", []):
        probes.append(_probe(Destination(ip=ip), rules, ip_expectations.get(ip)))
    for sample in config.get("connections", []):
        dest = Destination(ip=sample["ip"], network=sample["network"], port=sample["port"])
        probes.append(_probe(dest, rules, sample.get("expected")))
    return probes

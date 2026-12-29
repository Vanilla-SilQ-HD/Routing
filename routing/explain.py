"""Explain the project's routing rules for a domain, an IP address, or both, entirely offline."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import sys
from pathlib import Path
from typing import Any

if str(Path(__file__).resolve().parents[1]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from routing.datasets import PRESET_FILES, RU_DIRECT_RULESETS
from routing.decisions import Destination, Prefixes, RuleSet, UDPGroup, applicable, decide
from routing.domains import normalize_domain
from routing.policy import EXCEPTIONS, PROFILE_TAGS, RU_DIRECT_TIERS, VOICE, routes


def _values(rule: dict[str, Any], key: str) -> list[str]:
    values = rule.get(key, [])
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, list) or not all(isinstance(item, str) and item for item in values):
        raise ValueError(f"Invalid {key} in rule set")
    return values


def parse_rules(raw: bytes, *, voice: bool = False, external: bool = False) -> RuleSet:
    """Only accept the flat rule types we can explain. Never drop an unknown condition."""
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get("version") not in (1, 2, 3) or not isinstance(data.get("rules"), list):
        raise ValueError("Expected a sing-box JSON rule set")
    rules = data["rules"]
    if any(not isinstance(rule, dict) for rule in rules):
        raise ValueError("Malformed rule")
    if voice:
        return RuleSet(udp=tuple(UDPGroup.parse(rule) for rule in rules))
    exact: set[str] = set()
    suffix: set[str] = set()
    networks: list[str] = []
    for rule in rules:
        if set(rule) - {"domain", "domain_suffix", "ip_cidr"}:
            raise ValueError("Unsupported conditions. Only domain, domain_suffix and ip_cidr are supported for this rule set")
        for key, target in (("domain", exact), ("domain_suffix", suffix)):
            names = _values(rule, key)
            if external:
                # Reject leading dots and wildcard syntax instead of changing their meaning.
                target.update(normalize_domain(name) for name in names)
            else:
                target.update(names)
        networks.extend(_values(rule, "ip_cidr"))
    if external and not (exact or suffix or networks):
        raise ValueError("Empty ru-direct rule set")
    return RuleSet(exact, suffix, Prefixes(ipaddress.ip_network(value) for value in networks) if networks else None)


def load_rules(path: Path) -> dict[str, set[str]]:
    """Compatibility helper for callers that only need the domain lists."""
    rules = parse_rules(path.read_bytes())
    return {"domain": set(rules.exact), "domain_suffix": set(rules.suffix)}


def _read(path: Path, hashes: dict[str, str] | None) -> bytes:
    raw = path.read_bytes()
    if hashes is not None and hashlib.sha256(raw).hexdigest() != hashes.get(path.name):
        raise ValueError(f"{path.name} does not match the SHA-256 in manifest.json")
    return raw


def _source_info(build_dir: Path, name: str, hashes: dict[str, str] | None) -> dict[str, Any]:
    path = build_dir / "probes.json"
    if path.is_file():
        probes = json.loads(_read(path, hashes))
        if isinstance(probes, list):
            for entry in probes:
                if isinstance(entry, dict) and entry.get("domain") == name and entry.get("sources"):
                    return {"source_attribution": "probe", "sources": entry["sources"]}
    return {"source_attribution": "unavailable"}


def explain(
    build_dir: Path,
    domain: str | None = None,
    *,
    ip: str | None = None,
    network: str | None = None,
    port: int | None = None,
    profile: str = "full",
    voice: bool = True,
    wide_cidr: bool = False,
    ru_direct: Path | None = None,
    ru_direct_tier: str | None = None,
) -> dict[str, Any]:
    if domain and ip is None:
        try:
            ipaddress.ip_address(domain)
        except ValueError:
            pass
        else:
            ip, domain = domain, None
    dest = Destination(domain, ip, network, port)
    if ru_direct_tier is not None and not ru_direct:
        raise ValueError("Provide the local ru-direct JSON with --ru-direct")
    tier = (ru_direct_tier or "lite") if ru_direct else None
    groups = routes(profile, voice=voice, ru_direct=tier, wide_cidr=wide_cidr)
    manifest = json.loads((build_dir / "manifest.json").read_bytes())
    hashes = manifest.get("output", {}).get("files")
    tags = {tag for group in groups for tag in group.tags if applicable(tag, dest)}
    if dest.domain:
        tags.update(PROFILE_TAGS.values())
    rules = {
        tag: parse_rules(_read(build_dir / Path(PRESET_FILES[tag]).with_suffix(".json"), hashes), voice=tag == VOICE)
        for tag in sorted(tags)
        if tag in PRESET_FILES
    }
    result: dict[str, Any] = {
        "domain": dest.domain,
        "ip": dest.ip,
        "network": network,
        "port": port,
        "profile": profile,
        "voice": voice,
        "wide_cidr": wide_cidr,
        "built_at": manifest.get("built_at"),
        "ru_direct": None,
        "unknown": [key for key, value in (("domain", dest.domain), ("ip", dest.ip), ("network", network), ("port", port)) if value is None],
    }
    if ru_direct and tier:
        tag = "routing-ru-direct-" + tier
        raw = ru_direct.read_bytes()
        rules[tag] = parse_rules(raw, external=True)
        result["ru_direct"] = {
            "tier": tier,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "checked_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
            "reference_url": RU_DIRECT_RULESETS[tag].removesuffix(".srs") + ".json",
        }

    for label in PROFILE_TAGS:
        trace = decide(dest, rules, profile=label, voice=voice, wide_cidr=wide_cidr, ru_direct=tier)
        result[label] = trace.decision if trace.winner else "not-covered"
        if label == profile:
            result.update(trace.trace())
            match = trace.winner
            if not match:
                result["reason"] = "no-rule-matches; default route is Direct"
                continue
            result.update(matched_rule=match.value, matched_type=match.kind)
            if match.tag == EXCEPTIONS:
                result["reason"] = "direct-exception"
                for record in manifest.get("direct_exceptions", {}).get("rules", []):
                    if record.get("domain") == match.value and record.get("kind", match.kind) == match.kind:
                        result["exception"] = {"reason": record.get("reason"), "review_after": record.get("review_after")}
            elif dest.domain and match.tag in PROFILE_TAGS.values():
                result.update(_source_info(build_dir, dest.domain, hashes))
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("domain", nargs="?", help="Domain or IP address")
    parser.add_argument("--ip", help="Destination IP when known, with or without a domain")
    parser.add_argument("--network", "--protocol", choices=("tcp", "udp"), type=str.lower)
    parser.add_argument("--port", type=int, help="Destination port")
    parser.add_argument("--profile", choices=PROFILE_TAGS, default="full", type=str.lower)
    parser.add_argument("--no-voice", action="store_true", help="Skip Discord Voice rules")
    parser.add_argument("--wide-cidr", action="store_true", help="Include optional broad registry prefixes")
    parser.add_argument("--ru-direct", type=Path, help="Local sing-box JSON for the selected ru-direct tier")
    parser.add_argument("--ru-direct-tier", choices=RU_DIRECT_TIERS, help="Label the local snapshot (default lite)")
    parser.add_argument("--build-dir", type=Path, default=Path("dist"), help="Directory with manifest.json and the per-set JSON files")
    parser.add_argument("--json", action="store_true", help="Print the raw JSON result")
    args = parser.parse_args()
    try:
        result = explain(
            args.build_dir,
            args.domain,
            ip=args.ip,
            network=args.network,
            port=args.port,
            profile=args.profile,
            voice=not args.no_voice,
            wide_cidr=args.wide_cidr,
            ru_direct=args.ru_direct,
            ru_direct_tier=args.ru_direct_tier,
        )
    except (OSError, ValueError, KeyError) as exc:
        parser.error(str(exc))
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return
    target = " · ".join(str(result[key]) for key in ("domain", "ip", "network", "port") if result[key] is not None)
    print(f"{target} → {result['decision']} · {result['profile'].title()}")
    for i, match in enumerate(result["matches"], 1):
        ports = f" · UDP {match['port_range']}" if match["port_range"] else ""
        print(f"{i}. {match['tag']} → {match['decision']} · {match['kind']} {match['value']}{ports}" + (" (выбрано)" if i == 1 else ""))
    if not result["matches"]:
        print("Совпадений нет. Действует маршрут по умолчанию.")
    if result.get("exception"):
        print(f"{result['exception']['reason']} (пересмотр {result['exception']['review_after']})")
    if result.get("sources"):
        print("Источники домена в Full · " + ", ".join(result["sources"]))
    if result["ru_direct"]:
        print(f"ru-direct {result['ru_direct']['tier']} · SHA-256 {result['ru_direct']['sha256']}")
    if result["unknown"]:
        print("Не указаны " + ", ".join(result["unknown"]))
    print(f"Сборка {result['built_at']}. Учитываются только указанные данные и правила проекта.")


if __name__ == "__main__":
    main()

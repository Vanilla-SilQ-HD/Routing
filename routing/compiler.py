"""Compile, decompile and check each rule set with the pinned sing-box executable."""

from __future__ import annotations

import ipaddress
import subprocess
from pathlib import Path
from typing import Any

from .errors import BuildError
from .networks import normalize_networks, udp_rule
from .util import file_sha256, read_json, write_json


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

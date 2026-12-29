"""Advisory comparison with ru-direct Lite. Never feed an observation into the build."""

from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import os
import subprocess
import tempfile
import urllib.request
from itertools import chain
from pathlib import Path
from typing import Any

from .datasets import PRESET_FILES, RU_DIRECT_RULESETS
from .decisions import RuleSet
from .domains import match_rule, parents
from .errors import RoutingError
from .explain import parse_rules
from .net import HTTPSRedirect
from .policy import PROFILE_TAGS, REGISTRY
from .util import json_bytes

SRS_URL = RU_DIRECT_RULESETS["routing-ru-direct-lite"]
JSON_URL = SRS_URL.removesuffix(".srs") + ".json"
DOWNLOAD_LIMIT = 4 * 1024 * 1024


def _download(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "Routing-Lite-Monitor/1"})
    with urllib.request.build_opener(HTTPSRedirect()).open(request, timeout=30) as response:
        payload: bytes = response.read(DOWNLOAD_LIMIT + 1)
    if not payload or len(payload) > DOWNLOAD_LIMIT:
        raise ValueError("Invalid Lite download size")
    return payload


def verified_lite(compiler: Path) -> tuple[RuleSet, str, str]:
    """The JSON and the client-facing binary must describe the same upstream snapshot."""
    data = _download(JSON_URL)
    rules = parse_rules(data, external=True)
    if not (rules.exact or rules.suffix) or rules.prefixes is None:
        raise ValueError("Lite must include both domain and network rules")
    binary = _download(SRS_URL)
    with tempfile.TemporaryDirectory() as folder:
        source, compiled = Path(folder) / "lite.json", Path(folder) / "lite.srs"
        source.write_bytes(data)
        subprocess.run(
            [str(compiler), "rule-set", "compile", "--output", str(compiled), str(source)],
            check=True,
            capture_output=True,
            timeout=60,
            env={key: value for key, value in os.environ.items() if key not in {"GLOBALPING_TOKEN", "GITHUB_TOKEN"}},
        )
        if compiled.read_bytes() != binary:
            raise ValueError("The published Lite binary does not match the compiled JSON")
    return rules, hashlib.sha256(binary).hexdigest(), hashlib.sha256(data).hexdigest()


def domain_overlap(lite: RuleSet, vpn: RuleSet) -> set[str]:
    """Count each Lite condition once, including a VPN child inside a broader Lite suffix."""
    hits = {"full:" + name for name in lite.exact if match_rule(name, vpn.exact, vpn.suffix)}
    remaining = set(lite.suffix)
    for name in lite.suffix:
        if match_rule(name, vpn.exact, vpn.suffix):
            remaining.remove(name)
    if remaining:
        for name in chain(vpn.exact, vpn.suffix):
            remaining.difference_update(parents(name))
            if not remaining:
                break
    hits.update("domain:" + name for name in lite.suffix if name not in remaining)
    return hits


def overlaps(build: Path, lite: RuleSet) -> dict[str, set[str]]:
    hashes = json.loads((build / "manifest.json").read_bytes())["output"]["files"]

    def read(name: str) -> bytes:
        data = (build / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != hashes[name]:
            raise ValueError(f"Unverified release file: {name}")
        return data

    metrics = {}
    for profile, tag in PROFILE_TAGS.items():
        rules = parse_rules(read(PRESET_FILES[tag].replace(".srs", ".json")))
        metrics[profile] = domain_overlap(lite, rules)
    manual = json.loads(read("manual-rules.json"))["vpn"]
    manual_rules = RuleSet(
        {entry["domain"] for entry in manual if entry["kind"] == "domain"},
        {entry["domain"] for entry in manual if entry["kind"] == "domain_suffix"},
    )
    metrics["manual"] = domain_overlap(lite, manual_rules)
    addresses = set()
    if lite.prefixes is None:
        raise ValueError("Lite network list is missing")
    for rule in json.loads(read(PRESET_FILES[REGISTRY].replace(".srs", ".json")))["rules"]:
        for cidr in rule["ip_cidr"]:
            network = ipaddress.ip_network(cidr)
            if network.num_addresses != 1:
                raise ValueError("The exact registry contains a broad range")
            if lite.prefixes.match(network.network_address):
                addresses.add(str(network.network_address))
    metrics["registry"] = addresses
    return metrics


def observe(build: Path, tag: str, compiler: Path, previous: dict[str, Any] | None, checked_at: str) -> dict[str, Any]:
    now = dt.datetime.fromisoformat(checked_at)
    observation: dict[str, Any] = {"checked_at": checked_at, "url": SRS_URL, "json_url": JSON_URL, "snapshot": previous}
    try:
        lite, digest, source_digest = verified_lite(compiler)
        metrics = {}
        for label, values in overlaps(build, lite).items():
            identity = hashlib.sha256(json_bytes(sorted(values))).hexdigest()
            older = previous["metrics"][label] if previous else None
            metrics[label] = {
                "count": len(values),
                "sha256": identity,
                "delta": len(values) - older["count"] if older else None,
                "changed": identity != older["sha256"] if older else None,
            }
        observation["snapshot"] = {
            "observed_at": now.isoformat(timespec="seconds"),
            "release": tag,
            "sha256": digest,
            "json_sha256": source_digest,
            "metrics": metrics,
        }
        observation["status"] = "verified"
    except (OSError, ValueError, KeyError, TypeError, RoutingError, subprocess.SubprocessError) as exc:
        observation["status"] = "stale" if previous else "unavailable"
        observation["error"] = type(exc).__name__
    return observation

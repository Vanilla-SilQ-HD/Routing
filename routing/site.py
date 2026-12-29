"""Assemble the small connection page from the same rules as the clients and the build."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from .awg import release_base
from .clients import example
from .datasets import PRESET_FILES
from .domain_shards import integrity_hash, profile_directory, write_domain_shards
from .policy import EXCEPTIONS, PROFILE_TAGS, REGISTRY, SERVICES, VOICE, WIDE_CIDR

WEB = Path(__file__).resolve().parent / "web"
MAX_START_BYTES = 100 * 1024
EXAMPLES = {"chatgpt.com", "1.1.1.1", "83.166.254.184", "162.158.0.1"}


def _sample(probe: dict[str, Any]) -> dict[str, Any]:
    target = probe.get("domain") or probe["ip"]
    if "network" in probe:
        target += f" · {probe['network'].upper()}/{probe['port']}"
    return {"target": target, "profiles": probe["profiles"]}


def prepare_start(build: Path, dest: Path, web: Path = WEB) -> None:
    manifest = json.loads((build / "manifest.json").read_bytes())
    repo = manifest["environment"]["repository"]
    base = release_base(repo)
    probes = json.loads((build / "probes.json").read_bytes())
    samples = [_sample(p) for p in probes if (p.get("domain") or p.get("ip")) in EXAMPLES and "profiles" in p]
    profiles = {}
    for profile, tag in PROFILE_TAGS.items():
        name = PRESET_FILES[tag].removesuffix(".srs")
        directory = profile_directory(profile)
        source = build / (name + ".json")
        index = write_domain_shards(source, dest / directory)
        digest = manifest["output"]["files"][source.name]
        if index["source_sha256"] != digest:
            raise ValueError(f"Domain lookup source differs from the release manifest: {source.name}")
        config = example(profile, tun=False, repository=repo, wide_cidr=True)
        profiles[profile] = {
            "tag": tag,
            "base": directory + "/",
            "sha256": digest,
            "indexIntegrity": integrity_hash((dest / directory / "index.json").read_bytes()),
            "route": config["route"],
            "dns": config["dns"],
        }
    domains = [
        {"domain": record["domain"], "kind": record["kind"]}
        for record in manifest["direct_exceptions"]["rules"]
        if record["kind"] in {"domain", "domain_suffix"}
    ]
    data = {
        "profiles": profiles,
        "samples": samples,
        "exceptions": domains,
        "directTag": EXCEPTIONS,
        "base": base,
        "version": manifest["built_at"],
        "options": {VOICE: "voice", "routing-ru-direct-lite": "lite", WIDE_CIDR: "wide"},
        "labels": {
            VOICE: "Discord Voice",
            EXCEPTIONS: "Direct-исключения",
            SERVICES: "сети приложений",
            "routing-ru-direct-lite": "ru-direct Lite",
            REGISTRY: "Точные IP",
            WIDE_CIDR: "Широкие сети",
        },
    }
    template = (web / "start.html").read_text(encoding="utf-8")
    page = template.replace("{{repo}}", html.escape(repo)).replace(
        "{{data}}", json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c")
    )
    styles = (web / "start.css").read_bytes()
    script = (web / "lookup.js").read_bytes() + b"\n" + (web / "start.js").read_bytes()
    if len(page.encode()) + len(styles) + len(script) > MAX_START_BYTES:
        raise ValueError("The setup page exceeds 100 KiB of HTML, CSS and JavaScript")
    (dest / "start.css").write_bytes(styles)
    (dest / "start.js").write_bytes(script)
    (dest / "index.html").write_bytes(page.encode())

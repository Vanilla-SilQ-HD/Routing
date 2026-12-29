"""Orchestrate the build, promoting outputs and source evidence only after every check."""

from __future__ import annotations

import argparse
import json
import logging
import os
import tempfile
import time
from pathlib import Path

from .artifacts import Writer, finish
from .awg import make_catalog, make_presets, release_base
from .build_domains import build_domains
from .changes import _snapshot_name, _write_domain_snapshot, read_previous
from .decisions import Prefixes, RuleSet, UDPGroup
from .errors import BuildError
from .inputs import DEFAULT_NETWORK, fetch_inputs, load_configs, prune_cache
from .ip_sets import build_registry, build_services
from .manifest import create_manifest
from .policy import EXCEPTIONS, PROFILE_TAGS, REGISTRY, SERVICES, VOICE, WIDE_CIDR
from .probes import check_probes
from .report import make_report
from .util import read_json, utc_now, write_json

logger = logging.getLogger(__name__)


def build(args: argparse.Namespace) -> None:
    started = time.monotonic()
    root = Path(args.root).resolve()
    configs = load_configs(root)
    service_config = configs["service_config"]
    registry_config = configs["registry_config"]
    registry_ids = {source["id"] for source in registry_config["sources"]}
    policy = configs["policy"]
    domain_inputs = configs["domain_inputs"]
    all_sources = configs["all_sources"]
    previous_rules_path = Path(args.previous_rules) if getattr(args, "previous_rules", None) else None
    previous = None
    if args.previous:
        previous_rules_path = previous_rules_path or Path(args.previous).with_name("blocked-domains.json")
        previous = read_previous(Path(args.previous), previous_rules_path)
    cache = root / "cache/sources"
    if not args.offline:
        logger.info(
            "Cache maintenance: %s",
            prune_cache(cache, max_age_days=getattr(args, "cache_max_age_days", 30), max_bytes=getattr(args, "cache_max_bytes", 1024**3)),
        )
    network = policy.get("network", DEFAULT_NETWORK)
    max_workers = getattr(args, "max_workers", None) or int(network.get("max_workers", 3))
    fetched, service_errors = fetch_inputs(all_sources, domain_inputs, cache, args.offline, network, max_workers, registry_ids)
    if args.fetch_only:
        if service_errors:
            raise BuildError(f"Cannot cache every service input: {service_errors}")
        logger.info("All required public inputs cached and hashed. No compilation performed.")
        return
    if service_errors and args.offline:
        raise BuildError(f"Offline replay is missing service inputs: {sorted(service_errors)}")
    if registry_ids & service_errors.keys():
        raise BuildError(f"Registry IP download failed: {service_errors}")
    services = build_services(fetched, service_config, service_errors, previous, policy["validation"]["max_service_stale_hours"])
    result = build_domains(
        root,
        configs,
        fetched,
        previous,
        previous_rules_path,
        allow_large_change=getattr(args, "allow_large_change", False),
        allow_source_drop=getattr(args, "allow_source_drop", False),
    )
    registry = build_registry(fetched, registry_config, result.selected.registry_ips, previous, policy)
    domains, direct = result.sets, result.direct
    try:
        probes = check_probes(
            read_json(root / "config/probes.json"),
            {
                PROFILE_TAGS["full"]: RuleSet(domains.exact, domains.suffix),
                PROFILE_TAGS["compact"]: RuleSet(domains.core_exact, domains.core_suffix),
                PROFILE_TAGS["smart"]: RuleSet(domains.smart_exact, domains.smart_suffix),
                EXCEPTIONS: RuleSet(direct.exact, direct.suffix, Prefixes(direct.networks)),
                SERVICES: RuleSet(prefixes=Prefixes(services.networks)),
                VOICE: RuleSet(udp=tuple(UDPGroup.parse(rule) for rule in services.udp_rules)),
                REGISTRY: RuleSet(prefixes=Prefixes(registry.exact)),
            },
            domains,
            result.sources,
        )
    except ValueError as exc:
        raise BuildError(str(exc)) from exc
    lock = read_json(root / "config/tools-lock.json")
    compiler = Path(args.sing_box).resolve() if args.sing_box else root / ".tools" / ("sing-box.exe" if os.name == "nt" else "sing-box")
    if not compiler.is_file():
        raise BuildError("Compiler missing. Run scripts/install_tools.py first.")
    target = Path(args.output).resolve() if args.output else root / "dist"
    if target.exists() and any(target.iterdir()):
        raise BuildError(f"Output is not empty; refusing to overwrite a previous build: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    with (
        tempfile.TemporaryDirectory(prefix=".rules-candidate-", dir=target.parent) as temporary,
        tempfile.TemporaryDirectory(prefix=".domains-", dir=cache) as snapshots,
    ):
        stage = Path(temporary)
        writer = Writer(stage, compiler, lock["source_format_version"], lock["sing_box_version"])
        compiled = {
            PROFILE_TAGS["full"]: writer.domains(PROFILE_TAGS["full"], domains.exact, domains.suffix),
            PROFILE_TAGS["compact"]: writer.domains(PROFILE_TAGS["compact"], domains.core_exact, domains.core_suffix),
            PROFILE_TAGS["smart"]: writer.domains(PROFILE_TAGS["smart"], domains.smart_exact, domains.smart_suffix),
            VOICE: writer.networks(VOICE, services.udp_networks, udp_rules=services.udp_rules),
            SERVICES: writer.networks(SERVICES, services.networks),
            REGISTRY: writer.networks(REGISTRY, registry.exact),
            WIDE_CIDR: writer.networks(WIDE_CIDR, registry.broad),
            EXCEPTIONS: writer.domains(EXCEPTIONS, direct.exact, direct.suffix, direct.networks),
        }
        exclusions = result.selected.exclusions
        excluded = [exclusions[key] for key in sorted(exclusions)]
        write_json(stage / "excluded.json", excluded)
        write_json(stage / "probes.json", probes)
        write_json(stage / "domain-changes.json", result.changes)
        write_json(stage / "manual-rules.json", {"vpn": result.manual, "direct_exceptions": direct.records})
        built_at = utc_now()
        repository = os.environ.get("GITHUB_REPOSITORY", "Vanilla-SilQ-HD/Routing")
        base_url = release_base(repository)
        write_json(stage / "catalog.json", make_catalog(base_url, built_at))
        write_json(stage / "presets.user.json", make_presets(base_url))
        write_json(stage / "status.json", {"schemaVersion": 1, "label": "domains", "message": f"{domains.count:,}".replace(",", " "), "color": "brightgreen"})
        write_json(stage / "updated.json", {"schemaVersion": 1, "label": "updated", "message": built_at.replace("T", " "), "color": "blue"})
        for item, metadata in zip(result.parsed.sources, result.selected.stats, strict=True):
            path = Path(snapshots) / _snapshot_name(item.source["id"], result.validation)
            metadata["domain_snapshot_sha256"] = _write_domain_snapshot(path, item, exclusions)
        manifest = create_manifest(root, stage, result, services, registry, compiled, offline=args.offline, started=started, built_at=built_at)
        finish(stage, manifest, make_report(manifest, excluded, probes))
        if target.exists():
            target.rmdir()
        stage.rename(target)
        for path in Path(snapshots).iterdir():
            path.replace(cache / path.name)
    logger.info(
        json.dumps(
            {
                "output": str(target),
                "domains": domains.count,
                "service_networks": manifest["service_networks"]["output"],
                "registry_ip": manifest["registry_ip"]["output"],
                "direct_exceptions": len(direct.records),
                "srs_bytes": manifest["output"]["srs_bytes"],
                "excluded_broad_conditions": len(excluded),
                "validation": manifest["compiler"],
            },
            ensure_ascii=False,
        )
    )

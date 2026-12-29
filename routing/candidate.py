"""Validate the build inventory, provenance and release gates without network access."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

from .awg import validate_outputs as validate_awg_outputs
from .datasets import DATASETS
from .networks import ServiceNetworkError, service_snapshot_age
from .recipe import recipe_hashes
from .release import BUILD_FILES, PublishError, parse_checksums
from .util import file_sha256


def verify_compiler(compiler: Any, lock: dict[str, Any]) -> None:
    if (
        not isinstance(compiler, dict)
        or compiler.get("version") != "sing-box version " + lock["sing_box_version"]
        or compiler.get("source_format_version") != lock["source_format_version"]
        or compiler.get("roundtrip") != "passed"
        or compiler.get("sing_box_check") != "passed"
        or compiler.get("network_service_started") is not False
    ):
        raise PublishError("Compiler validation is missing or failed")


def verify_service_snapshot(service: dict[str, Any], built_at: str, max_stale_hours: float) -> None:
    validation = service.get("validation")
    if not isinstance(validation, dict) or validation.get("warnings") != []:
        raise PublishError("Service snapshot validation is missing or has unresolved warnings")
    baseline = validation.get("baseline")
    errors = validation.get("fetch_errors", {})
    if baseline in {"first-service-build", "previous-service-build"} and errors == {}:
        return
    age = validation.get("stale_hours")
    if (
        baseline != "previous-service-data-stale"
        or not isinstance(errors, dict)
        or not errors
        or not isinstance(age, int | float)
        or isinstance(age, bool)
        or not 0 <= age <= max_stale_hours
    ):
        raise PublishError("Invalid service baseline or incomplete fallback evidence")
    # The snapshot may have expired between compilation and publication.
    try:
        service_snapshot_age(validation.get("restored_from_built_at"), built_at, max_stale_hours)
    except ServiceNetworkError as exc:
        raise PublishError(str(exc)) from exc


def _verify_binaries(manifest: dict[str, Any], directory: Path, lock: dict[str, Any]) -> None:
    for dataset in DATASETS:
        section = manifest if dataset.manifest_key is None else manifest.get(dataset.manifest_key)
        if not isinstance(section, dict) or not isinstance(section.get("output"), dict):
            raise PublishError(f"Missing output metadata for {dataset.name}")
        verify_compiler(section.get("compiler"), lock)
        size = section["output"].get("srs_bytes")
        if type(size) is not int or size < 1 or size != (directory / (dataset.name + ".srs")).stat().st_size:
            raise PublishError(f"Unexpected binary size for {dataset.name}")


def _verify_domains(manifest: dict[str, Any]) -> None:
    for key, minimum in (("output", 1), ("core", 1), ("smart", 1), ("direct_exceptions", 0)):
        section = manifest["output"] if key == "output" else manifest[key]["output"]
        count = section.get("total_conditions")
        if type(count) is not int or count < minimum:
            raise PublishError(f"Unexpected domain count in {key}")
    if manifest["smart"]["output"]["total_conditions"] < manifest["core"]["output"]["total_conditions"]:
        raise PublishError("Smart has fewer rules than Compact")


def _verify_services(manifest: dict[str, Any], root: Path) -> None:
    service = manifest.get("service_networks")
    if not isinstance(service, dict) or not isinstance(service.get("sources"), list) or not service["sources"]:
        raise PublishError("Service network sources are missing")
    service_output = service.get("output", {})
    positive_counts = ("total_prefixes", "ipv4_prefixes", "ipv6_prefixes", "ipv4_addresses", "ipv6_addresses", "srs_bytes")
    if (
        not isinstance(service_output, dict)
        or any(type(service_output.get(key)) is not int or service_output[key] < 1 for key in positive_counts)
        or service_output["total_prefixes"] != service_output["ipv4_prefixes"] + service_output["ipv6_prefixes"]
    ):
        raise PublishError("Unexpected service network counts or binary size")
    udp = manifest.get("service_udp")
    if not isinstance(udp, dict):
        raise PublishError("UDP service snapshot is missing")
    policy = json.loads((root / "config/policy.json").read_text(encoding="utf-8"))
    for snapshot in (service, udp):
        verify_service_snapshot(snapshot, manifest["built_at"], policy["validation"]["max_service_stale_hours"])


def _verify_registry(manifest: dict[str, Any], root: Path) -> None:
    for key in ("registry_ip", "registry_cidr"):
        section = manifest[key]
        output = section["output"]
        if (
            any(type(output.get(field)) is not int or output[field] < 0 for field in ("total_prefixes", "ipv4_prefixes", "ipv6_prefixes"))
            or output["total_prefixes"] < 1
            or output["total_prefixes"] != output["ipv4_prefixes"] + output["ipv6_prefixes"]
            or len(output.get("prefixes", [])) != output["total_prefixes"]
        ):
            raise PublishError(f"Unexpected prefix counts for {key}")
        validation = section.get("validation", {})
        if validation.get("baseline") not in {"first-registry-build", "previous-registry-build"} or validation.get("warnings") != []:
            raise PublishError(f"{key} has an unknown baseline or unresolved validation warnings")
    registry, registry_cidr = manifest["registry_ip"], manifest["registry_cidr"]
    registry_config = json.loads((root / "config/registry-ip-sources.json").read_text(encoding="utf-8"))
    expected_source_ids = {source["id"] for source in registry_config["sources"]}
    exact_source_ids = {source.get("id") for source in registry.get("sources", [])}
    cidr_source_ids = {source.get("id") for source in registry_cidr.get("sources", [])}
    if not expected_source_ids.issubset(exact_source_ids) or cidr_source_ids != expected_source_ids:
        raise PublishError("Registry IP source provenance is incomplete")


def _verify_baseline(validation: dict[str, Any], allow_initial_baseline: bool) -> None:
    if validation["baseline"] == "first-build":
        expected_warnings = ["First build has no previous published version to compare."]
        if not allow_initial_baseline or validation["warnings"] != expected_warnings:
            raise PublishError("Initial baseline requires a first release or an explicit manual reset")
    elif validation["baseline"] == "large-change-candidate":
        review_prefixes = ("Large coverage growth staged for review:", "Covered source drop staged for review:")
        if not any(str(w).startswith(review_prefixes) for w in validation["warnings"]):
            raise PublishError("Large-change candidate is missing its review warning")
    elif validation["baseline"] != "previous-successful-or-approved-manifest":
        raise PublishError("Build has an unknown baseline or unresolved validation warnings")
    else:
        # Overdue Direct-exception reviews are advisory on scheduled builds; any other
        # warning still blocks publication.
        blocking = [w for w in validation["warnings"] if not str(w).startswith("Direct exception review is overdue")]
        if blocking:
            raise PublishError("Build has unresolved validation warnings: " + "; ".join(map(str, blocking)))


def verify_candidate(directory: Path, root: Path, commit: str, *, allow_initial_baseline: bool = False, allow_offline: bool = False) -> dict[str, Any]:
    if {p.name for p in directory.iterdir()} != BUILD_FILES | {"SHA256SUMS"}:
        raise PublishError("Unexpected build artifact inventory")
    for path in directory.iterdir():
        if path.is_symlink() or not path.is_file():
            raise PublishError("Only regular files may be published")
    checksums = parse_checksums((directory / "SHA256SUMS").read_text(encoding="utf-8"), BUILD_FILES)
    for name, expected in checksums.items():
        if file_sha256(directory / name) != expected:
            raise PublishError(f"Build checksum mismatch: {name}")
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    if manifest["schema_version"] != 1 or (manifest["offline_replay"] is not False and not allow_offline):
        raise PublishError("Release must be a fresh online build with a supported manifest")
    if manifest["environment"]["github_commit"] != commit:
        raise PublishError("Artifact was built from a different commit")
    try:
        validate_awg_outputs(directory, repository=manifest["environment"]["repository"])
    except (ValueError, KeyError) as exc:
        raise PublishError(f"Invalid AWG catalog or presets: {exc}") from exc
    if manifest["configuration_sha256"] != recipe_hashes(root):
        raise PublishError("Artifact recipe does not match this checkout")
    lock = json.loads((root / "config/tools-lock.json").read_text(encoding="utf-8"))
    _verify_binaries(manifest, directory, lock)
    scope = manifest["scope"]
    expected_scope = {
        "domains_only": False,
        "personal_rules_included": False,
        "router_access": False,
        "broad_ai_category_included": False,
        "ru_direct_category_included": False,
        "ip_rules_included": True,
        "registry_ip_rules_included": True,
        "direct_exceptions_included": True,
        "dns_configuration_included": False,
    }
    if scope != expected_scope:
        raise PublishError("Unexpected routing scope")
    output = manifest["output"]
    expected_output = BUILD_FILES - {"manifest.json", "report.html"}
    if set(output["files"]) != expected_output:
        raise PublishError("Unexpected manifest output inventory")
    if any(output["files"][name] != checksums[name] for name in expected_output):
        raise PublishError("Manifest hashes do not match the candidate")
    _verify_domains(manifest)
    _verify_services(manifest, root)
    _verify_registry(manifest, root)
    _verify_baseline(manifest["validation"], allow_initial_baseline)
    return cast(dict[str, Any], manifest)

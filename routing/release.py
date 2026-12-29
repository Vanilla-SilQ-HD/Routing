"""Stable release metadata shared by the publisher and baseline loader."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from .datasets import DATASET_NAMES
from .errors import RoutingError
from .util import json_bytes

BUILD_FILES = {name + suffix for name in DATASET_NAMES for suffix in (".srs", ".json", ".txt")}
BUILD_FILES |= {
    "manifest.json",
    "excluded.json",
    "probes.json",
    "domain-changes.json",
    "manual-rules.json",
    "report.html",
    "status.json",
    "updated.json",
    "catalog.json",
    "presets.user.json",
}


RELEASE_FILES = {name + suffix for name in DATASET_NAMES for suffix in (".srs", ".srs.sha256")}
RELEASE_FILES |= {"manifest.json", "domain-changes.json", "release.json", "SHA256SUMS", "routing-evidence.zip", "catalog.json"}
EVIDENCE_FILES = [name + ".json" for name in DATASET_NAMES]
EVIDENCE_FILES += [
    "excluded.json",
    "probes.json",
    "domain-changes.json",
    "manual-rules.json",
    "report.html",
    "status.json",
    "updated.json",
    "presets.user.json",
]
MAX_ASSET_BYTES = 128 * 1024 * 1024

# Only tags produced by this project's release automation may be deleted.
PROJECT_TAG_PATTERNS = (
    re.compile(r"v\d{4}\.\d{2}\.\d{2}-\d+-\d+\Z"),
    re.compile(r"rules-\d+-\d+\Z"),
    re.compile(r"candidate-\d{4}\.\d{2}\.\d{2}-\d+-\d+\Z"),
)


def is_project_tag(tag: str) -> bool:
    return any(pattern.fullmatch(tag) for pattern in PROJECT_TAG_PATTERNS)


class PublishError(RoutingError):
    pass


def release_identity(release: dict[str, Any]) -> dict[str, Any]:
    """Pin the selected release and manifest even if Latest moves during a build."""
    assets = [a for a in release["assets"] if a["name"] == "manifest.json"]
    if len(assets) != 1 or not re.fullmatch(r"sha256:[0-9a-f]{64}", assets[0].get("digest") or ""):
        raise PublishError("Expected one manifest with a SHA-256 digest in the stable release")
    return {"id": release["id"], "tag": release["tag_name"], "manifest_sha256": assets[0]["digest"][7:]}


def check_release_target(validation: dict[str, Any], latest: dict[str, Any] | None) -> None:
    if validation["baseline"] == "first-build":
        return  # The publisher checks the manual reset separately.
    if not latest or validation.get("baseline_release") != release_identity(latest):
        raise PublishError("Stable release changed or the build lacks a verified release baseline. Rebuild before publishing.")


def stable_check(manifest: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
    """Record successful validation of unchanged binaries without rewriting their release."""
    if result["status"] != "unchanged" or manifest["validation"]["baseline"] == "large-change-candidate" or manifest["offline_replay"]:
        raise PublishError("Only a verified, unchanged online build can refresh the stable baseline")
    check = {
        "tag": result["tag"],
        "fingerprint": fingerprint(manifest),
        "checked_at": manifest["built_at"],
        "github_commit": manifest["environment"]["github_commit"],
    }
    for section in ("service_networks", "service_udp"):
        validation = manifest[section]["validation"]
        check[section] = validation["restored_from_built_at"] if validation.get("fetch_errors") else manifest["built_at"]
    return check


def parse_checksums(text: str, expected: set[str]) -> dict[str, str]:
    result = {}
    for line in text.splitlines():
        match = re.fullmatch(r"([a-f0-9]{64})  ([A-Za-z0-9][A-Za-z0-9_.-]*)", line)
        if not match or match[2] not in expected or match[2] in result:
            raise PublishError("Invalid, duplicate or unexpected checksum entry")
        result[match[2]] = match[1]
    if set(result) != expected:
        raise PublishError("Incomplete checksum inventory")
    return result


def fingerprint(manifest: dict[str, Any]) -> str:
    # Fetch timestamps and provenance-only changes do not justify a new binary release.
    identity = {
        "schema_version": 1,
        "srs_sha256": {name + ".srs": manifest["output"]["files"][name + ".srs"] for name in DATASET_NAMES},
        "configuration_sha256": manifest["configuration_sha256"],
    }
    return hashlib.sha256(json_bytes(identity)).hexdigest()


def initial_baseline_allowed(latest_release: dict[str, Any] | None, reset_baseline: bool, event: str) -> bool:
    if reset_baseline and event != "workflow_dispatch":
        raise PublishError("Baseline reset requires an explicit manual workflow run")
    return latest_release is None or reset_baseline


def releases_to_prune(releases: list[dict[str, Any]], latest_id: int | None, keep: int) -> list[dict[str, Any]]:
    """Only retire older stable Routing releases. Leave drafts and pending reviews alone."""
    if latest_id is None:
        return []
    candidates = [r for r in releases if not r.get("draft") and not r.get("prerelease") and r["id"] != latest_id and is_project_tag(r.get("tag_name", ""))]
    candidates.sort(key=lambda r: r.get("published_at") or "", reverse=True)
    return candidates[keep:]

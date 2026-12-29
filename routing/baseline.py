"""Restore a single verified GitHub release for comparison, never a build candidate."""

from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import io
import json
import re
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .datasets import DATASET_NAMES
from .errors import RoutingError
from .github import GitHub
from .release import fingerprint, parse_checksums, release_identity
from .util import json_bytes

MIB = 1024 * 1024
RULE_LIMIT = 512 * MIB


class BaselineError(RoutingError):
    pass


def read_member(payload: bytes, name: str, limit: int) -> bytes:
    """Read exactly one bounded member. Never extract paths from an archive."""
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        members = [info for info in archive.infolist() if info.filename == name]
        if len(members) != 1 or members[0].file_size > limit:
            raise BaselineError(f"Missing, duplicate or oversized baseline file: {name}")
        return archive.read(members[0])


def read_rules(name: str, payload: bytes) -> bytes:
    if name == "routing-evidence.zip":
        return read_member(payload, "blocked-domains.json", RULE_LIMIT)
    if name != "blocked-domains.json.gz":
        raise BaselineError("Unsupported baseline archive")
    with gzip.GzipFile(fileobj=io.BytesIO(payload)) as stream:
        rules = stream.read(RULE_LIMIT + 1)
    if len(rules) > RULE_LIMIT:
        raise BaselineError("Previous domain rules exceed size limit")
    return rules


def verified_asset(github: GitHub, assets: dict[str, Any], name: str, limit: int) -> bytes:
    asset = assets.get(name)
    if not asset or asset["size"] > limit:
        raise BaselineError(f"Missing or oversized release asset: {name}")
    url = github.base + f"/releases/assets/{int(asset['id'])}"
    payload: bytes = github.request("GET", url, binary=True, limit=limit)
    if len(payload) != asset["size"] or asset.get("digest") != "sha256:" + hashlib.sha256(payload).hexdigest():
        raise BaselineError(f"Release asset digest mismatch: {name}")
    return payload


def _verify_metadata(repository: str, release: dict[str, Any], metadata: dict[str, Any], manifest: dict[str, Any], sums: dict[str, str], *, prerelease: bool = False) -> None:
    env = manifest["environment"]
    commit = env["github_commit"]
    tag = release["tag_name"]
    run = re.fullmatch(rf"https://github\.com/{re.escape(repository)}/actions/runs/(\d+)/attempts/(\d+)", metadata["run_url"])
    if (
        manifest["schema_version"] != 1
        or metadata["schema_version"] != 1
        or manifest["offline_replay"] is not False
        or env["repository"] != repository
        or not re.fullmatch("[0-9a-f]{40}", commit)
        or not commit == metadata["github_commit"] == release["target_commitish"]
        or metadata["built_at"] != manifest["built_at"]
        or not run
    ):
        raise BaselineError("Release metadata and manifest disagree on the repository, commit or build")
    build_id = f"{run[1]}-{run[2]}"
    date = manifest["built_at"][:10].replace("-", ".")
    candidate = manifest["validation"]["baseline"] == "large-change-candidate"
    expected_tags = {f"candidate-{date}-{build_id}"} if candidate else {f"v{date}-{build_id}", "rules-" + build_id}
    if tag not in expected_tags or release["draft"] is not False or release["prerelease"] is not prerelease or (prerelease and not candidate):
        raise BaselineError("The tag does not identify the expected stable build or review candidate")
    hashes = {name: manifest["output"]["files"][name + ".srs"] for name in DATASET_NAMES}
    if (
        metadata["fingerprint"] != fingerprint(manifest)
        or metadata["dataset_srs_sha256"] != hashes
        or metadata["srs_sha256"] != hashes["blocked-domains"]
        or metadata["service_srs_sha256"] != hashes["blocked-services-ip"]
        or any(sums.get(name + ".srs") != digest for name, digest in hashes.items())
    ):
        raise BaselineError("Release and manifest disagree on the rule-set hashes")


def _last_check(github: GitHub, tag: str, metadata: dict[str, Any]) -> dict[str, Any] | None:
    """An unchanged release can have newer freshness evidence, never newer rules."""
    url = github.base + "/actions/workflows/build.yml/runs?branch=main&status=success&per_page=10"
    for run in github.request("GET", url)["workflow_runs"]:
        if run["event"] not in {"push", "schedule", "workflow_dispatch"} or run["head_branch"] != "main" or run["conclusion"] != "success":
            continue
        if run["id"] == int(metadata["run_url"].split("/")[-3]):
            break
        artifacts = github.request("GET", github.base + f"/actions/runs/{int(run['id'])}/artifacts?per_page=100")["artifacts"]
        for artifact in artifacts:
            if artifact["name"] != "stable-release-check" or artifact["expired"]:
                continue
            url = github.base + f"/actions/artifacts/{int(artifact['id'])}/zip"
            payload = github.request("GET", url, binary=True, limit=MIB)
            if artifact.get("digest") != "sha256:" + hashlib.sha256(payload).hexdigest():
                raise BaselineError("Invalid stable check artifact digest")
            check = json.loads(read_member(payload, "stable-check.json", MIB))
            if check["tag"] == tag and check["fingerprint"] == metadata["fingerprint"] and check["github_commit"] == run["head_sha"]:
                checked = dt.datetime.fromisoformat(check["checked_at"])
                if not dt.datetime.fromisoformat(metadata["built_at"]) <= checked <= dt.datetime.now(dt.UTC):
                    raise BaselineError("Invalid stable release verification time")
                for section in ("service_networks", "service_udp"):
                    if dt.datetime.fromisoformat(check[section]) > checked:
                        raise BaselineError("Invalid service verification time")
                return {key: check[key] for key in ("checked_at", "service_networks", "service_udp")}
    return None


@dataclass(frozen=True)
class ReleaseInventory:
    assets: dict[str, Any]
    metadata: dict[str, Any]
    manifest: dict[str, Any]
    manifest_bytes: bytes


def verify_inventory(github: GitHub, release: dict[str, Any], *, prerelease: bool = False) -> ReleaseInventory:
    """Bind the metadata and every asset digest to one release before reading its rules."""
    assets = {asset["name"]: asset for asset in release["assets"]}
    if len(assets) != len(release["assets"]):
        raise BaselineError("Duplicate release asset names")
    checksums = verified_asset(github, assets, "SHA256SUMS", MIB)
    sums = parse_checksums(checksums.decode("ascii"), set(assets) - {"SHA256SUMS"})
    for name, digest in sums.items():
        if assets[name].get("digest") != "sha256:" + digest:
            raise BaselineError(f"Release inventory disagrees with SHA256SUMS: {name}")
    metadata = json.loads(verified_asset(github, assets, "release.json", MIB))
    payload = verified_asset(github, assets, "manifest.json", 64 * MIB)
    manifest = json.loads(payload)
    _verify_metadata(github.repository, release, metadata, manifest, sums, prerelease=prerelease)
    return ReleaseInventory(assets, metadata, manifest, payload)


def restore(github: GitHub, output: Path) -> str | None:
    release = github.latest()
    if release is None:
        return None
    identity = release_identity(release)
    verified = verify_inventory(github, release)
    assets = verified.assets
    archive = "routing-evidence.zip" if "routing-evidence.zip" in assets else "blocked-domains.json.gz"
    rules = read_rules(archive, verified_asset(github, assets, archive, 128 * MIB))
    if hashlib.sha256(rules).hexdigest() != verified.manifest["output"]["files"]["blocked-domains.json"]:
        raise BaselineError("Full domain rules do not match the stable manifest")
    check = _last_check(github, identity["tag"], verified.metadata)
    with tempfile.TemporaryDirectory(prefix=".baseline-", dir=output.parent) as tmp:
        stage = Path(tmp)
        (stage / "manifest.json").write_bytes(verified.manifest_bytes)
        (stage / "blocked-domains.json").write_bytes(rules)
        (stage / "baseline.json").write_bytes(json_bytes({"release": identity, "verification": check}))
        stage.rename(output)
    return str(identity["tag"])

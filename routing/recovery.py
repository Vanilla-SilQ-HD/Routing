"""Verify an immutable release and restore its mirrors without fetching source lists."""

from __future__ import annotations

import hashlib
import io
import json
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from .artifacts import domain_lines
from .baseline import MIB, RULE_LIMIT, ReleaseInventory, verified_asset, verify_inventory
from .datasets import DATASET_NAMES
from .github import GitHub, ReleaseClient
from .release import (
    BUILD_FILES,
    EVIDENCE_FILES,
    MAX_ASSET_BYTES,
    RELEASE_FILES,
    PublishError,
    check_release_target,
    is_project_tag,
    release_identity,
)
from .util import file_sha256, json_bytes

DATA_FILES = {"manifest.json", "domain-changes.json", "catalog.json", "presets.user.json"}
DATA_FILES.update(name + ext for name in DATASET_NAMES for ext in (".srs", ".json"))


def require_latest(github: GitHub, tag: str = "", digest: str = "") -> dict[str, Any]:
    latest = github.latest()
    if not latest or (tag and latest["tag_name"] != tag) or (digest and release_identity(latest)["manifest_sha256"] != digest):
        raise PublishError("The selected stable release is no longer Latest")
    return latest


def _restore_evidence(payload: bytes, dest: Path, hashes: dict[str, str]) -> None:
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        entries = archive.infolist()
        if sorted(archive.namelist()) != sorted(EVIDENCE_FILES) or sum(entry.file_size for entry in entries) > RULE_LIMIT:
            raise PublishError("Unexpected or oversized release evidence")
        for entry in entries:
            name = entry.filename
            # Only literal names from the inventory are written. No ZIP paths or symlinks are extracted.
            data = archive.read(entry)
            if name != "report.html" and hashlib.sha256(data).hexdigest() != hashes[name]:
                raise PublishError(f"Evidence does not match manifest: {name}")
            (dest / name).write_bytes(data)


def _restore_text(dest: Path, hashes: dict[str, str]) -> None:
    for name in ("blocked-domains", "blocked-domains-core"):
        rules = json.loads((dest / (name + ".json")).read_bytes())["rules"]
        text = dest / (name + ".txt")
        with text.open("w", encoding="utf-8", newline="\n") as stream:
            for rule in rules:
                stream.writelines(line + "\n" for line in domain_lines(rule))
        if file_sha256(text) != hashes[text.name]:
            raise PublishError(f"Restored text differs from the original build: {text.name}")


def _materialize(github: GitHub, verified: ReleaseInventory, dest: Path) -> None:
    assets = verified.assets
    hashes = verified.manifest["output"]["files"]
    if set(assets) != RELEASE_FILES or set(hashes) != BUILD_FILES - {"manifest.json", "report.html"}:
        raise PublishError("Release inventory is incompatible with the current mirrors")
    (dest / "manifest.json").write_bytes(verified.manifest_bytes)
    _restore_evidence(verified_asset(github, assets, "routing-evidence.zip", MAX_ASSET_BYTES), dest, hashes)
    for name in ("domain-changes.json", "catalog.json"):
        data = verified_asset(github, assets, name, 64 * MIB)
        if hashlib.sha256(data).hexdigest() != hashes[name]:
            raise PublishError(f"Metadata differs from the manifest: {name}")
        (dest / name).write_bytes(data)
    for dataset in DATASET_NAMES:
        name = dataset + ".srs"
        data = verified_asset(github, assets, name, MAX_ASSET_BYTES)
        checksum = verified_asset(github, assets, name + ".sha256", 1024)
        if hashlib.sha256(data).hexdigest() != hashes[name] or checksum != f"{hashes[name]}  {name}\n".encode("ascii"):
            raise PublishError(f"Binary or checksum differs from the manifest: {name}")
        (dest / name).write_bytes(data)
    _restore_text(dest, hashes)


def restore_mirrors(github: GitHub, dest: Path, tag: str = "") -> str:
    """Only make files visible after verifying the complete set and rechecking Latest."""
    if dest.exists():
        raise PublishError("Refusing to overwrite an existing mirror directory")
    release = require_latest(github, tag)
    verified = verify_inventory(github, release)
    with tempfile.TemporaryDirectory(prefix=".mirrors-", dir=dest.parent) as tmp:
        stage = Path(tmp)
        _materialize(github, verified, stage)
        confirmed = require_latest(github, release["tag_name"], file_sha256(stage / "manifest.json"))
        if confirmed["id"] != release["id"] or _asset_versions(confirmed) != _asset_versions(release):
            raise PublishError("The stable release changed during verification")
        stage.rename(dest)
    return str(release["tag_name"])


def select_release(github: ReleaseClient, tag: str, *, rollback: bool = False) -> None:
    """Manual promotion or one-step rollback. Never upload, edit or delete assets."""
    if not is_project_tag(tag) or (not rollback and not tag.startswith("candidate-")):
        raise PublishError("Refusing to select an invalid release tag")
    current = require_latest(github)
    release = github.release_by_tag(tag)
    if not release or release["tag_name"] != tag or release["id"] == current["id"]:
        raise PublishError("The target release must exist and differ from Latest")
    verified = verify_inventory(github, release, prerelease=not rollback)
    if rollback:
        if verify_inventory(github, current).metadata["previous_release_tag"] != tag:
            raise PublishError("Rollback requires the recorded previous stable tag")
    else:
        check_release_target(verified.manifest["validation"], current)
        if verified.metadata["previous_release_tag"] != current["tag_name"]:
            raise PublishError("Candidate was reviewed against a different release")
    with tempfile.TemporaryDirectory() as tmp:
        _materialize(github, verified, Path(tmp))
    target = github.release_by_tag(tag)
    if not target or target["id"] != release["id"] or target["draft"] or target["prerelease"] != release["prerelease"]:
        raise PublishError("The target release changed during verification")
    for item in ("target_commitish", "tag_name"):
        if target[item] != release[item]:
            raise PublishError("The target release changed during verification")
    if _asset_versions(target) != _asset_versions(release) or release_identity(require_latest(github)) != release_identity(current):
        raise PublishError("The reviewed release or Latest changed during verification")
    result = github.api("PATCH", github.base + f"/releases/{int(release['id'])}", json_bytes({"prerelease": False, "make_latest": "true"}))
    if result["id"] != release["id"] or result["tag_name"] != tag or result["draft"] or result["prerelease"]:
        raise PublishError("GitHub did not select the verified stable release")


def _asset_versions(release: dict[str, Any]) -> list[tuple[str, int, str]]:
    return sorted((entry["name"], entry["id"], entry["digest"]) for entry in release["assets"])

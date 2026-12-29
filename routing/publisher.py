"""Assemble immutable release assets, verify draft uploads and publish the reviewed build."""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
import zipfile
from pathlib import Path
from typing import Any

from .datasets import DATASET_NAMES
from .github import ReleaseClient
from .release import EVIDENCE_FILES, RELEASE_FILES, PublishError, check_release_target, fingerprint
from .util import file_sha256 as sha256
from .util import json_bytes

logger = logging.getLogger(__name__)


def prepare_assets(
    candidate: Path, destination: Path, manifest: dict[str, Any], repository: str, run_id: str, attempt: str, previous_release_tag: str | None = None
) -> dict[str, Any]:
    destination.mkdir(parents=True, exist_ok=False)
    for name in ("manifest.json", "domain-changes.json", "catalog.json"):
        shutil.copyfile(candidate / name, destination / name)
    for name in DATASET_NAMES:
        shutil.copyfile(candidate / (name + ".srs"), destination / (name + ".srs"))
        digest = manifest["output"]["files"][name + ".srs"]
        (destination / (name + ".srs.sha256")).write_bytes(f"{digest}  {name}.srs\n".encode("ascii"))
    with zipfile.ZipFile(destination / "routing-evidence.zip", "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name in EVIDENCE_FILES:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o600 << 16
            archive.writestr(info, (candidate / name).read_bytes())
    digest = manifest["output"]["files"]["blocked-domains.srs"]
    metadata = {
        "schema_version": 1,
        "fingerprint": fingerprint(manifest),
        "srs_sha256": digest,
        "previous_release_tag": previous_release_tag,
        "service_srs_sha256": manifest["output"]["files"]["blocked-services-ip.srs"],
        "dataset_srs_sha256": {name: manifest["output"]["files"][name + ".srs"] for name in DATASET_NAMES},
        "github_commit": manifest["environment"]["github_commit"],
        "built_at": manifest["built_at"],
        "run_url": f"https://github.com/{repository}/actions/runs/{run_id}/attempts/{attempt}",
    }
    (destination / "release.json").write_bytes(json_bytes(metadata))
    lines = [f"{sha256(path)}  {path.name}\n" for path in sorted(destination.iterdir())]
    (destination / "SHA256SUMS").write_bytes("".join(lines).encode("ascii"))
    return metadata


def make_release_body(manifest: dict[str, Any], metadata: dict[str, Any], repository: str, tag: str) -> str:
    changes = manifest["domain_diff"]
    repo_url = f"https://github.com/{repository}"
    assets_url = f"{repo_url}/releases/download/{tag}/"
    return (
        "Наборы правил для sing-box и AWG Manager. Для DNS используйте только доменный набор.\n\n"
        f"Изменение покрытия доменов **+{changes['effective_added']:,} / −{changes['effective_removed']:,}**.\n\n"
        f"[Подключение]({repo_url}/blob/main/docs/USER_GUIDE.md) · [Каталог]({assets_url}catalog.json)\n\n"
        f"[Изменения]({assets_url}domain-changes.json) · [Манифест]({assets_url}manifest.json) · "
        f"[SHA-256]({assets_url}SHA256SUMS) · [Сборка]({metadata['run_url']})\n"
    )


def publish(assets: Path, manifest: dict[str, Any], metadata: dict[str, Any], github: ReleaseClient, tag: str) -> dict[str, Any]:
    if {p.name for p in assets.iterdir()} != RELEASE_FILES:
        raise PublishError("Unexpected release inventory")
    is_candidate = manifest["validation"]["baseline"] == "large-change-candidate"
    latest = github.latest()
    if "baseline_release" in manifest["validation"]:
        check_release_target(manifest["validation"], latest)
    if latest:
        inventory = {a["name"]: a for a in latest["assets"]}
        if "release.json" in inventory:
            previous = json.loads(github.download(inventory["release.json"], limit=1024 * 1024))
            if previous.get("fingerprint") == metadata["fingerprint"]:
                if set(inventory) != RELEASE_FILES or len(latest["assets"]) != len(RELEASE_FILES):
                    raise PublishError("Unchanged release has an incomplete asset inventory")
                # The fingerprint already covers every dataset hash; only the smoke-tested
                # primary binary is re-downloaded, keeping publication inside the API limit.
                for name in ("blocked-domains", "blocked-services-ip"):
                    expected_hash = metadata["dataset_srs_sha256"][name]
                    if previous.get("dataset_srs_sha256", {}).get(name) != expected_hash:
                        raise PublishError("Unchanged release has inconsistent binary metadata")
                    binary = github.download(inventory[name + ".srs"])
                    checksum = github.download(inventory[name + ".srs.sha256"], limit=1024)
                    if hashlib.sha256(binary).hexdigest() != expected_hash or checksum != (assets / (name + ".srs.sha256")).read_bytes():
                        raise PublishError(f"Unchanged release failed binary integrity verification: {name}")
                # Candidates still need review and an explicit reset must replace the old baseline.
                if not is_candidate and manifest["validation"]["baseline"] != "first-build":
                    return {"status": "unchanged", "release_url": latest["html_url"], "tag": latest["tag_name"]}
    body = make_release_body(manifest, metadata, github.repository, tag)
    if is_candidate:
        body = "> **Candidate pre-release.** Проверьте изменение покрытия и запустите `promote_candidate`.\n\n" + body
    release = github.create_draft(
        tag,
        manifest["environment"]["github_commit"],
        ("Routing candidate · " if is_candidate else "Routing · ") + manifest["built_at"],
        body,
        prerelease=is_candidate,
    )
    if release.get("draft") is not True:
        raise PublishError("GitHub did not create a draft; refusing asset upload")
    try:
        for path in sorted(assets.iterdir()):
            asset = github.upload(release["id"], path)
            if asset["state"] != "uploaded" or asset["size"] != path.stat().st_size or asset["name"] != path.name:
                raise PublishError(f"Incomplete asset upload: {path.name}")
            digest = sha256(path)
            if asset.get("digest") and asset["digest"] != "sha256:" + digest:
                raise PublishError(f"GitHub asset digest mismatch: {path.name}")
            # Verify actual stored bytes, even when GitHub does not return a digest.
            if hashlib.sha256(github.download(asset)).hexdigest() != digest:
                raise PublishError(f"Downloaded draft asset differs: {path.name}")
        if "baseline_release" in manifest["validation"]:
            check_release_target(manifest["validation"], github.latest())
    except Exception:
        # Roll back the unpublished draft so a failed upload leaves no partial release.
        # Publish errors are excluded: after a successful publish the release is no
        # longer a draft and must never be deleted by the rollback path.
        try:
            github.delete_release(release["id"])
        except Exception as cleanup_error:
            logger.warning("Draft rollback failed for release %s: %s", release["id"], cleanup_error)
        raise
    published = github.publish(release["id"], prerelease=is_candidate)
    if published["draft"] or published["prerelease"] != is_candidate:
        raise PublishError("Release was not published in the expected stable/candidate state")
    return {"status": "candidate" if is_candidate else "published", "release_url": published["html_url"], "tag": published["tag_name"]}

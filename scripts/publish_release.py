"""Publish validated data through a draft, without ever replacing live assets.

Only GitHub Releases APIs are used. No router access or third-party actions.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
import urllib.error
from pathlib import Path

if str(Path(__file__).resolve().parents[1]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from routing.baseline import verify_inventory
from routing.candidate import verify_candidate, verify_compiler, verify_service_snapshot
from routing.datasets import DATASET_NAMES as DATASETS
from routing.errors import RoutingError
from routing.github import GitHub as GitHubClient
from routing.github import GitHubError
from routing.github import ReleaseClient as GitHub
from routing.net import CredentialSafeRedirect
from routing.publisher import make_release_body, prepare_assets, publish
from routing.recovery import require_latest
from routing.release import (
    BUILD_FILES,
    EVIDENCE_FILES,
    MAX_ASSET_BYTES,
    PROJECT_TAG_PATTERNS,
    RELEASE_FILES,
    PublishError,
    check_release_target,
    fingerprint,
    initial_baseline_allowed,
    is_project_tag,
    parse_checksums,
    release_identity,
    releases_to_prune,
    stable_check,
)
from routing.util import file_sha256 as sha256
from routing.util import json_bytes
from scripts.logging_utils import configure_logging

__all__ = [
    "BUILD_FILES",
    "DATASETS",
    "EVIDENCE_FILES",
    "MAX_ASSET_BYTES",
    "PROJECT_TAG_PATTERNS",
    "RELEASE_FILES",
    "CredentialSafeRedirect",
    "GitHub",
    "GitHubClient",
    "GitHubError",
    "PublishError",
    "RoutingError",
    "check_release_target",
    "fingerprint",
    "initial_baseline_allowed",
    "is_project_tag",
    "json_bytes",
    "main",
    "make_release_body",
    "parse_checksums",
    "prepare_assets",
    "prune_orphan_tags_main",
    "publish",
    "releases_to_prune",
    "retention_main",
    "sha256",
    "stable_check",
    "verify_candidate",
    "verify_compiler",
    "verify_service_snapshot",
]

logger = logging.getLogger(__name__)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", default="incoming/dist")
    parser.add_argument("--output", default="release")
    parser.add_argument("--root", default=".", help="Checkout root used to verify the artifact recipe")
    parser.add_argument("--dry-run", action="store_true", help="Validate a candidate locally without contacting GitHub")
    parser.add_argument("--keep-releases", type=int, default=0, metavar="N", help="Request retention of N previous releases after both mirrors pass")
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()
    configure_logging(args.debug)
    if args.keep_releases < 0:
        raise PublishError("--keep-releases must be >= 0")
    if os.environ.get("GITHUB_REF") != "refs/heads/main" or os.environ.get("GITHUB_EVENT_NAME") not in {"push", "schedule", "workflow_dispatch"}:
        raise PublishError("Publication is restricted to trusted main-branch workflows")
    repository = os.environ["GITHUB_REPOSITORY"]
    commit, run_id, attempt = (os.environ[key] for key in ("GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"))
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository) or not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise PublishError("Invalid repository or commit")
    if not run_id.isdigit() or not attempt.isdigit():
        raise PublishError("Invalid workflow run identity")
    candidate, assets = Path(args.input), Path(args.output)
    github = GitHub(repository, os.environ.get("GITHUB_TOKEN", ""))
    latest = None if args.dry_run else github.latest()
    allow_initial = initial_baseline_allowed(latest, os.environ.get("RESET_BASELINE", "false").lower() == "true", os.environ["GITHUB_EVENT_NAME"])
    manifest = verify_candidate(candidate, Path(args.root).resolve(), commit, allow_initial_baseline=allow_initial, allow_offline=args.dry_run)
    if manifest["environment"]["repository"] != repository:
        raise PublishError("Artifact was built for a different repository")
    if args.dry_run:
        logger.info(json.dumps({"status": "dry-run", "validated": True, "domains": manifest["output"]["total_conditions"]}))
        return
    if manifest["validation"]["baseline"] == "first-build":
        logger.info("Initial baseline accepted: first release or explicitly requested manual reset.")
    check_release_target(manifest["validation"], latest)

    metadata = prepare_assets(candidate, assets, manifest, repository, run_id, attempt, previous_release_tag=latest.get("tag_name") if latest else None)
    is_candidate = manifest["validation"]["baseline"] == "large-change-candidate"
    date_part = manifest["built_at"][:10].replace("-", ".")
    tag = f"candidate-{date_part}-{run_id}-{attempt}" if is_candidate else f"v{date_part}-{run_id}-{attempt}"
    result = publish(assets, manifest, metadata, github, tag)
    if result["status"] == "unchanged":
        (assets.parent / "stable-check.json").write_bytes(json_bytes(stable_check(manifest, result)))
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
            stream.write(f"status={result['status']}\n")
            stream.write(f"tag={result['tag']}\n")
            stream.write(f"keep={args.keep_releases}\n")
            stream.write(f"stable={str(result['status'] in {'published', 'unchanged'}).lower()}\n")
    if args.keep_releases:
        logger.info("Retention of %s prior releases deferred until both mirrors are verified", args.keep_releases)
    logger.info(json.dumps(result))
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            stream.write(f"Release **{result['status']}**: [{result['tag']}]({result['release_url']})\n\n")
            stream.write(f"SRS SHA-256: `{metadata['srs_sha256']}`\n")
            stream.write(f"Service IP SRS SHA-256: `{metadata['service_srs_sha256']}`\n")


def retention_main() -> None:
    configure_logging()
    parser = argparse.ArgumentParser(
        description="Delete old GitHub releases, keeping the newest N and always protecting Latest. Dry-run unless --apply is passed."
    )
    parser.add_argument("--expected-tag", default="", help="Tag verified by both mirror jobs")
    parser.add_argument("--manifest-sha256", default="", help="Digest verified by both mirror jobs")
    parser.add_argument("--keep", type=int, default=5, help="How many newest published releases to keep (default: 5)")
    parser.add_argument("--apply", action="store_true", help="Actually delete releases; without it only prints what would be deleted")
    args = parser.parse_args()
    if args.keep < 1:
        raise PublishError("--keep must be >= 1")
    repository = os.environ["GITHUB_REPOSITORY"]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise PublishError("Invalid repository")
    github = GitHub(repository, os.environ["GITHUB_TOKEN"])
    if bool(args.expected_tag) != bool(args.manifest_sha256):
        raise PublishError("Supply both the expected release tag and the manifest digest")
    latest = require_latest(github, args.expected_tag, args.manifest_sha256) if args.expected_tag else github.latest()
    if not latest:
        logger.info("No stable releases to prune")
        return
    identity = release_identity(latest)
    protected = verify_inventory(github, latest).metadata["previous_release_tag"]
    to_delete = [release for release in releases_to_prune(github.list_all_releases(), latest["id"], args.keep) if release["tag_name"] != protected]
    for release in to_delete:
        action = "deleting" if args.apply else "would delete"
        logger.info(f"{action}: {release['tag_name']} (id={release['id']}, published_at={release.get('published_at')})")
        if args.apply:
            require_latest(github, identity["tag"], identity["manifest_sha256"])
            github.delete_release(release["id"], release.get("tag_name"))
    logger.info(json.dumps({"status": "applied" if args.apply else "dry-run", "deleted": len(to_delete) if args.apply else 0, "would_delete": len(to_delete)}))


def prune_orphan_tags_main() -> None:
    configure_logging()
    parser = argparse.ArgumentParser(description="Delete project-owned git tags that no longer have a release. Dry-run unless --apply is passed.")
    parser.add_argument("--apply", action="store_true", help="Actually delete orphan tags")
    args = parser.parse_args()
    repository = os.environ["GITHUB_REPOSITORY"]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise PublishError("Invalid repository")
    github = GitHub(repository, os.environ["GITHUB_TOKEN"])
    released_tags = {r.get("tag_name") for r in github.list_all_releases()}
    orphans = [tag for tag in github.list_tags() if is_project_tag(tag) and tag not in released_tags]
    for tag in orphans:
        logger.info("%s: %s", "deleting" if args.apply else "would delete", tag)
        if args.apply:
            github.delete_tag(tag)
    logger.info(json.dumps({"status": "applied" if args.apply else "dry-run", "deleted": len(orphans) if args.apply else 0, "would_delete": len(orphans)}))


if __name__ == "__main__":
    try:
        if len(sys.argv) > 1 and sys.argv[1] == "retention":
            sys.argv.pop(1)
            retention_main()
        elif len(sys.argv) > 1 and sys.argv[1] == "prune-orphan-tags":
            sys.argv.pop(1)
            prune_orphan_tags_main()
        else:
            main()
    except (RoutingError, OSError, ValueError, KeyError, urllib.error.URLError) as exc:
        logger.error("PUBLICATION FAILED: %s", exc)
        raise SystemExit(1)

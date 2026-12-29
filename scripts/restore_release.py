#!/usr/bin/env python
"""Restore a stable Routing release or select a reviewed release on a manual main run."""

from __future__ import annotations

import argparse
import os
import sys
import zipfile
from pathlib import Path

if str(Path(__file__).resolve().parents[1]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from routing.errors import RoutingError
from routing.github import ReleaseClient
from routing.recovery import require_latest, restore_mirrors, select_release
from routing.release import PublishError
from routing.util import file_sha256


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("restore", "check", "promote", "rollback"))
    parser.add_argument("--tag", default="")
    parser.add_argument("--manifest-sha256")
    parser.add_argument("--output", type=Path, default=Path("restored"))
    args = parser.parse_args()
    client = ReleaseClient(os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_TOKEN"])
    if args.operation == "check":
        if not args.tag or not args.manifest_sha256:
            raise PublishError("Checking Latest requires the expected tag and manifest digest")
        require_latest(client, args.tag, args.manifest_sha256)
        return
    if args.operation in {"promote", "rollback"}:
        if os.environ.get("GITHUB_REF") != "refs/heads/main" or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch":
            raise PublishError("Release selection requires a manual workflow run on main")
        select_release(client, args.tag, rollback=args.operation == "rollback")
        print(f"Selected {args.tag}. The mirrors will independently verify Latest.")
        return
    tag = restore_mirrors(client, args.output, args.tag)
    digest = file_sha256(args.output / "manifest.json")
    print(f"Restored {tag}, manifest SHA-256 {digest}")
    if os.environ.get("GITHUB_OUTPUT"):
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
            stream.write(f"tag={tag}\nmanifest={digest}\n")


if __name__ == "__main__":
    try:
        main()
    except (RoutingError, OSError, ValueError, TypeError, KeyError, zipfile.BadZipFile) as exc:
        raise SystemExit(f"Release recovery failed: {exc}") from exc

"""Prepare immutable artifact hashes and verify both mirrors in separate jobs."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

if str(Path(__file__).resolve().parents[1]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from routing.github import GitHub
from routing.mirrors import PAGES_FILES, checksums, prepare_data, verify_data, verify_pages
from routing.recovery import DATA_FILES
from routing.release import PublishError


def wait_for_pages_artifact(github: GitHub, run_id: int, artifact_id: int) -> None:
    # The upload can finish before deploy-pages sees the artifact in the run index.
    deadline = time.monotonic() + 180
    while True:
        response = github.request("GET", github.base + f"/actions/runs/{run_id}/artifacts?per_page=100")
        if any(item["id"] == artifact_id and not item["expired"] for item in response["artifacts"]):
            return
        if time.monotonic() >= deadline:
            raise PublishError("The uploaded Pages artifact never appeared in the run index")
        time.sleep(10)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=("prepare", "data", "indexed", "pages"))
    args = parser.parse_args()
    repository = os.environ["GITHUB_REPOSITORY"]
    data = Path("data-branch")
    if args.step == "prepare":
        prepare_data(Path("restored"), data, repository)
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
            for name, folder, files in (("data", data, DATA_FILES | {"README.md"}), ("pages", Path("_site"), PAGES_FILES)):
                output.write(f"{name}={json.dumps(checksums(folder, files))}\n")
    elif args.step == "indexed":
        github = GitHub(repository, os.environ["GITHUB_TOKEN"])
        wait_for_pages_artifact(github, int(os.environ["GITHUB_RUN_ID"]), int(os.environ["ARTIFACT_ID"]))
    elif args.step == "data":
        verify_data(data, json.loads(os.environ["EXPECTED"]))
    else:
        verify_pages(repository, json.loads(os.environ["EXPECTED"]))
        print(f"Verified {len(PAGES_FILES)} public files.")


if __name__ == "__main__":
    main()

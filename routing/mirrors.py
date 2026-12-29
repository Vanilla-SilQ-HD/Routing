"""Build the data branch and check the files clients actually receive after deployment."""

from __future__ import annotations

import hashlib
import re
import shutil
import time
import urllib.request
from pathlib import Path

from .datasets import DATASET_NAMES
from .domain_shards import profile_directory
from .policy import PROFILE_TAGS
from .recovery import DATA_FILES
from .release import MAX_ASSET_BYTES, PublishError
from .util import file_sha256

PAGES_FILES = {"index.html", "start.js", "start.css", "report.html", "manifest.json", "catalog.json", "presets.user.json", "monitoring.html", "monitoring.json"}
PAGES_FILES.update(dataset + ".srs" for dataset in DATASET_NAMES)
PAGES_FILES.update(profile_directory(profile) + "/index.json" for profile in PROFILE_TAGS)


def prepare_data(source: Path, dest: Path, repository: str) -> None:
    dest.mkdir()
    for name in sorted(DATA_FILES):
        shutil.copyfile(source / name, dest / name)
    (dest / "README.md").write_text(
        f"# Routing data\n\n[Последний релиз](https://github.com/{repository}/releases/latest) · "
        f"[Зеркало SRS](https://cdn.jsdelivr.net/gh/{repository}@data/blocked-domains.srs)\n",
        encoding="utf-8",
        newline="\n",
    )


def checksums(directory: Path, names: set[str]) -> dict[str, str]:
    return {name: file_sha256(directory / name) for name in sorted(names)}


def verify_data(directory: Path, expected: dict[str, str]) -> None:
    names = DATA_FILES | {"README.md"}
    if {p.name for p in directory.iterdir() if p.is_file() and not p.is_symlink()} != names or len(list(directory.iterdir())) != len(names):
        raise PublishError("The data branch artifact contains unexpected files")
    if checksums(directory, names) != expected:
        raise PublishError("The data branch artifact differs from the verified release")


def _remote_hash(url: str) -> str:
    request = urllib.request.Request(url, headers={"Cache-Control": "no-cache", "User-Agent": "Routing-mirrors/1"})
    with urllib.request.build_opener().open(request, timeout=30) as response:
        payload = response.read(MAX_ASSET_BYTES + 1)
    if len(payload) > MAX_ASSET_BYTES:
        raise PublishError("Oversized Pages response")
    return hashlib.sha256(payload).hexdigest()


def verify_pages(repository: str, expected: dict[str, str], timeout: int = 240) -> None:
    if set(expected) != PAGES_FILES or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise PublishError("Invalid Pages inventory or repository")
    owner, project = repository.split("/")
    base = f"https://{owner.lower()}.github.io/{project}/"
    pending = set(expected)
    deadline = time.monotonic() + timeout
    while pending:
        for name in sorted(pending):
            try:
                if _remote_hash(f"{base}{name}?check={time.time_ns()}") == expected[name]:
                    pending.remove(name)
            except OSError as exc:
                print(f"Waiting for {name} ({type(exc).__name__})")
        if pending:
            if time.monotonic() >= deadline:
                raise PublishError(f"Published Pages files did not match the verified release: {sorted(pending)}")
            print(f"Waiting for Pages propagation: {sorted(pending)}", flush=True)
            time.sleep(10)

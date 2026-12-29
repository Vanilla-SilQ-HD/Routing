"""Choose live source validation conservatively for a GitHub pull request merge."""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Mapping
from pathlib import Path

ISOLATED_FILES = {
    ".github/dependabot.yml",
    ".gitignore",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "README.md",
    "README.en.md",
    "SECURITY.md",
    "requirements-dev.txt",
    "routing/web/start.css",
    "routing/web/start.html",
    "routing/web/start.js",
}


def needs_refresh(env: Mapping[str, str]) -> bool:
    if env.get("GITHUB_EVENT_NAME") != "pull_request":
        return True
    expected = [env.get(key, "") for key in ("BASE_SHA", "HEAD_SHA")]
    if not all(re.fullmatch(r"[a-f0-9]{40}", sha) for sha in expected):
        return True
    try:
        # Compare the exact merge being tested to its first parent, including both sides of renames.
        parents = subprocess.check_output(["git", "show", "-s", "--format=%P", "HEAD"], timeout=30).decode("ascii").split()
        if parents != expected:
            return True
        diff = subprocess.check_output(["git", "diff", "--name-only", "--no-renames", "-z", "HEAD^1", "HEAD", "--"], timeout=30)
        paths = diff.decode("utf-8").split("\0")
    except (OSError, UnicodeError, subprocess.SubprocessError):
        return True
    return len(paths) < 2 or paths[-1] != "" or any(
        name not in ISOLATED_FILES and not name.startswith(("docs/", "tests/")) for name in paths[:-1]
    )


def main() -> None:
    refresh = needs_refresh(os.environ)
    label = "Pinned route tests and live source refresh" if refresh else "Pinned route tests and stable release verification"
    print(label)
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
        summary.write(f"## {label}\n")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        output.write(f"refresh={str(refresh).lower()}\n")


if __name__ == "__main__":
    main()

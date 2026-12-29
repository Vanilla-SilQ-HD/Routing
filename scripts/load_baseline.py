"""Pin a verified stable release for PR previews and trusted builds."""

from __future__ import annotations

import logging
import os
import re
import sys
import zipfile
from pathlib import Path

if str(Path(__file__).resolve().parents[1]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from routing.baseline import BaselineError, restore
from routing.errors import RoutingError
from routing.github import GitHub
from scripts.logging_utils import configure_logging

logger = logging.getLogger(__name__)


def main() -> None:
    configure_logging()
    output = Path("previous")
    if output.exists():
        raise BaselineError("Refusing to reuse a previous baseline directory")
    if os.environ.get("RESET_BASELINE", "false").lower() == "true":
        if os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch" or os.environ.get("GITHUB_REF") != "refs/heads/main":
            raise BaselineError("Baseline reset is allowed only on explicit manual runs on main")
        logger.info("Explicit manual baseline reset. Building a new baseline.")
        return
    repository = os.environ["GITHUB_REPOSITORY"]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise BaselineError("Invalid repository name")
    tag = restore(GitHub(repository, os.environ["GITHUB_TOKEN"]), output)
    if tag:
        logger.info("Verified manifest and Full domain rules from stable release %s", tag)
    else:
        logger.info("Empty release inventory. Building the first baseline.")


if __name__ == "__main__":
    try:
        main()
    except (RoutingError, OSError, ValueError, TypeError, KeyError, zipfile.BadZipFile) as exc:
        logger.error("BASELINE FAILED: %s", exc)
        raise SystemExit(1)

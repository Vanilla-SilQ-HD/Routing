"""Create or propose an exact rule from a reviewed routing issue."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import urllib.request
from pathlib import Path
from typing import Any

if str(Path(__file__).resolve().parents[1]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from routing.errors import RoutingError
from routing.github import GitHub
from routing.issues import COMMENT_MARKER as COMMENT_MARKER
from routing.issues import candidate_from_issue, is_bot_preview, markdown, propose
from routing.issues import expected_route as expected_route
from routing.issues import sections as sections
from routing.net import CredentialSafeRedirect
from routing.util import json_bytes, write_json
from scripts.logging_utils import configure_logging

logger = logging.getLogger(__name__)


def bot_comment(base: str, issue_number: int, headers: dict[str, str]) -> dict[str, Any] | None:
    """Find the latest preview authored by Actions. A failed read must not create duplicates."""
    page = 1
    found = None
    opener = urllib.request.build_opener(CredentialSafeRedirect())
    while True:
        url = f"{base}/issues/{issue_number}/comments?per_page=100&page={page}"
        request = urllib.request.Request(url, headers=headers, method="GET")
        with opener.open(request, timeout=30) as response:
            comments = json.loads(response.read())
        for item in comments:
            if isinstance(item, dict) and is_bot_preview(item):
                found = item
        if len(comments) < 100:
            return found
        page += 1


def find_bot_comment(base: str, issue_number: int, headers: dict[str, str]) -> int | None:
    preview = bot_comment(base, issue_number, headers)
    return int(preview["id"]) if preview else None


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event", default=os.environ.get("GITHUB_EVENT_PATH"))
    parser.add_argument("--output", default="candidate.json")
    parser.add_argument("--markdown", default="candidate.md")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--comment", action="store_true")
    mode.add_argument("--propose", action="store_true")
    args = parser.parse_args()
    configure_logging()
    event = json.loads(Path(args.event).read_text(encoding="utf-8"))
    issue = event["issue"]
    number = int(issue["number"])
    if args.propose:
        if os.environ.get("GITHUB_EVENT_NAME") != "issues" or os.environ.get("GITHUB_REF") != "refs/heads/main":
            raise RoutingError("Proposals require an issue event on main")
        github = GitHub(os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_TOKEN"])
        preview = bot_comment(github.base, number, github.headers(github.base))
        result = propose(github, event, preview or {}, Path(__file__).resolve().parents[1], os.environ["GITHUB_SHA"])
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as output:
            output.write(result + "\n")
        logger.info(result)
        return
    candidate = candidate_from_issue(issue)
    write_json(args.output, candidate)
    comment = markdown(candidate, issue)
    Path(args.markdown).write_text(comment, encoding="utf-8")
    if args.comment:
        github = GitHub(os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_TOKEN"])
        existing_id = find_bot_comment(github.base, number, github.headers(github.base))
        if existing_id is not None:
            github.request("PATCH", github.base + f"/issues/comments/{existing_id}", json_bytes({"body": comment}))
        else:
            github.request("POST", github.base + f"/issues/{number}/comments", json_bytes({"body": comment}))
    logger.info(json.dumps(candidate, ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except (RoutingError, OSError, ValueError, KeyError) as exc:
        logger.error("%s", exc)
        raise SystemExit(1)

"""Interpret a monitoring observation without performing external requests."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from typing import Any, TypeGuard

from .baseline import MIB, read_member
from .datasets import RU_DIRECT_RULESETS
from .errors import RoutingError
from .github import GitHub
from .release import is_project_tag


def classify_result(result: dict[str, Any]) -> str:
    nested = result.get("result", {})
    status_code = result.get("statusCode", nested.get("statusCode"))
    status = result.get("status", nested.get("status", "unknown"))
    headers = result.get("headers", nested.get("headers", {}))
    location = headers.get("location", headers.get("Location", ""))
    raw_output = str(nested.get("rawOutput", result.get("rawOutput", ""))).lower()
    if "unavailable-in-region" in str(location).lower() or ("location:" in raw_output and "unavailable-in-region" in raw_output):
        return "blocked_or_geo"
    if isinstance(status_code, int) and 200 <= status_code < 400:
        return "works_direct"
    if status_code in {401, 403, 451}:
        return "blocked_or_geo"
    if status_code == 429 or status in {"failed", "aborted"}:
        return "unknown"
    return "down_or_error"


def usable_history(data: Any) -> TypeGuard[dict[str, Any]]:
    """A failed restore must never replace a complete monitoring archive."""
    return (
        isinstance(data, dict)
        and data.get("history_restored", True) is True
        and isinstance(data.get("history"), list)
        and all(isinstance(item, dict) and isinstance(item.get("generated_at"), str) and isinstance(item.get("results"), list) for item in data["history"])
    )


def previous_report(github: GitHub) -> dict[str, Any] | None:
    """Load JSON, never HTML, from a completed, trusted main-branch monitoring run."""
    # A successful check of the daily window may have skipped the observation job.
    page = github.request("GET", github.base + "/actions/workflows/monitor.yml/runs?branch=main&status=success&per_page=30")
    prior_run = False
    for run in page["workflow_runs"]:
        if run["head_branch"] != "main" or run["event"] not in {"schedule", "workflow_dispatch", "workflow_run"} or run["conclusion"] != "success":
            continue
        artifacts = github.request("GET", github.base + f"/actions/runs/{int(run['id'])}/artifacts?per_page=100")["artifacts"]
        if not artifacts and run["event"] != "workflow_dispatch":
            continue  # An automatic check before the first measurement leaves no archive.
        prior_run = True
        for item in artifacts:
            if item["name"] != "routing-monitoring" or item["expired"]:
                continue
            payload = github.request("GET", github.base + f"/actions/artifacts/{int(item['id'])}/zip", binary=True, limit=8 * MIB)
            if item.get("digest") != "sha256:" + hashlib.sha256(payload).hexdigest():
                continue
            data = json.loads(read_member(payload, "monitoring.json", 8 * MIB))
            if usable_history(data) and data.get("run_id") == str(run["id"]) and data.get("github_commit") == run["head_sha"] and data.get("schema_version") == 1:
                return data
    if prior_run:
        raise RoutingError("No verified monitoring history found in recent successful runs")
    return None


def retained_lite(observation: Any, now: dt.datetime, days: int) -> dict[str, Any] | None:
    """Age from the last successful observation. A failed retry never renews it."""
    if not isinstance(observation, dict) or observation.get("url") != RU_DIRECT_RULESETS["routing-ru-direct-lite"]:
        return None
    snapshot = observation.get("snapshot")
    if not isinstance(snapshot, dict):
        return None
    try:
        age = now - dt.datetime.fromisoformat(snapshot["observed_at"])
        if not dt.timedelta() <= age <= dt.timedelta(days=days) or not is_project_tag(snapshot["release"]):
            return None
        digests = [snapshot["sha256"], snapshot["json_sha256"]]
        for label in ("compact", "smart", "full", "manual", "registry"):
            item = snapshot["metrics"][label]
            if type(item["count"]) is not int or item["count"] < 0:
                return None
            digests.append(item["sha256"])
        if not all(re.fullmatch(r"[a-f0-9]{64}", digest) for digest in digests):
            return None
    except (ValueError, KeyError, TypeError):
        return None
    return snapshot

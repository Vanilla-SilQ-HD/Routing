"""Generate an issue preview and propose only the exact reviewed routing rule."""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
import urllib.error
import urllib.parse
from pathlib import Path
from typing import Any

from .domains import normalize_domain
from .errors import RoutingError
from .github import GitHub, GitHubError
from .util import json_bytes

COMMENT_MARKER = "<!-- routing-candidate -->"


def sections(body: str) -> dict[str, str]:
    matches = list(re.finditer(r"(?im)^###\s+(.+?)\s*$", body))
    result = {}
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(body)
        key = match.group(1).strip().lower()
        if key in result and key in {"resource", "ожидаемый маршрут", "фактический маршрут", "expected", "actual"}:
            raise ValueError("Duplicate routing field in issue")
        result[key] = body[match.end() : end].strip()
    return result


def expected_route(issue: dict[str, Any]) -> str:
    fields = sections(issue.get("body", ""))
    expected = fields.get("ожидаемый маршрут", fields.get("expected", "")).strip().lower()
    actual = fields.get("фактический маршрут", fields.get("actual", "")).strip().lower()
    expected = expected or "vpn"
    if expected not in {"vpn", "direct"} or (actual and actual not in {"vpn", "direct"}):
        raise ValueError("Expected and actual routes must be VPN or Direct")
    if actual and expected == actual:
        raise ValueError("Expected and actual routes must differ")
    return expected


def candidate_from_issue(issue: dict[str, Any]) -> dict[str, str]:
    expected_route(issue)
    fields = sections(issue.get("body", ""))
    lines = fields.get("resource", "").splitlines()
    if not lines or not lines[0].strip():
        raise ValueError("Issue resource is empty")
    if len(lines) != 1:
        raise ValueError("Submit exactly one resource per issue")
    resource = lines[0].strip()
    if re.fullmatch(r"[0-9a-fA-F:.]+/[0-9]+", resource):
        network = ipaddress.ip_network(resource, strict=True)
        if not network.is_global or network.prefixlen != network.max_prefixlen:
            raise ValueError("Only public exact /32 or /128 addresses are accepted")
        kind, domain = "ip_cidr", str(network)
    else:
        kind, domain = "domain", normalize_domain(resource)
    review_after = (dt.datetime.now(dt.UTC).date() + dt.timedelta(days=30)).isoformat()
    reason = f"Issue #{issue['number']}: {issue.get('title', 'unrouted resource')}. {issue['html_url']}"
    return {"kind": kind, "domain": domain, "reason": reason, "review_after": review_after}


def target_for(candidate: dict[str, str], issue: dict[str, Any]) -> str | None:
    if expected_route(issue) == "direct":
        return "config/direct-exceptions.json"
    return "config/manual-vpn.json" if candidate["kind"] == "domain" else None


def markdown(candidate: dict[str, str], issue: dict[str, Any]) -> str:
    target = target_for(candidate, issue)
    if target is None:
        body = (
            f"Точный IP `{candidate['domain']}` требует ручной проверки владельца сети и маршрута. "
            f"Файл `manual-vpn.json` принимает только доменные правила. Для этого адреса автоматический PR не создаётся.\n\n"
            f"```json\n{json.dumps(candidate, ensure_ascii=False, indent=2)}\n```\n\n"
            f"[Заявка]({issue['html_url']})\n"
        )
        return COMMENT_MARKER + "\n" + body
    body = (
        f"Кандидат для `{target}`. Проверьте ресурс перед публикацией.\n\n"
        f"```json\n{json.dumps(candidate, ensure_ascii=False, indent=2)}\n```\n\n"
        f"Источник: {issue['html_url']}\n"
    )
    return COMMENT_MARKER + "\n" + body


def is_bot_preview(comment: dict[str, Any]) -> bool:
    user = comment.get("user") or {}
    marker = str(comment.get("body")).partition("\n")[0].rstrip("\r")
    return user.get("login") == "github-actions[bot]" and user.get("type") == "Bot" and marker == COMMENT_MARKER


def reviewed_rule(issue: dict[str, Any], preview: dict[str, Any]) -> tuple[str, dict[str, str]] | None:
    """Derive the rule from the issue, never the routing target from free text."""
    candidate = candidate_from_issue(issue)
    target = target_for(candidate, issue)
    if target is None:
        return None
    if not is_bot_preview(preview):
        raise RoutingError("Missing the issue bot's review preview")
    body = preview["body"].replace("\r\n", "\n").strip()
    # Preserve the date the maintainer saw, including approvals on a later day.
    fenced = body.partition("```json\n")[2].rpartition("\n```")[0]
    reviewed = json.loads(fenced)
    expiry = dt.date.fromisoformat(reviewed["review_after"])
    if expiry < dt.datetime.now(dt.UTC).date():
        raise RoutingError("The review date has passed. Refresh the issue preview.")
    candidate["review_after"] = expiry.isoformat()
    if body != markdown(candidate, issue).strip():
        raise RoutingError("The issue differs from the preview. Refresh and review it again.")
    return target, candidate


def _create_branch(github: GitHub, base: str, branch: str, path: str, content: str, number: int) -> None:
    """Create one new ref. A retry may reuse exactly the same tree and parent."""
    url = github.base + "/git"
    if github.request("GET", url + "/ref/heads/main")["object"]["sha"] != base:
        raise RoutingError("The base branch changed. Run the approval again on current main.")
    parent = github.request("GET", url + "/commits/" + base)
    entry = {"path": path, "mode": "100644", "type": "blob", "content": content}
    tree = github.request("POST", url + "/trees", json_bytes({"base_tree": parent["tree"]["sha"], "tree": [entry]}))
    existing = github.request("GET", url + "/ref/heads/" + branch, missing_ok=True)
    if existing is not None:
        head = github.request("GET", url + "/commits/" + existing["object"]["sha"])
        if head["tree"]["sha"] != tree["sha"] or [item["sha"] for item in head["parents"]] != [base]:
            raise RoutingError("The existing issue branch has different changes. It was left untouched.")
        return
    commit = {"message": f"Add reviewed candidate from issue #{number}", "tree": tree["sha"], "parents": [base]}
    head = github.request("POST", url + "/commits", json_bytes(commit))
    github.request("POST", url + "/refs", json_bytes({"ref": "refs/heads/" + branch, "sha": head["sha"]}))


def propose(github: GitHub, event: dict[str, Any], preview: dict[str, Any], root: Path, base: str) -> str:
    """Suggest a change for manual merge. Never modify main or an existing branch."""
    issue = event["issue"]
    number = int(issue["number"])
    if event.get("action") != "labeled" or event["label"]["name"] != "approved" or event["repository"]["full_name"] != github.repository:
        raise RoutingError("Expected an approval event in this repository")
    current = github.request("GET", github.base + f"/issues/{number}")
    if current["state"] != "open" or "pull_request" in current or not {"unrouted", "approved"} <= {label["name"] for label in current["labels"]}:
        raise RoutingError("This issue is no longer open and approved")
    if any(current[key] != issue[key] for key in ("number", "body", "title", "html_url")):
        raise RoutingError("The issue changed after approval")
    rule = reviewed_rule(issue, preview)
    if rule is None:
        return "VPN-адрес требует ручной проверки. Ветка не создавалась."
    path, candidate = rule
    config = json.loads((root / path).read_bytes())
    if any(item["domain"] == candidate["domain"] for item in config["rules"]):
        return "Это правило уже есть в выбранном наборе."
    config["rules"].append(candidate)
    branch = f"candidate/issue-{number}"
    content = json.dumps(config, ensure_ascii=False, indent=2) + "\n"
    _create_branch(github, base, branch, path, content, number)
    owner = github.repository.split("/")[0]
    query = urllib.parse.urlencode({"base": "main", "head": f"{owner}:{branch}", "state": "open"})
    existing = github.request("GET", github.base + "/pulls?" + query)
    if existing:
        return f"[Открыть существующий PR]({existing[0]['html_url']})"
    request = {
        "title": f"Кандидат из заявки #{number} для {candidate['domain']}",
        "head": branch,
        "base": "main",
        "body": f"Правило для `{path}` по заявке #{number}. Перед слиянием проверьте маршрут и результаты CI.",
    }
    try:
        pr = github.request("POST", github.base + "/pulls", json_bytes(request))
    except GitHubError as exc:
        if not isinstance(exc.__cause__, urllib.error.HTTPError) or exc.__cause__.code != 403:
            raise
        print("::warning::GitHub denied PR creation. Review the branch using the link in the job summary.")
        return f"GitHub не разрешил создать PR. [Проверить изменения и открыть PR](https://github.com/{github.repository}/compare/main...{branch}?expand=1)"
    return f"[Проверить PR]({pr['html_url']})"

"""Read-only GitHub REST client shared by baseline restore and release publishing."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, cast

from .errors import RoutingError
from .net import CredentialSafeRedirect


class GitHubError(RoutingError):
    pass


class GitHub:
    def __init__(self, repository: str, token: str) -> None:
        self.repository, self.token = repository, token
        self.base = f"https://api.github.com/repos/{repository}"
        self.opener = urllib.request.build_opener(CredentialSafeRedirect())

    def headers(self) -> dict[str, str]:
        # GitHub answers asset and artifact reads with a 302 to signed storage; octet-stream is rejected (415).
        return {
            "Authorization": "Bearer " + self.token,
            "User-Agent": "Routing/2",
            "X-GitHub-Api-Version": "2022-11-28",
            "Cache-Control": "no-cache",
            "Accept": "application/vnd.github+json",
        }

    def request(self, method: str, url: str, data: bytes | None = None, limit: int = 128 * 1024 * 1024, binary: bool = False, missing_ok: bool = False) -> Any:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or parsed.netloc not in {"api.github.com", "uploads.github.com"}:
            raise GitHubError("Refusing to send credentials outside GitHub API hosts")
        headers = self.headers()
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=120) as response:
                payload = response.read(limit + 1)
        except urllib.error.HTTPError as exc:
            if missing_ok and exc.code == 404:
                return None
            raise GitHubError(f"{method} {url.split('?')[0]}: HTTP {exc.code} {exc.reason}") from exc
        if binary and not payload.startswith((b"PK", b"\x1f\x8b")):
            raise GitHubError(f"{method} {url.split('?')[0]}: binary download returned {len(payload)} bytes, not a file")
        if len(payload) > limit:
            raise GitHubError("GitHub response exceeds size limit")
        if binary:
            return payload
        return json.loads(payload) if payload else None

    def release_by_tag(self, tag: str) -> dict[str, Any] | None:
        return cast("dict[str, Any] | None", self.request("GET", self.base + "/releases/tags/" + urllib.parse.quote(tag, safe=""), missing_ok=True))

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


class _TokenFollowRedirect(urllib.request.HTTPRedirectHandler):
    """Follow GitHub redirects to signed storage by their exact Location, without credentials."""

    location: str = ""

    def http_error_302(self, req: Any, fp: Any, code: int, msg: str, headers: Any) -> Any:
        # The signed storage URL keeps its bytes unescaped; the token never goes to storage.
        self.location = headers["location"]
        return cast("Any", super().http_error_302(req, fp, code, msg, headers))

    http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        if req.get_method() not in {"GET", "HEAD"} or not self.location:
            return super().redirect_request(req, fp, code, msg, headers, newurl)
        return urllib.request.Request(self.location, method=req.get_method())


def _redirecting_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_TokenFollowRedirect())


def _plain_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(CredentialSafeRedirect())


class GitHub:
    def __init__(self, repository: str, token: str) -> None:
        self.repository, self.token = repository, token
        self.base = f"https://api.github.com/repos/{repository}"
        self.opener = _plain_opener()

    def _binary(self, method: str, url: str, limit: int) -> bytes:
        request = urllib.request.Request(url, headers=self.headers(url, binary=True), method=method)
        try:
            with _redirecting_opener().open(request, timeout=120) as response:
                if urllib.parse.urlsplit(response.url).netloc in {"api.github.com", "uploads.github.com"}:
                    # Storage still redirects for private assets and artifacts only while the token
                    # stays on the hop; the signed storage URL next needs no credentials at all.
                    request.add_header("Authorization", "Bearer " + self.token)
                    with _redirecting_opener().open(request, timeout=120) as signed:
                        payload = signed.read(limit + 1)
                else:
                    payload = response.read(limit + 1)
        except urllib.error.HTTPError as exc:
            raise GitHubError(f"{method} {url.split('?')[0]}: HTTP {exc.code} {exc.reason}") from exc
        if len(payload) > limit:
            raise GitHubError("GitHub response exceeds size limit")
        # A JSON error answering a private asset is the classic sign the redirect rules moved again.
        if payload.startswith(b"{") and b'"documentation_url"' in payload:
            raise GitHubError(f"{method} {url.split('?')[0]}: GitHub returned an error document instead of the file")
        return cast("bytes", payload)

    @staticmethod
    def _binary_accept(url: str, binary: bool) -> str:
        if not binary:
            return "application/vnd.github+json"
        return "application/vnd.github+json" if "/actions/artifacts/" in url else "application/octet-stream"

    def headers(self, url: str, binary: bool = False) -> dict[str, str]:
        # Assets redirect to signed storage only for octet-stream alone; artifacts reject octet-stream
        # alone with 415, so they are read through the JSON media type instead.
        return {
            "Authorization": "Bearer " + self.token,
            "User-Agent": "Routing/2",
            "X-GitHub-Api-Version": "2022-11-28",
            "Cache-Control": "no-cache",
            "Accept": self._binary_accept(url, binary),
        }

    def request(self, method: str, url: str, data: bytes | None = None, limit: int = 128 * 1024 * 1024, binary: bool = False, missing_ok: bool = False) -> Any:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or parsed.netloc not in {"api.github.com", "uploads.github.com"}:
            raise GitHubError("Refusing to send credentials outside GitHub API hosts")
        if binary:
            return self._binary(method, url, limit)
        headers = self.headers(url)
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=120) as response:
                payload = response.read(limit + 1)
        except urllib.error.HTTPError as exc:
            exc.close()
            if missing_ok and exc.code == 404:
                return None
            raise GitHubError(f"{method} {url.split('?')[0]}: HTTP {exc.code} {exc.reason}") from exc
        if len(payload) > limit:
            raise GitHubError("GitHub response exceeds size limit")
        return json.loads(payload) if payload else None

    def release_by_tag(self, tag: str) -> dict[str, Any] | None:
        return cast("dict[str, Any] | None", self.request("GET", self.base + "/releases/tags/" + urllib.parse.quote(tag, safe=""), missing_ok=True))

    def latest(self) -> dict[str, Any] | None:
        """Only an empty release inventory can bootstrap without a stable baseline."""
        release = self.request("GET", self.base + "/releases/latest", missing_ok=True)
        if release is None:
            if self.request("GET", self.base + "/releases?per_page=1") != []:
                raise GitHubError("Releases exist but no stable Latest release is available")
            return None
        if not isinstance(release, dict) or release.get("draft") is not False or release.get("prerelease") is not False:
            raise GitHubError("Latest must be a published stable release")
        return release

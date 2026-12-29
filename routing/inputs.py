"""Load configuration, download sources and manage the verified input cache."""

from __future__ import annotations

import concurrent.futures
import hashlib
import logging
import os
import random
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Set as AbstractSet
from pathlib import Path
from typing import Any, TypedDict, cast

from .errors import BuildError
from .net import HTTPSRedirect
from .util import file_sha256, read_json, utc_now, write_json

USER_AGENT = "Routing/2 (public routing data only)"
logger = logging.getLogger(__name__)


DEFAULT_NETWORK = {"timeout_seconds": 30, "total_timeout_seconds": 150, "retries": 3, "backoff_base": 1.0, "backoff_max": 30.0, "max_workers": 3}


def _cached_metadata(target: Path, metadata_path: Path, source: dict[str, Any]) -> dict[str, Any] | None:
    """Return verified cached metadata for a conditional GET, or None if unusable."""
    if not target.exists() or not metadata_path.exists():
        return None
    try:
        metadata = read_json(metadata_path)
    except (OSError, ValueError):
        return None
    if metadata.get("url") != source["url"] or file_sha256(target) != metadata.get("sha256"):
        return None
    return cast(dict[str, Any], metadata)


def _retry_delay(attempt: int, network: dict[str, Any]) -> float:
    base = float(network["backoff_base"]) * (2**attempt)
    capped: float = min(float(network["backoff_max"]), base)
    return capped * (0.5 + random.random() / 2)


def _extract_archive(archive_path: Path, source: dict[str, Any], target: Path) -> tuple[int, str]:
    """Extract a single member from a downloaded zip archive into target (.data).

    Returns the uncompressed size and SHA-256 of the extracted text. Extraction is
    bounded so a malicious archive cannot exhaust disk or memory."""
    if source.get("archive") != "zip":
        raise BuildError(f"Unsupported archive type: {source.get('archive')}")
    member = source.get("member")
    if not member:
        raise BuildError(f"Archive source {source['id']} must declare a member")
    max_uncompressed = int(source.get("max_uncompressed_bytes", 64 * 1024 * 1024))
    with zipfile.ZipFile(archive_path) as archive:
        names = archive.namelist()
        if member not in names:
            raise BuildError(f"Archive member {member!r} not found in {source['id']}")
        info = archive.getinfo(member)
        if info.file_size > max_uncompressed:
            raise BuildError(f"Archive member exceeds size limit: {source['id']}")
        digest = hashlib.sha256()
        size = 0
        with archive.open(info) as src, target.open("wb") as dst:
            while chunk := src.read(1024 * 1024):
                size += len(chunk)
                if size > max_uncompressed:
                    raise BuildError(f"Archive member exceeds size limit: {source['id']}")
                digest.update(chunk)
                dst.write(chunk)
    if not size:
        raise BuildError(f"Empty archive member: {source['id']}")
    return size, digest.hexdigest()


def fetch_source(source: dict[str, Any], cache: str | Path, offline: bool = False, network: dict[str, Any] | None = None) -> tuple[Path, dict[str, Any]]:
    net = {**DEFAULT_NETWORK, **(network or {})}
    cache = Path(cache)
    cache.mkdir(parents=True, exist_ok=True)
    target = cache / (source["id"] + ".data")
    metadata_path = cache / (source["id"] + ".metadata.json")
    if offline:
        if not target.exists() or not metadata_path.exists():
            raise BuildError(f"Missing offline source: {source['id']}")
        metadata = read_json(metadata_path)
        if metadata["url"] != source["url"] or file_sha256(target) != metadata["sha256"]:
            raise BuildError(f"Offline cache hash/URL mismatch: {source['id']}")
        return target, metadata
    if urllib.parse.urlsplit(source["url"]).scheme != "https":
        raise BuildError("All input URLs must use HTTPS")
    opener = urllib.request.build_opener(HTTPSRedirect())
    cached = _cached_metadata(target, metadata_path, source)
    retries = int(net["retries"])
    error: Exception | None = None
    for attempt in range(retries):
        temporary = target.with_suffix(".partial")
        try:
            started = time.monotonic()
            headers = {"User-Agent": USER_AGENT}
            if cached:
                # Conditional GET: avoid re-downloading an unchanged source.
                if cached.get("etag"):
                    headers["If-None-Match"] = cached["etag"]
                if cached.get("last_modified"):
                    headers["If-Modified-Since"] = cached["last_modified"]
            request = urllib.request.Request(source["url"], headers=headers)
            with opener.open(request, timeout=float(net["timeout_seconds"])) as response, temporary.open("wb") as stream:
                digest, size = hashlib.sha256(), 0
                while chunk := response.read(1024 * 1024):
                    size += len(chunk)
                    if size > source["max_bytes"]:
                        raise BuildError(f"Source exceeds size limit: {source['id']}")
                    if time.monotonic() - started > float(net["total_timeout_seconds"]):
                        raise BuildError(f"Source download exceeded time limit: {source['id']}")
                    digest.update(chunk)
                    stream.write(chunk)
                if not size:
                    raise BuildError(f"Empty source: {source['id']}")
                metadata = {
                    "id": source["id"],
                    "url": source["url"],
                    "effective_url": response.url,
                    "fetched_at": utc_now(),
                    "sha256": digest.hexdigest(),
                    "last_modified": response.headers.get("Last-Modified"),
                    "etag": response.headers.get("ETag"),
                    "not_modified": False,
                }
            if source.get("archive"):
                # The .data file always holds the extracted text; the raw archive is kept
                # separately so offline replay and the cache hash stay consistent.
                archive_target = cache / (source["id"] + ".archive")
                os.replace(temporary, archive_target)
                uncompressed, text_sha256 = _extract_archive(archive_target, source, target)
                metadata["archive_sha256"] = metadata["sha256"]
                metadata["sha256"] = text_sha256
                metadata["uncompressed_bytes"] = uncompressed
            else:
                os.replace(temporary, target)
            write_json(metadata_path, metadata)
            logger.info("Fetched %s: %s bytes", source["id"], f"{size:,}")
            return target, metadata
        except urllib.error.HTTPError as exc:
            try:
                temporary.unlink(missing_ok=True)
                if exc.code == 304 and cached is not None:
                    # Not modified: reuse the verified cache without touching the network again.
                    cached = dict(cached, not_modified=True)
                    write_json(metadata_path, cached)
                    logger.info("Source %s not modified (304); using cache", source["id"])
                    return target, cached
                error = exc
                if attempt < retries - 1:
                    retry_after = exc.headers.get("Retry-After") if exc.code in {429, 503} else None
                    try:
                        delay = float(retry_after) if retry_after else _retry_delay(attempt, net)
                    except ValueError:
                        delay = _retry_delay(attempt, net)
                    time.sleep(delay)
            finally:
                exc.close()
        except (OSError, urllib.error.URLError, BuildError) as exc:
            error = exc
            temporary.unlink(missing_ok=True)
            if attempt < retries - 1:
                time.sleep(_retry_delay(attempt, net))
    raise BuildError(f"Cannot fetch required source {source['id']}: {error}")


def prune_cache(cache: str | Path, *, max_age_days: int = 30, max_bytes: int = 1024**3, now: float | None = None) -> dict[str, int]:
    """Delete expired source files, then oldest files until the cache fits its budget."""
    root = Path(cache)
    if not root.exists():
        return {"removed_files": 0, "removed_bytes": 0}
    current_time = time.time() if now is None else now
    files = [path for path in root.iterdir() if path.is_file()]
    expired = [path for path in files if current_time - path.stat().st_mtime > max_age_days * 86400]
    removed_files, removed_bytes = 0, 0

    def remove(path: Path) -> None:
        nonlocal removed_files, removed_bytes
        size = path.stat().st_size
        path.unlink()
        removed_files += 1
        removed_bytes += size
        logger.info("Removed cached source %s (%d bytes)", path.name, size)

    for path in expired:
        remove(path)
    remaining = [path for path in files if path.exists()]
    total = sum(path.stat().st_size for path in remaining)
    for path in sorted(remaining, key=lambda item: item.stat().st_mtime):
        if total <= max_bytes:
            break
        size = path.stat().st_size
        remove(path)
        total -= size
    return {"removed_files": removed_files, "removed_bytes": removed_bytes}


class Configs(TypedDict):
    sources_config: dict[str, Any]
    service_config: dict[str, Any]
    registry_config: dict[str, Any]
    policy: dict[str, Any]
    popularity_config: dict[str, Any]
    sources: list[dict[str, Any]]
    psl_source: dict[str, Any]
    popularity_source: dict[str, Any]
    domain_inputs: list[dict[str, Any]]
    all_sources: list[dict[str, Any]]


def load_configs(root: Path) -> Configs:
    """Load and cross-check every input configuration, returning one bundle."""
    sources_config = read_json(root / "config/sources.json")
    service_config = read_json(root / "config/service-networks.json")
    registry_config = read_json(root / "config/registry-ip-sources.json")
    policy = read_json(root / "config/policy.json")
    popularity_config = read_json(root / "config/popularity.json")
    sources = sources_config["sources"]
    psl_source = sources_config["public_suffix_list"]
    popularity_source = popularity_config["source"]
    domain_inputs = [*sources, psl_source, popularity_source]
    registry_inputs = registry_config["sources"]
    service_inputs = (
        service_config["sources"] + service_config["protocols"]["sources"] + [s["identity_source"] for s in service_config["sources"] if "identity_source" in s]
    )
    all_sources = domain_inputs + registry_inputs + service_inputs
    if len({s["id"] for s in all_sources}) != len(all_sources):
        raise BuildError("Duplicate input source ID")
    return {
        "sources_config": sources_config,
        "service_config": service_config,
        "registry_config": registry_config,
        "policy": policy,
        "popularity_config": popularity_config,
        "sources": sources,
        "psl_source": psl_source,
        "popularity_source": popularity_source,
        "domain_inputs": domain_inputs,
        "all_sources": all_sources,
    }


def fetch_inputs(
    all_sources: list[dict[str, Any]],
    domain_inputs: list[dict[str, Any]],
    cache: Path,
    offline: bool,
    network: dict[str, Any],
    max_workers: int,
    registry_ids: AbstractSet[str] = frozenset(),
) -> tuple[dict[str, Any], dict[str, str]]:
    """Download every input source in parallel; collect per-service and per-registry fetch errors."""
    fetched: dict[str, Any] = {}
    service_errors: dict[str, str] = {}
    domain_ids = {s["id"] for s in domain_inputs}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {s["id"]: pool.submit(fetch_source, s, cache, offline, network) for s in all_sources}
        for key, future in futures.items():
            try:
                fetched[key] = future.result()
            except BuildError as exc:
                if key in registry_ids or key not in domain_ids:
                    service_errors[key] = str(exc)
                else:
                    raise
    return fetched, service_errors

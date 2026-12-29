"""Build small JSON shards for browser-side domain lookup."""

from __future__ import annotations

import base64
import hashlib
import json
import string
from pathlib import Path
from typing import Any

SHARD_KEYS = (*tuple(string.ascii_lowercase + string.digits), "_")


def profile_directory(profile: str) -> str:
    """Keep the original Full lookup URLs valid."""
    return "domains" if profile == "full" else "domains/" + profile


def integrity_hash(data: bytes) -> str:
    """Subresource Integrity value for the exact bytes served to the browser."""
    return "sha256-" + base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


def shard_key(domain: str) -> str:
    """Return the shard key for a normalized domain condition."""
    first = domain[:1].lower()
    return first if first and first in string.ascii_lowercase + string.digits else "_"


def write_domain_shards(source: Path, destination: Path) -> dict[str, Any]:
    """Write one compact shard per first character and return its index."""
    raw = source.read_bytes()
    source_sha256 = hashlib.sha256(raw).hexdigest()
    payload = json.loads(raw)
    del raw
    grouped: dict[str, dict[str, list[str]]] = {}
    total = {"domain": 0, "domain_suffix": 0}
    for rule in payload.get("rules", []):
        for kind in ("domain", "domain_suffix"):
            values = rule.get(kind, []) if isinstance(rule, dict) else []
            for value in values if isinstance(values, list) else []:
                grouped.setdefault(shard_key(value), {"domain": [], "domain_suffix": []})[kind].append(value)
    destination.mkdir(parents=True, exist_ok=True)
    shards: dict[str, dict[str, int]] = {}
    integrity: dict[str, str] = {}
    for key, shard in grouped.items():
        shard = {kind: sorted(set(values)) for kind, values in shard.items()}
        data = {"version": payload.get("version", 1), "rules": [shard]}
        encoded = (json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
        (destination / f"{key}.json").write_bytes(encoded)
        integrity[key] = integrity_hash(encoded)
        shards[key] = {kind: len(values) for kind, values in shard.items()}
        total = {kind: total.get(kind, 0) + len(shard[kind]) for kind in shard}
    index = {
        "version": payload.get("version", 1),
        "source": source.name,
        "source_sha256": source_sha256,
        "shards": shards,
        "integrity": integrity,
        "total": total,
    }
    (destination / "index.json").write_bytes((json.dumps(index, ensure_ascii=False, indent=2) + "\n").encode())
    return index

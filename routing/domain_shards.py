"""Build small JSON shards for browser-side domain lookup."""

from __future__ import annotations

import json
import string
from pathlib import Path
from typing import Any

SHARD_KEYS = (*tuple(string.ascii_lowercase + string.digits), "_")


def shard_key(domain: str) -> str:
    """Return the shard key for a normalized domain condition."""
    first = domain[:1].lower()
    return first if first and first in string.ascii_lowercase + string.digits else "_"


def write_domain_shards(source: Path, destination: Path) -> dict[str, Any]:
    """Write one compact shard per first character and return its index."""
    payload = json.loads(source.read_text(encoding="utf-8"))
    grouped: dict[str, dict[str, list[str]]] = {}
    total = {"domain": 0, "domain_suffix": 0}
    for rule in payload.get("rules", []):
        for kind in ("domain", "domain_suffix"):
            values = rule.get(kind, []) if isinstance(rule, dict) else []
            for value in values if isinstance(values, list) else []:
                grouped.setdefault(shard_key(value), {"domain": [], "domain_suffix": []})[kind].append(value)
    destination.mkdir(parents=True, exist_ok=True)
    shards: dict[str, dict[str, int]] = {}
    for key, shard in grouped.items():
        shard = {kind: sorted(set(values)) for kind, values in shard.items()}
        (destination / f"{key}.json").write_text(
            json.dumps({"version": payload.get("version", 1), "rules": [shard]}, ensure_ascii=False, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        shards[key] = {kind: len(values) for kind, values in shard.items()}
        total = {kind: total.get(kind, 0) + len(shard[kind]) for kind in shard}
    index = {"version": payload.get("version", 1), "source": "blocked-domains.json", "shards": shards, "total": total}
    (destination / "index.json").write_text(json.dumps(index, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return index

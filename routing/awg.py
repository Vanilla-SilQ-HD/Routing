"""Generate and validate the AWG Manager catalog and user presets."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .datasets import DATASET_NAMES, PRESETS
from .policy import EXCEPTIONS

DEFAULT_REPOSITORY = "Vanilla-SilQ-HD/Routing"


class AWGOutputError(ValueError):
    pass


def release_base(repository: str) -> str:
    if not isinstance(repository, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository) or set(repository.split("/")) & {".", ".."}:
        raise AWGOutputError("Invalid repository name for the AWG catalog")
    return f"https://github.com/{repository}/releases/latest/download/"


def make_catalog(base: str, generated: str) -> dict[str, Any]:
    return {"generated": generated, "sources": [{"id": "routing", "url": base + "{}", "names": list(DATASET_NAMES)}]}


def make_presets(release_base: str) -> dict[str, Any]:
    presets = [
        {
            "id": preset.identifier,
            "name": preset.title,
            "iconSlug": "router",
            "category": "custom",
            "notice": preset.notice,
            "engines": {"singbox": {"ruleSets": preset.rule_sets(release_base), "action": preset.action}},
        }
        for preset in PRESETS
    ]
    return {"presets": presets}


def validate_outputs(build_dir: Path, *, repository: str | None = None, legacy: bool = False) -> dict[str, int]:
    if repository is None:
        manifest = build_dir / "manifest.json"
        if manifest.is_file():
            try:
                repository = json.loads(manifest.read_bytes())["environment"]["repository"]
            except (KeyError, TypeError) as exc:
                raise AWGOutputError("Missing repository in the build manifest") from exc
        else:
            repository = DEFAULT_REPOSITORY
    base = release_base(repository)
    catalog = json.loads((build_dir / "catalog.json").read_bytes())
    if not isinstance(catalog, dict) or catalog.get("sources") != make_catalog(base, "")["sources"]:
        raise AWGOutputError("Catalog must contain the ordered dataset inventory and the repository's exact release URL")

    document = json.loads((build_dir / "presets.user.json").read_bytes())
    presets = document.get("presets") if isinstance(document, dict) else None
    if not isinstance(presets, list) or not all(isinstance(item, dict) for item in presets):
        raise AWGOutputError("Presets must be a list of objects")
    ids = [item.get("id") for item in presets]
    expected = list(PRESETS)
    if legacy:
        # The two historical catalogs had only VPN presets, then VPN plus the three ru-direct choices.
        expected = [preset for preset in PRESETS if preset.identifier != EXCEPTIONS]
        vpn = [preset for preset in expected if preset.action == "tunnel"]
        if len(presets) == len(vpn):
            expected = vpn
    if ids != [preset.identifier for preset in expected]:
        raise AWGOutputError("Incorrect preset inventory or order")
    for item, preset in zip(presets, expected, strict=True):
        engines = item.get("engines")
        engine = engines.get("singbox") if isinstance(engines, dict) else None
        if not isinstance(engine, dict) or engine.get("action") != preset.action:
            raise AWGOutputError(f"Preset {preset.identifier} must use the {preset.action} action")
        if engine.get("ruleSets") != preset.rule_sets(base):
            raise AWGOutputError(f"Incorrect rule-set order, tag or URL in {preset.identifier}")
    return {"catalog_datasets": len(DATASET_NAMES), "presets": len(presets)}

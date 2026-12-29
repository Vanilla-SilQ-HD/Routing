"""Self-contained interactive HTML report for a Routing build."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .datasets import DATASETS, dataset_sizes


def make_report(manifest: dict[str, Any], exclusions: list[dict[str, Any]], probes: list[dict[str, Any]]) -> str:
    repository = manifest["environment"].get("repository", "Vanilla-SilQ-HD/Routing")
    owner, project = repository.split("/", 1)
    release_base = f"https://github.com/{repository}/releases/latest/download/"
    output = manifest["output"]
    services = manifest["service_networks"]
    registry = manifest["registry_ip"]
    direct = manifest["direct_exceptions"]
    changes = manifest["domain_diff"]
    sizes = dataset_sizes(manifest)
    data = {
        "meta": {
            "repository": repository,
            "builtAt": manifest["built_at"],
            "commit": manifest["environment"].get("github_commit"),
            "pagesUrl": f"https://{owner.lower()}.github.io/{project}/",
            "releaseUrl": f"https://github.com/{repository}/releases/latest",
            "runUrl": f"https://github.com/{repository}/actions",
        },
        "summary": {
            "domains": output["total_conditions"],
            "exact": output["exact"],
            "suffix": output["suffix"],
            "srsBytes": output["srs_bytes"],
            "coreDomains": manifest["core"]["output"]["total_conditions"],
            "smartDomains": manifest["smart"]["output"]["total_conditions"],
            "registryCidrPrefixes": manifest["registry_cidr"]["output"]["total_prefixes"],
            "sources": len(manifest["sources"]),
            "servicePrefixes": services["output"]["total_prefixes"],
            "registryPrefixes": registry["output"]["total_prefixes"],
            "directRules": direct["output"]["total_conditions"],
            "added": changes["added"],
            "removed": changes["removed"],
            "effectiveAdded": changes["effective_added"],
            "effectiveRemoved": changes["effective_removed"],
        },
        "downloads": [
            {
                "name": dataset.name,
                "title": dataset.title,
                "description": dataset.description,
                "url": release_base + dataset.name + ".srs",
                "shaUrl": release_base + dataset.name + ".srs.sha256",
                "sha256": output["files"][dataset.name + ".srs"],
                "bytes": sizes[dataset.name],
            }
            for dataset in DATASETS
        ],
        "sources": [
            {
                "id": source["id"],
                "url": source["url"],
                "conditions": source["unique_conditions"],
                "ips": source["ip_addresses"],
                "invalid": source["invalid"],
                "filtered": source["filtered_conditions"],
                "sha256": source["sha256"],
            }
            for source in manifest["sources"]
        ],
        "probes": probes,
        "changes": manifest.get("domain_changes", changes),
        "exclusions": exclusions,
        "services": {
            "baseline": services["validation"]["baseline"],
            "sources": [
                {
                    "service": source["service"],
                    "url": source["url"],
                    "ipv4": source["ipv4_prefixes"],
                    "ipv6": source["ipv6_prefixes"],
                }
                for source in services["sources"]
            ],
        },
        "lookup": {
            "base": "domains/",
            "index": "domains/index.json",
            "sha256": output["files"]["blocked-domains.json"],
            "exact": output["exact"],
            "suffix": output["suffix"],
        },
        "registry": registry["output"],
        "registryCidr": manifest["registry_cidr"]["output"],
        "directRulesList": manifest["direct_exceptions"].get("rules", []),
        "validation": {
            "domainBaseline": manifest["validation"]["baseline"],
            "serviceBaseline": services["validation"]["baseline"],
            "registryBaseline": registry["validation"]["baseline"],
            "compiler": manifest["compiler"],
            "scope": manifest["scope"],
        },
    }
    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    directory = Path(__file__).parent / "web"
    template = (directory / "report.html").read_text(encoding="utf-8").rstrip("\n")
    css = (directory / "report.css").read_text(encoding="utf-8").rstrip("\n")
    script = "\n".join((directory / name).read_text(encoding="utf-8").rstrip("\n") for name in ("lookup.js", "report.js"))
    return template.replace("__STYLE__", css).replace("__SCRIPT__", script).replace("__PAYLOAD__", payload)

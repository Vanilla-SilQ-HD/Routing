"""Build the rule sets. Keep historical imports available to script users."""

from __future__ import annotations

import argparse
import logging
import subprocess
import sys
from pathlib import Path

if str(Path(__file__).resolve().parents[1]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from routing.awg import make_catalog, make_presets, release_base
from routing.builder import build
from routing.changes import _read_domain_snapshot, _snapshot_name, _write_domain_snapshot, domain_groups, make_domain_diff, read_previous, validate_previous
from routing.compiler import compile_and_verify
from routing.domains import PublicSuffixes, normalize_domain, parents, uncovered_domains
from routing.errors import BuildError, RoutingError
from routing.inputs import DEFAULT_NETWORK, USER_AGENT, _cached_metadata, _extract_archive, _retry_delay, fetch_inputs, fetch_source, load_configs, prune_cache
from routing.ip_sets import exact_networks, validate_registry
from routing.net import HTTPSRedirect
from routing.networks import coverage, normalize_networks, parse_networks, prepare_services, prepare_udp_sources, restore_services, udp_rule
from routing.parsers import parse_popularity, parse_source, read_manual_rules
from routing.pipeline import ParsedSource, apply_policy, minimize_domains, parse_domains
from routing.recipe import recipe_hashes
from routing.report import make_report
from routing.util import file_sha256, read_json, utc_now, write_json
from scripts.logging_utils import configure_logging

__all__ = [
    "DEFAULT_NETWORK",
    "USER_AGENT",
    "BuildError",
    "HTTPSRedirect",
    "ParsedSource",
    "PublicSuffixes",
    "RoutingError",
    "_cached_metadata",
    "_extract_archive",
    "_read_domain_snapshot",
    "_retry_delay",
    "_snapshot_name",
    "_write_domain_snapshot",
    "apply_policy",
    "build",
    "compile_and_verify",
    "coverage",
    "domain_groups",
    "exact_networks",
    "fetch_inputs",
    "fetch_source",
    "file_sha256",
    "load_configs",
    "main",
    "make_catalog",
    "make_domain_diff",
    "make_presets",
    "make_report",
    "minimize_domains",
    "normalize_domain",
    "normalize_networks",
    "parents",
    "parse_domains",
    "parse_networks",
    "parse_popularity",
    "parse_source",
    "prepare_services",
    "prepare_udp_sources",
    "prune_cache",
    "read_json",
    "read_manual_rules",
    "read_previous",
    "recipe_hashes",
    "release_base",
    "restore_services",
    "udp_rule",
    "uncovered_domains",
    "utc_now",
    "validate_previous",
    "validate_registry",
    "write_json",
]

ROOT = Path(__file__).resolve().parents[1]
logger = logging.getLogger(__name__)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(ROOT))
    parser.add_argument("--offline", action="store_true", help="Replay only SHA-256-verified cached inputs; no network")
    parser.add_argument("--fetch-only", action="store_true")
    parser.add_argument("--previous", help="Previous successful/approved manifest.json for drift guards")
    parser.add_argument("--allow-large-change", action="store_true", help="Stage a large coverage growth as a candidate pre-release instead of failing")
    parser.add_argument(
        "--allow-source-drop",
        action="store_true",
        help="Stage a large source drop for review only if Full still covers every rule in the verified previous snapshot",
    )
    parser.add_argument("--previous-rules", help="Previous blocked-domains.json for the semantic diff")
    parser.add_argument("--output", help="A new, empty output directory")
    parser.add_argument("--sing-box", help="Path to the pinned sing-box compiler")
    parser.add_argument("--max-workers", type=int, default=None, choices=range(1, 17), metavar="1..16")
    parser.add_argument("--cache-max-age-days", type=int, default=30)
    parser.add_argument("--cache-max-bytes", type=int, default=1024**3)
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()
    configure_logging(args.debug)
    if args.cache_max_age_days < 1 or args.cache_max_bytes < 1:
        parser.error("cache limits must be positive")
    try:
        build(args)
    except (BuildError, ValueError, OSError, KeyError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        logger.error("BUILD FAILED: %s", exc)
        if isinstance(exc, subprocess.CalledProcessError):
            logger.error("%s", exc.stderr or "")
        raise SystemExit(1)


if __name__ == "__main__":
    main()

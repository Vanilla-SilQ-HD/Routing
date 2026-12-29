"""Ordered routing decisions shared by sing-box, AWG Manager and the guide."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

PROFILE_TAGS = {"full": "routing", "compact": "routing-core", "smart": "routing-smart"}
RU_DIRECT_TIERS = ("lite", "standard", "full")
VOICE = "routing-services-udp"
EXCEPTIONS = "routing-direct-exceptions"
SERVICES = "routing-services"
REGISTRY = "routing-registry-ip"
WIDE_CIDR = "routing-registry-ip-cidr"
DEFAULT_OUTBOUND = "direct"


@dataclass(frozen=True)
class Route:
    tags: tuple[str, ...]
    outbound: Literal["vpn", "direct"]


def routes(profile: str, *, voice: bool = True, ru_direct: str | None = None, wide_cidr: bool = False) -> tuple[Route, ...]:
    """The first matching group wins, after the user's local and system rules."""
    if profile not in PROFILE_TAGS:
        raise ValueError(f"Unknown VPN profile: {profile}")
    if ru_direct is not None and ru_direct not in RU_DIRECT_TIERS:
        raise ValueError(f"Unknown ru-direct tier: {ru_direct}")
    result = []
    if voice:
        result.append(Route((VOICE,), "vpn"))
    result.append(Route((EXCEPTIONS,), "direct"))
    result.append(Route((PROFILE_TAGS[profile], SERVICES), "vpn"))
    if ru_direct:
        result.append(Route(("routing-ru-direct-" + ru_direct,), "direct"))
    result.append(Route((REGISTRY,), "vpn"))
    if wide_cidr:
        result.append(Route((WIDE_CIDR,), "vpn"))
    return tuple(result)


def vpn_tags(profile: str) -> tuple[str, ...]:
    """An AWG preset assigns a single action to all of its rule sets."""
    return tuple(tag for route in routes(profile) if route.outbound == "vpn" for tag in route.tags)

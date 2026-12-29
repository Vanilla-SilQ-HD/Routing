"""Evaluate the project's ordered rule sets for a destination, without DNS or network access."""

from __future__ import annotations

import ipaddress
from collections.abc import Collection, Iterable, Mapping
from dataclasses import asdict, dataclass
from typing import Any

from .domains import match_rule, normalize_domain
from .networks import udp_rule
from .policy import DEFAULT_OUTBOUND, PROFILE_TAGS, REGISTRY, SERVICES, VOICE, WIDE_CIDR, routes

Address = ipaddress.IPv4Address | ipaddress.IPv6Address
Network = ipaddress.IPv4Network | ipaddress.IPv6Network
ACTIONS = {"vpn": "VPN", "direct": "Direct"}


@dataclass(frozen=True)
class Destination:
    domain: str | None = None
    ip: str | None = None
    network: str | None = None
    port: int | None = None

    def __post_init__(self) -> None:
        if self.domain is None and self.ip is None:
            raise ValueError("Provide a domain, an IP address, or both")
        if self.domain is not None:
            object.__setattr__(self, "domain", normalize_domain(self.domain))
        if self.ip is not None:
            if not isinstance(self.ip, str) or "%" in self.ip:
                raise ValueError("Expected a plain IP address")
            object.__setattr__(self, "ip", str(ipaddress.ip_address(self.ip)))
        if self.network not in (None, "tcp", "udp"):
            raise ValueError("Expected tcp or udp")
        if self.port is not None and (type(self.port) is not int or not 1 <= self.port <= 65535):
            raise ValueError("Destination port must be between 1 and 65535")


class Prefixes:
    """Group prefixes by family and length. A lookup never scans the registry."""

    def __init__(self, networks: Iterable[Network]) -> None:
        self.groups: dict[int, dict[int, set[int]]] = {4: {}, 6: {}}
        for network in networks:
            shift = network.max_prefixlen - network.prefixlen
            self.groups[network.version].setdefault(shift, set()).add(int(network.network_address) >> shift)

    def match(self, address: Address) -> str | None:
        groups = self.groups[address.version]
        for shift in sorted(groups):
            prefix = int(address) >> shift
            if prefix in groups[shift]:
                return f"{type(address)(prefix << shift)}/{address.max_prefixlen - shift}"
        return None


@dataclass(frozen=True)
class UDPGroup:
    prefixes: Prefixes
    ports: tuple[tuple[int, int], ...]

    @classmethod
    def parse(cls, rule: dict[str, Any]) -> UDPGroup:
        data = udp_rule(rule)
        networks = Prefixes(ipaddress.ip_network(cidr) for cidr in data["ip_cidr"])
        ranges = tuple((int(low), int(high)) for low, high in (value.split(":") for value in data["port_range"]))
        return cls(networks, ranges)


@dataclass(frozen=True)
class RuleSet:
    exact: Collection[str] = ()
    suffix: Collection[str] = ()
    prefixes: Prefixes | None = None
    udp: tuple[UDPGroup, ...] = ()


@dataclass(frozen=True)
class Match:
    tag: str
    decision: str
    kind: str
    value: str
    port_range: str | None = None


@dataclass(frozen=True)
class Decision:
    matches: tuple[Match, ...]

    @property
    def winner(self) -> Match | None:
        return self.matches[0] if self.matches else None

    @property
    def decision(self) -> str:
        return self.winner.decision if self.winner else ACTIONS[DEFAULT_OUTBOUND]

    def trace(self) -> dict[str, Any]:
        return {"decision": self.decision, "winner": self.winner.tag if self.winner else None, "matches": [asdict(m) for m in self.matches]}


def applicable(tag: str, dest: Destination) -> bool:
    if tag in PROFILE_TAGS.values():
        return dest.domain is not None
    if tag == VOICE:
        return dest.ip is not None and dest.network == "udp" and dest.port is not None
    if tag in (SERVICES, REGISTRY, WIDE_CIDR):
        return dest.ip is not None
    return True


def decide(
    dest: Destination, rules: Mapping[str, RuleSet], *, profile: str = "full", voice: bool = True, ru_direct: str | None = None, wide_cidr: bool = False
) -> Decision:
    """Return one best match per condition type and tag, in first-match order."""
    matches: list[Match] = []
    address = ipaddress.ip_address(dest.ip) if dest.ip else None
    for route in routes(profile, voice=voice, ru_direct=ru_direct, wide_cidr=wide_cidr):
        action = ACTIONS[route.outbound]
        for tag in route.tags:
            if not applicable(tag, dest):
                continue
            group = rules[tag]
            if dest.domain and (domain := match_rule(dest.domain, group.exact, group.suffix)):
                matches.append(Match(tag, action, *domain))
            if address is None:
                continue
            if group.prefixes and (prefix := group.prefixes.match(address)):
                matches.append(Match(tag, action, "ip_cidr", prefix))
            if dest.network == "udp" and dest.port is not None:
                for udp in group.udp:
                    if prefix := udp.prefixes.match(address):
                        for low, high in udp.ports:
                            if low <= dest.port <= high:
                                matches.append(Match(tag, action, "ip_cidr", prefix, f"{low}:{high}"))
                                break
    return Decision(tuple(matches))

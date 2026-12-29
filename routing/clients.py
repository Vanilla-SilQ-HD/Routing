"""Generate sing-box fragments for example configs and the setup page."""

from __future__ import annotations

from typing import Any

from .awg import DEFAULT_REPOSITORY, release_base
from .datasets import RU_DIRECT_RULESETS, rule_url
from .policy import DEFAULT_OUTBOUND, EXCEPTIONS, PROFILE_TAGS, routes


def example(profile: str, *, tun: bool, repository: str = DEFAULT_REPOSITORY, wide_cidr: bool = False) -> dict[str, Any]:
    groups = routes(profile, ru_direct="lite", wide_cidr=wide_cidr)
    base = release_base(repository)
    sources = [
        {
            "type": "remote",
            "tag": tag,
            "format": "binary",
            "url": rule_url(tag, base),
            "http_client": {"detour": "direct"},
            "update_interval": "24h" if tag in RU_DIRECT_RULESETS else "6h",
        }
        for group in groups
        for tag in group.tags
    ]
    config: dict[str, Any] = {
        "log": {"level": "warn"},
        "experimental": {"cache_file": {"enabled": True}},
        "dns": {
            "servers": [
                {"type": "https", "tag": "dns-vpn", "server": "8.8.8.8", "detour": "vpn"},
                {"type": "local", "tag": "dns-direct"},
            ],
            "rules": [
                {"rule_set": [tag], "server": "dns-" + group.outbound} for group in groups for tag in group.tags if tag in (EXCEPTIONS, PROFILE_TAGS[profile])
            ],
            "final": "dns-direct",
            "strategy": "prefer_ipv4",
        },
    }
    if tun:
        config["inbounds"] = [
            {"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"], "mtu": 1400, "auto_route": True, "strict_route": True, "stack": "system"}
        ]
    config["outbounds"] = [{"type": "direct", "tag": "direct"}, {"type": "socks", "tag": "vpn", "server": "127.0.0.1", "server_port": 1080}]
    config["route"] = {
        "default_domain_resolver": "dns-direct",
        "rule_set": sources,
        "rules": [{"action": "sniff"}, *({"rule_set": list(group.tags), "action": "route", "outbound": group.outbound} for group in groups)],
        "final": DEFAULT_OUTBOUND,
    }
    return config

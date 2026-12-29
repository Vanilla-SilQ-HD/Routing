"""Generate sing-box examples and the rule order in the connection guide."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

if str(Path(__file__).resolve().parents[1]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from routing.awg import DEFAULT_REPOSITORY, release_base
from routing.datasets import RU_DIRECT_RULESETS, rule_url
from routing.policy import DEFAULT_OUTBOUND, EXCEPTIONS, PROFILE_TAGS, SERVICES, VOICE, WIDE_CIDR, routes

ROOT = Path(__file__).resolve().parents[1]
BEGIN = "<!-- BEGIN GENERATED:routes -->"
END = "<!-- END GENERATED:routes -->"


def example(profile: str, *, tun: bool) -> dict[str, Any]:
    groups = routes(profile, ru_direct="lite")
    base = release_base(DEFAULT_REPOSITORY)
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


def order_table() -> str:
    labels = {
        VOICE: f"`{VOICE}`, если нужен Discord Voice",
        PROFILE_TAGS["smart"]: f"Доменный профиль и `{SERVICES}`",
        "routing-ru-direct-lite": "Один профиль `ru-direct`, по выбору",
        WIDE_CIDR: f"`{WIDE_CIDR}`, если нужны широкие подсети",
    }
    actions = {"vpn": "VPN", "direct": "Direct"}
    rows = [("Локальные и системные правила", "По конфигурации")]
    for group in routes("smart", ru_direct="lite", wide_cidr=True):
        tag = group.tags[0]
        rows.append((labels.get(tag, f"`{tag}`"), actions[group.outbound]))
    rows.append(("Трафик по умолчанию", actions[DEFAULT_OUTBOUND]))
    return "\n".join(
        ["| Порядок | Правило | Маршрут |", "| --- | --- | --- |", *(f"| {i} | {label} | {action} |" for i, (label, action) in enumerate(rows, 1))]
    )


def generated_files(root: Path) -> dict[Path, str]:
    guide = root / "docs/USER_GUIDE.md"
    text = guide.read_text(encoding="utf-8")
    if text.count(BEGIN) != 1 or text.count(END) != 1 or text.index(BEGIN) >= text.index(END):
        raise ValueError("Missing or repeated route table markers")
    files = {guide: text.split(BEGIN)[0] + BEGIN + "\n" + order_table() + "\n" + END + text.split(END)[1]}
    for client, profile in (("client", "smart"), ("router", "full")):
        data = example(profile, tun=client == "client")
        files[root / f"examples/singbox-{client}.json"] = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    return files


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Fail if any generated file differs")
    args = parser.parse_args()
    for path, content in generated_files(ROOT).items():
        if args.check:
            if not path.is_file() or path.read_text(encoding="utf-8") != content:
                raise SystemExit(f"Stale {path.name}. Run python scripts/gen_routes.py")
        else:
            path.write_text(content, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()

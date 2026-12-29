"""Generate sing-box examples and the rule order in the connection guide."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if str(Path(__file__).resolve().parents[1]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from routing.clients import example
from routing.policy import DEFAULT_OUTBOUND, PROFILE_TAGS, SERVICES, VOICE, WIDE_CIDR, routes

ROOT = Path(__file__).resolve().parents[1]
BEGIN = "<!-- BEGIN GENERATED:routes -->"
END = "<!-- END GENERATED:routes -->"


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

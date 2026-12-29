"""Single registry of the rule-set datasets produced by the build.

Every consumer (build catalog, release publisher, AWG output validator, HTML
report, Pages step) reads the inventory from here instead of keeping its own copy.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from .policy import EXCEPTIONS, PROFILE_TAGS, REGISTRY, RU_DIRECT_TIERS, SERVICES, VOICE, WIDE_CIDR, vpn_tags


@dataclass(frozen=True)
class Dataset:
    name: str  # file stem, e.g. "blocked-domains-core"
    title: str  # human title used in the report and release body
    description: str  # short purpose
    kind: str  # "domain" | "cidr"
    manifest_key: str | None  # manifest section carrying srs_bytes for this set
    preset_tag: str | None = None  # rule-set tag used by the AWG Manager presets


DATASETS: tuple[Dataset, ...] = (
    Dataset("blocked-domains", "Домены · Full", "Полная база для маршрутизации и DNS", "domain", None, PROFILE_TAGS["full"]),
    Dataset("blocked-domains-core", "Домены · Compact", "Компактная база для слабых устройств", "domain", "core", PROFILE_TAGS["compact"]),
    Dataset("blocked-domains-smart", "Домены · Smart", "Compact + популярные домены из Full (Tranco)", "domain", "smart", PROFILE_TAGS["smart"]),
    Dataset("blocked-services-ip", "Сети приложений", "Проверенные сети Telegram", "cidr", "service_networks", SERVICES),
    Dataset("blocked-services-udp", "Сети приложений · UDP", "Сети сервисов только для UDP", "cidr", "service_udp", VOICE),
    Dataset("blocked-registry-ip", "Точные IP", "Только /32 и /128 из блок-листов", "cidr", "registry_ip", REGISTRY),
    Dataset("blocked-registry-ip-cidr", "Широкие CIDR", "Необязательное дополнение с предупреждением", "cidr", "registry_cidr", WIDE_CIDR),
    Dataset("routing-direct-exceptions", "Direct-исключения", "Приоритетные правила Direct", "domain", "direct_exceptions", EXCEPTIONS),
)

DATASET_NAMES: tuple[str, ...] = tuple(d.name for d in DATASETS)

RU_DIRECT_RELEASE = "https://github.com/kyoresuas/ru-direct/releases/latest/download/"
RU_DIRECT_RULESETS = {"routing-ru-direct-" + tier: RU_DIRECT_RELEASE + f"ru-{tier}.singbox.srs" for tier in RU_DIRECT_TIERS}


@dataclass(frozen=True)
class Preset:
    identifier: str  # preset id consumed by AWG Manager
    title: str  # display name
    tags: tuple[str, ...]  # rule-set tags, in evaluation order
    notice: str  # user-facing caveat
    action: Literal["tunnel", "direct"] = "tunnel"

    def rule_sets(self, release_base: str) -> list[dict[str, str]]:
        return [{"tag": tag, "url": rule_url(tag, release_base)} for tag in self.tags]


PRESET_FILES: dict[str, str] = {dataset.preset_tag: dataset.name + ".srs" for dataset in DATASETS if dataset.preset_tag}


def rule_url(tag: str, release_base: str) -> str:
    if tag in RU_DIRECT_RULESETS:
        return RU_DIRECT_RULESETS[tag]
    return release_base + PRESET_FILES[tag]


PRESETS: tuple[Preset, ...] = (
    Preset(
        "routing-full",
        "Routing · Full",
        vpn_tags("full"),
        "Полная доменная база и точные IP. Добавьте отдельный пресет Direct-исключений.",
    ),
    Preset(
        "routing-compact",
        "Routing · Compact",
        vpn_tags("compact"),
        "Компактная база без двух крупнейших реестров. Добавьте отдельный пресет Direct-исключений.",
    ),
    Preset(
        "routing-smart",
        "Routing · Smart",
        vpn_tags("smart"),
        "Compact с популярными доменами из Full. Добавьте отдельный пресет Direct-исключений.",
    ),
    Preset("routing-wide-cidr", "Routing · Wide CIDR", (WIDE_CIDR,), "Дополнительные широкие CIDR. Подключайте только после проверки покрытия."),
    Preset(
        "routing-services-udp",
        "Routing · Сервисы UDP",
        (VOICE,),
        "Discord Voice по UDP. Ставьте выше Direct-исключений. Уже входит в VPN-профили.",
    ),
    Preset(
        EXCEPTIONS,
        "Routing · Direct-исключения",
        (EXCEPTIONS,),
        "Поставьте после Discord Voice и перед доменным VPN-профилем.",
        action="direct",
    ),
    Preset(
        "routing-ru-direct-lite",
        "Routing · ru-direct Lite",
        ("routing-ru-direct-lite",),
        "Банки, госуслуги и другие основные российские сервисы. Поставьте после доменного VPN и сетей приложений, перед точными IP.",
        action="direct",
    ),
    Preset(
        "routing-ru-direct-standard",
        "Routing · ru-direct Standard",
        ("routing-ru-direct-standard",),
        "Все сервисы каталога ru-direct. Поставьте после доменного VPN и сетей приложений, перед точными IP.",
        action="direct",
    ),
    Preset(
        "routing-ru-direct-full",
        "Routing · ru-direct Full",
        ("routing-ru-direct-full",),
        "Standard с дополнительными российскими подсетями. Поставьте после доменного VPN и сетей приложений, перед точными IP.",
        action="direct",
    ),
)


def dataset_sizes(manifest: dict[str, Any]) -> dict[str, int]:
    """Map each dataset name to its compiled SRS size from a build manifest."""
    sizes: dict[str, int] = {}
    for dataset in DATASETS:
        if dataset.manifest_key is None:
            sizes[dataset.name] = manifest["output"]["srs_bytes"]
        else:
            sizes[dataset.name] = manifest[dataset.manifest_key]["output"]["srs_bytes"]
    return sizes

# IP-наборы

| Файл | Покрытие |
| --- | --- |
| `blocked-services-ip.srs` | Проверенные сети Telegram |
| `blocked-services-udp.srs` | Discord Voice, только UDP на порты назначения 50000–50099 в сетях из списка |
| `blocked-registry-ip.srs` | Точные публичные `/32` и `/128`, а также отдельные сети Telegram |
| `blocked-registry-ip-cidr.srs` | Исходные широкие CIDR для отдельного подключения |

Используйте IP-наборы в маршрутизации. Для обычных IP-наборов ставьте Direct-исключения выше. UDP-набор подключайте отдельным правилом с `network: udp` выше Direct-исключений. Узкое исключение для UDP ставьте выше этого правила.

Общие адреса CDN могут обслуживать разные сайты. Для YouTube используйте доменные правила Full или Smart. Адреса собеседников в P2P-звонках могут выходить за пределы сервисных сетей.

Сборка сверяет сети Telegram по официальному списку и BGP-анонсам выделенных AS, а Discord voice собирает из отдельного источника. Для проверки конкретного выпуска используйте его `manifest.json`. [Конфигурация сервисов](../config/service-networks.json) · [IP-источники](../config/registry-ip-sources.json) · [Последний релиз](https://github.com/Vanilla-SilQ-HD/Routing/releases/latest)

## Источники и лицензии

Доменные источники и их URL указаны в [конфигурации](../config/sources.json).

Исходные источники сохраняют собственные лицензии. Там, где источник требует указания авторства или распространения на тех же условиях, это требование имеет приоритет для соответствующих записей.

| Источник | Лицензия / условия |
| --- | --- |
| Antifilter (full, community, ipresolve, subnet) | Публичные блок-листы RunetFreedom; свободное использование с указанием источника |
| Loyalsoldier geoip | [Loyalsoldier/geoip](https://github.com/Loyalsoldier/geoip) — MIT |
| hoaxisr Discord voice | [hoaxisr/rulesets](https://github.com/hoaxisr/rulesets) — условия репозитория |
| Re-filter / ipsum | [Re-filter-lists](https://github.com/1andrevich/Re-filter-lists) — условия репозитория |
| itdog allow-domains | [allow-domains](https://github.com/itdoginfo/allow-domains) — условия репозитория |
| hoaxisr / vernette rulesets (RKN, unavailable, сервисы) | [hoaxisr/rulesets](https://github.com/hoaxisr/rulesets) — условия репозитория |
| amatol/awgmanager-lists | [awgmanager-lists](https://github.com/amatol/awgmanager-lists) — агрегат открытых списков |
| RockBlack-VPN | [ip-address](https://github.com/RockBlack-VPN/ip-address) — условия репозитория |
| kyoresuas ru-direct (Lite, Standard, Full) | [MIT](https://github.com/kyoresuas/ru-direct/blob/main/LICENSE) |
| Tranco top-1M (популярность для Smart) | [Tranco](https://tranco-list.eu/) — исследовательский рейтинг, свободное использование с указанием источника |
| Public Suffix List | [MPL 2.0](https://publicsuffix.org/list/) |

# Подключение

[Выберите клиент и профиль](https://vanilla-silq-hd.github.io/Routing/). Нужны sing-box 1.14+ и рабочее VPN-подключение.

Для новой установки начните со **Smart**. Если у вас уже работает Full, менять его не нужно.

| Профиль | Доменные правила |
| --- | --- |
| [Full](https://github.com/Vanilla-SilQ-HD/Routing/releases/latest/download/blocked-domains.srs) | Максимальное покрытие |
| [Compact](https://github.com/Vanilla-SilQ-HD/Routing/releases/latest/download/blocked-domains-core.srs) | Меньше правил и ниже требования к памяти |
| [Smart](https://github.com/Vanilla-SilQ-HD/Routing/releases/latest/download/blocked-domains-smart.srs) | Compact с популярными доменами из Full |

## AWG Manager

1. Сохраните [пресеты](https://vanilla-silq-hd.github.io/Routing/presets.user.json) в каталоге данных AWG Manager. Если файл уже есть, объедините массивы `presets`. Примените один VPN-профиль и назначьте ему своё подключение. [Каталог](https://github.com/Vanilla-SilQ-HD/Routing/releases/latest/download/catalog.json)
2. Импортируйте **Routing · Direct-исключения** и поместите его перед доменным VPN-правилом. Если `routing-direct-exceptions` уже подключён вручную, оставьте одно правило. [SRS с исключениями](https://github.com/Vanilla-SilQ-HD/Routing/releases/latest/download/routing-direct-exceptions.srs)
3. Сверьте порядок с таблицей. Discord Voice уже входит в VPN-профиль. Если он нужен, поместите его выше Direct-исключений. Протокол UDP и порты 50000–50099 заданы в SRS.

<!-- BEGIN GENERATED:routes -->
| Порядок | Правило | Маршрут |
| --- | --- | --- |
| 1 | Локальные и системные правила | По конфигурации |
| 2 | `routing-services-udp`, если нужен Discord Voice | VPN |
| 3 | `routing-direct-exceptions` | Direct |
| 4 | Доменный профиль и `routing-services` | VPN |
| 5 | Один профиль `ru-direct`, по выбору | Direct |
| 6 | `routing-registry-ip` | VPN |
| 7 | `routing-registry-ip-cidr`, если нужны широкие подсети | VPN |
| 8 | Трафик по умолчанию | Direct |
<!-- END GENERATED:routes -->

Для `ru-direct` выберите в пресетах Lite, Standard или Full. Lite покрывает основные сервисы, Standard добавляет остальные сервисы каталога, Full включает дополнительные российские подсети. Lite уступает более раннему правилу. Например, если домен банка уже совпал с VPN-профилем, одного Lite недостаточно для прямого подключения. Если точные IP и домены объединены в одном VPN-правиле, вынесите `routing-registry-ip` в отдельное правило ниже `ru-direct`. [Профили ru-direct](https://github.com/kyoresuas/ru-direct#готовый-список)

## sing-box

[Скопируйте блоки](https://vanilla-silq-hd.github.io/Routing/) для sing-box или возьмите `route.rule_set`, `route.rules` и `route.final` из примера. Сохраните свои системные правила и подставьте имена своих outbound. В примерах подключён `ru-direct` Lite, а VPN доступен через SOCKS `127.0.0.1:1080`. [Клиент](../examples/singbox-client.json) · [Роутер](../examples/singbox-router.json)

Для DNS используйте доменные наборы и ставьте доменные Direct-исключения выше VPN DNS. Если GitHub доступен только через VPN, укажите его для загрузки наборов и проверьте запуск с пустым кешем.

Резервные SRS доступны на Pages по тем же именам файлов. [Зеркало Full](https://vanilla-silq-hd.github.io/Routing/blocked-domains.srs)

## Проверка

- Проверьте в журнале outbound для VPN-ресурса, обычного сайта и Direct-исключения. [Поиск домена и примеры](https://vanilla-silq-hd.github.io/Routing/#lookup) · [Проверка IP, порта и Lite](CLI.md#почему-выбран-маршрут)
- При высоком расходе памяти выберите Compact. Подключайте широкие CIDR отдельно после проверки покрытия. [IP-наборы](IP-COVERAGE.md)
- Для своего форка используйте примеры ручных правил. Ошибки маршрутизации сообщайте через специальную форму. [Примеры](../config/example-config/README.md) · [Сообщить об ошибке](https://github.com/Vanilla-SilQ-HD/Routing/issues/new?template=unrouted.yml)

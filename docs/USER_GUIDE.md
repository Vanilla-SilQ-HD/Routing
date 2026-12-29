# Подключение

Требуются sing-box 1.14+ и настроенное VPN-подключение.

| Профиль | Доменные правила |
| --- | --- |
| [Full](https://github.com/Vanilla-SilQ-HD/Routing/releases/latest/download/blocked-domains.srs) | Максимальное покрытие |
| [Compact](https://github.com/Vanilla-SilQ-HD/Routing/releases/latest/download/blocked-domains-core.srs) | Меньше правил и ниже требования к памяти |
| [Smart](https://github.com/Vanilla-SilQ-HD/Routing/releases/latest/download/blocked-domains-smart.srs) | Compact с популярными доменами из Full |

## AWG Manager

1. Импортируйте нужный VPN-профиль и назначьте ему своё подключение. Если `presets.user.json` уже есть в каталоге данных, объедините массивы `presets`. [Каталог](https://github.com/Vanilla-SilQ-HD/Routing/releases/latest/download/catalog.json) · [Пресеты](https://vanilla-silq-hd.github.io/Routing/presets.user.json)
2. Добавьте отдельный Remote Rule Set `routing-direct-exceptions` формата Binary с обновлением через `6h`. [SRS с исключениями](https://github.com/Vanilla-SilQ-HD/Routing/releases/latest/download/routing-direct-exceptions.srs)
3. Примените порядок правил из таблицы. Для Discord Voice используйте отдельное правило. Протокол и порты уже заданы в SRS.

| Порядок | Правило | Маршрут |
| --- | --- | --- |
| 1 | Локальные и системные правила | По конфигурации |
| 2 | `routing-services-udp`, если нужен Discord Voice | VPN, только UDP на порты 50000–50099 в сетях из списка |
| 3 | `routing-direct-exceptions` | Direct |
| 4 | Доменный профиль, `routing-services` | VPN |
| 5 | Один профиль `ru-direct`, по выбору | Direct |
| 6 | `routing-registry-ip` | VPN |
| 7 | Трафик по умолчанию | Direct |

Для `ru-direct` выберите в пресетах Lite, Standard или Full. Lite покрывает основные сервисы, Standard добавляет остальные сервисы каталога, Full включает дополнительные российские подсети. Если точные IP и домены объединены в одном VPN-правиле, вынесите `routing-registry-ip` в отдельное правило ниже `ru-direct`. [Профили ru-direct](https://github.com/kyoresuas/ru-direct#готовый-список)

## sing-box

Возьмите `route.rule_set`, `route.rules` и `route.final` из примера и подставьте имена своих outbound. В примерах подключён `ru-direct` Lite, а VPN доступен через SOCKS `127.0.0.1:1080`. [Клиент](../examples/singbox-client.json) · [Роутер](../examples/singbox-router.json)

Для DNS используйте доменные наборы и ставьте доменные Direct-исключения выше VPN DNS. Если GitHub доступен только через VPN, укажите его для загрузки наборов и проверьте запуск с пустым кешем.

Резервные SRS доступны на Pages по тем же именам файлов. [Зеркало Full](https://vanilla-silq-hd.github.io/Routing/blocked-domains.srs)

## Проверка

- Проверьте в журнале outbound для VPN-ресурса, обычного сайта и Direct-исключения. [Поиск в доменной базе](https://vanilla-silq-hd.github.io/Routing/#lookup)
- При высоком расходе памяти выберите Compact. Подключайте широкие CIDR отдельно после проверки покрытия. [IP-наборы](IP-COVERAGE.md)
- Для своего форка используйте примеры ручных правил. Ошибки маршрутизации сообщайте через специальную форму. [Примеры](../config/example-config/README.md) · [Сообщить об ошибке](https://github.com/Vanilla-SilQ-HD/Routing/issues/new?template=unrouted.yml)

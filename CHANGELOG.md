# Changelog

Изменения рецепта сборки: новые источники, политика, профили, поведение сборки и публикации. Ежедневные обновления данных сюда не включаются — они видны в `domain-changes.json` каждого релиза.

Формат: дата + краткое описание. Проект не использует SemVer для данных, но версионирует релизы по дате сборки.

## 2026-12-03

### Добавлено
- **Пробы по IP** (`config/probes.json → ips`/`ip_expectations`): проверяют попадание контрольных адресов в `blocked-services-ip`/`blocked-registry-ip` до Direct-исключений; `Direct` требует отсутствия адреса во всех наборах.
- Документация о пределах покрытия **YouTube** в `docs/IP-COVERAGE.md`: `googlevideo.com` и сети Google не подключаются как IP-наборы.
- **Голос Discord** (`blocked-services-udp.srs`, пресет `routing-services-udp`): UDP-сети из hoaxisr/rulesets с условием `network: udp`. Набор ставится выше Direct-исключений, потому что в sing-box правило с несколькими наборами срабатывает по любому из них. UDP-only источники задаются в отдельном разделе `config/service-networks.json → protocols`: они не входят в `blocked-services-ip`, сравниваются с собственной базой `service_udp` в манифесте и при сбое загрузки сохраняют предыдущий проверенный снимок.
- IP-источник **Loyalsoldier Telegram** (`telegram.txt`) в `blocked-registry-ip`, `blocked-services-ip` не меняется. IP-адреса Telegram ротируются и не всегда попадают в доменные списки; общие категории (Google, Cloudflare) намеренно не подключены.

## 2026-11-13

### Добавлено
- Профиль **Smart** (`blocked-domains-smart.srs`, пресет `routing-smart`): Compact + популярные регистрируемые домены из Full по Tranco top-1M. Compact остаётся строгим подмножеством Smart.
- Zip-поддержка в загрузчике источников (`archive`/`member`) для Tranco.
- Единый реестр наборов `routing/datasets.py`; доменная логика в `routing/domains.py`, сети в `routing/networks.py`.
- JSON Schema для выходных артефактов (`schemas/output/`) и проверка `validate_outputs.py` в CI.
- Ветка `data` с зеркалом наборов (jsDelivr) и git-историей baseline.
- keepalive-workflow против отключения расписания GitHub; авто-issue при сбое сборки; candidate/promote для больших изменений покрытия.
- Ротация сэмплов в мониторинге и `stale-candidates.json` для устаревших записей.
- Лицензии: MIT для кода, CC0 для данных.

### Изменено
- Условные GET-запросы к источникам (ETag/Last-Modified) и кеш `cache/sources` в CI.
- Настраиваемые таймауты/повторы в `policy.json → network`, экспоненциальный backoff.
- requirements-dev.txt со всеми SHA-256 и установка с `--require-hashes`.
- Матрица Python 3.11–3.14 в CI.

### Исправлено
- Бот issue: установка зависимостей, запуск только по событию, обновление своего комментария вместо дублей.
- Удаление git-тегов вместе со старыми релизами; `prune-orphan-tags`.
- Просроченный Direct-review фатален только на PR/push, не роняет плановую сборку.
- Единое `built_at` во всех артефактах.
- Dashboard публикуется даже при сбое мониторинга; история мониторинга не стирается при сбое загрузки.
- Отказ от «первой сборки» diff, если baseline-манифест восстановлен без правил.

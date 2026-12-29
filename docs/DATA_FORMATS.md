# Форматы данных

`.srs` содержит скомпилированный rule-set sing-box из JSON версии 3. `domain` совпадает с одним именем, `domain_suffix` включает его поддомены, `ip_cidr` описывает сеть.

Текстовые экспорты используют `full:` для точного домена и `domain:` для суффикса. В `blocked-services-udp.txt` перечислены только сети. JSON и SRS сохраняют протокол UDP и диапазоны портов назначения для каждой группы сетей.

- `manifest.json` содержит источники, хеши и проверки.
- `catalog.json` и `presets.user.json` описывают наборы для AWG Manager.
- `domain-changes.json` показывает изменение покрытия. Если осталось только точное имя, это учитывается в `effective_removed` и `suffix_narrowed`. При расширении до поддоменов растут `effective_added` и `suffix_expanded`. Примеры имён хранятся в полях с окончанием `_sample`.
- `monitoring.json` содержит наблюдения Globalping и результаты сверки с ru-direct Lite.

<details>
<summary>Поля JSON</summary>

<!-- BEGIN GENERATED:schemas -->

### `manifest.json`

Рецепт, контрольные суммы и результаты последней сборки правил маршрутизации.

| Поле | Тип | Описание |
| --- | --- | --- |
| `schema_version` | const `1` | Версия формата манифеста. |
| `built_at` | string | Время сборки в UTC. |
| `offline_replay` | boolean | Сборка из проверенного кеша без сети. |
| `sources` | array<any> | Источники данных и статистика их обработки. |
| `public_suffix_list` | object | Происхождение и статистика Public Suffix List. |
| `output` | object | Основной Full-набор и хеши опубликованных файлов. |
| `output.total_conditions` | integer | Общее число условий маршрутизации. |
| `output.exact` | integer | Число точных доменных правил. |
| `output.suffix` | integer | Число суффиксных доменных правил. |
| `output.srs_bytes` | integer | Размер основного SRS в байтах. |
| `output.files` | object<string, string> | Имена выходных файлов и их SHA-256. |
| `output.files.<key>` | string | SHA-256 соответствующего файла из этого же релиза. |
| `validation` | object | Сравнение с предыдущей одобренной сборкой. |
| `validation.baseline` | enum `first-build` / `previous-successful-or-approved-manifest` / `large-change-candidate` | Тип базы сравнения или кандидат на пересмотр крупного изменения. |
| `validation.baseline_built_at` | string | Время сборки базы сравнения. |
| `validation.warnings` | array<string> | Предупреждения проверок покрытия. |
| `configuration_sha256` | object<string, string> | SHA-256 файлов рецепта сборки. |
| `configuration_sha256.<key>` | string | SHA-256 файла рецепта (config, scripts, sources). |
| `compiler` | object | Версия компилятора sing-box и результаты проверок SRS. |
| `environment` | object | Среда исполнения и коммит сборки. |
| `environment.python` | string | Версия Python. |
| `environment.idna` | string | Версия библиотеки IDNA. |
| `environment.github_commit` | string / null | Git-коммит рецепта; null вне CI. |
| `environment.repository` | string | Репозиторий сборки. |
| `scope` | object | Ограничения и область применения наборов. |
| `core` | object | Статистика и файлы профиля Compact. |
| `smart` | object | Статистика и файлы профиля Smart. |
| `service_networks` | object | Сети сервисов, включённые в VPN-набор. |
| `service_udp` | object | Сети сервисов для UDP-набора blocked-services-udp.srs. |
| `registry_ip` | object | Точечные IP-правила реестра блокировок. |
| `registry_cidr` | object | Широкие CIDR из реестра блокировок. |
| `direct_exceptions` | object | Исключения для прямого маршрута. |
| `domain_diff` | object | Изменения доменных правил по сравнению с базой. |
| `domain_changes` | object | Изменения фактического покрытия доменов. |
| `counts` | object | Промежуточные счётчики обработки. |
| `exact_intersections_before_minimization` | array<any> | Пересечения точных правил до минимизации. |
| `manual_vpn` | object | Статистика ручных VPN-правил. |
| `elapsed_seconds` | number | Длительность сборки в секундах. |

### `catalog.json`

Каталог наборов правил для импорта в AWG Manager.

| Поле | Тип | Описание |
| --- | --- | --- |
| `generated` | string | Время генерации каталога. |
| `sources` | array<object> | Единственный источник набора правил Routing. |
| `sources[].id` | const `"routing"` | Идентификатор источника. |
| `sources[].url` | string | HTTPS-шаблон URL релиза: {} заменяется именем набора. |
| `sources[].names` | array<string> | Доступные имена наборов из routing/datasets.py. |

### `presets.user.json`

Готовые пресеты маршрутизации для импорта в AWG Manager.

| Поле | Тип | Описание |
| --- | --- | --- |
| `presets` | array<object> | Список готовых профилей для маршрутов VPN и Direct. |
| `presets[].id` | string | Уникальный идентификатор пресета. |
| `presets[].name` | string | Отображаемое имя пресета. |
| `presets[].iconSlug` | string | Идентификатор иконки для интерфейса. |
| `presets[].category` | string | Категория пресета в интерфейсе. |
| `presets[].notice` | string | Подсказка по применению пресета. |
| `presets[].engines` | object | Настройки пресета по движкам маршрутизации. |
| `presets[].engines.singbox` | object | Правила пресета для sing-box. |
| `presets[].engines.singbox.action` | enum `tunnel` / `direct` | Маршрут для совпавшего трафика. |
| `presets[].engines.singbox.ruleSets` | array<object> | SRS-наборы, составляющие пресет. |
| `presets[].engines.singbox.ruleSets[].tag` | string | Имя набора правил в конфигурации sing-box. |
| `presets[].engines.singbox.ruleSets[].url` | string | HTTPS-адрес бинарного SRS-набора. |

### `monitoring.json`

Доступность ресурсов и пересечения с ru-direct Lite. Отчёт не меняет маршруты.

| Поле | Тип | Описание |
| --- | --- | --- |
| `schema_version` | const `1` | Версия формата отчёта. |
| `generated_at` | string / null | Время формирования отчёта или null при отсутствии данных. |
| `run_id` | string / null | Номер запуска мониторинга в GitHub Actions. |
| `github_commit` | string / null | Коммит, на котором выполнялось наблюдение. |
| `lite` | object / null | Проверка внешнего набора Lite. Поле отсутствует в прежних отчётах. |
| `lite.status` | enum `verified` / `stale` / `unavailable` | Проверенный снимок, предыдущий снимок или отсутствие данных. |
| `lite.checked_at` | string | Время последней попытки проверки. |
| `lite.url` | string | Адрес клиентского SRS. |
| `lite.json_url` | string | Адрес исходного JSON. |
| `lite.error` | string | Тип ошибки при неудачной попытке. |
| `lite.snapshot` | object / null | Последний проверенный снимок. При отсутствии данных используется null. |
| `lite.snapshot.observed_at` | string | Дата успешной сверки. Ошибка не продлевает срок действия. |
| `lite.snapshot.release` | string | Тег выпуска Routing, с которым сравнивали Lite. |
| `lite.snapshot.sha256` | string | SHA-256 проверенного SRS Lite. |
| `lite.snapshot.json_sha256` | string | SHA-256 JSON, из которого воспроизведён SRS. |
| `lite.snapshot.metrics` | object<string, object> | Пересечения с Compact, Smart, Full, ручными VPN-правилами и реестром точных IP. |
| `lite.snapshot.metrics.<key>` | object | Число совпадений count, SHA-256 их списка, разница delta и признак смены состава changed. Сравнение доступно со второго снимка. |
| `provider` | string | Сервис внешних проб доступности. |
| `vpn_measurement` | const `"not_performed"` | VPN-маршрут внешними пробами не проверяется. |
| `automatic_route_changes` | const `false` | Наблюдения не изменяют правила маршрутизации автоматически. |
| `history_restored` | boolean | Удалось ли восстановить историю предыдущих запусков. |
| `unavailable` | boolean | Проверка не состоялась из-за недоступности сервиса проб. |
| `stale_streaks` | object<string, integer> | Последовательные успешные прямые пробы для ручного пересмотра. |
| `stale_streaks.<key>` | integer | Число ответов подряд для домена. |
| `stale_candidates` | array<object> | Кандидаты на ручную проверку после последовательных успешных прямых проб. |
| `stale_candidates[].domain` | string | Домен-кандидат на пересмотр. |
| `stale_candidates[].consecutive_works_direct` | integer | Число подряд успешных прямых проверок. |
| `history` | array<object> | История запусков мониторинга. |
| `history[].generated_at` | string | Время запуска проб. |
| `history[].rotated_sample` | array<string> | Случайная выборка доменов этого запуска. |
| `history[].results` | array<object> | Ответы проб по целям. |
| `history[].results[].target` | string | Проверяемый ресурс. |
| `history[].results[].status` | enum `works_direct` / `blocked_or_geo` / `down_or_error` / `unknown` | Классификация результата прямой проверки. |
| `history[].results[].http_status` | integer / null | Полученный HTTP-код, если он известен. |
| `history[].results[].expected` | string | Ожидаемый маршрут контрольной цели. |
| `history[].results[].error` | string / null | Сообщение об ошибке пробы, если оно есть. |

<!-- END GENERATED:schemas -->

</details>

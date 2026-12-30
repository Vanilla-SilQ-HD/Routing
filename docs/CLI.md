# CLI

Запускайте команды из корня репозитория. [Установка и сборка](BUILD.md)

| Команда | Назначение |
| --- | --- |
| `python scripts/build.py --output dist` | Собрать правила в новый или пустой каталог |
| `python scripts/build.py --fetch-only` | Подготовить кеш источников |
| `python scripts/build.py --offline --output dist/replay` | Собрать из проверенного кеша |
| `python scripts/explain.py --help` | Найти правило для домена или IP |
| `python scripts/export_formats.py --help` | Экспортировать исходные правила |
| `python scripts/measure_memory.py --seconds 5 dist/blocked-domains.srs` | Измерить RSS sing-box |
| `python scripts/measure_memory.py --profiles dist --seconds 6` | Сравнить пиковый RSS без правил и с каждым доменным профилем |
| `python scripts/validate_config.py` | Проверить конфигурацию |
| `python scripts/validate_outputs.py dist` | Проверить выходные файлы |
| `python scripts/validate_awg_outputs.py dist` | Сверить пресеты AWG, действия, порядок и URL. Для архивного каталога используйте `--legacy` |
| `python scripts/gen_routes.py` | Обновить примеры sing-box и порядок правил в инструкции. Для проверки добавьте `--check` |
| `python scripts/validate_outputs.py . --monitoring-only` | Проверить отдельный отчёт `monitoring.json` |
| `python scripts/restore_release.py restore --output restored` | Скачать проверенные файлы текущего стабильного выпуска для зеркал |
| `python scripts/gen_docs.py --check` | Проверить сгенерированный справочник |

Передайте `--previous` для сравнения с предыдущим `manifest.json`. Файл `blocked-domains.json` берётся из того же каталога или из `--previous-rules`. Его SHA-256 должен совпасть с манифестом. В Actions файл `previous/baseline.json` указывает проверенный стабильный выпуск и время повторной проверки.

Для локальной проверки публикации используйте `python scripts/publish_release.py --input dist --dry-run` с переменными `GITHUB_REPOSITORY`, `GITHUB_SHA`, `GITHUB_RUN_ID`, `GITHUB_RUN_ATTEMPT`, `GITHUB_REF` и `GITHUB_EVENT_NAME` из доверенного запуска `main`.

Для `restore` задайте `GITHUB_REPOSITORY` и `GITHUB_TOKEN` с правами чтения. Каталог результата должен быть новым. Если передать `--tag`, команда остановится при несовпадении тега с Latest. [Повторная публикация и откат](BUILD.md#восстановление)

`python scripts/publish_release.py retention --keep 5` показывает кандидатов на удаление. Без `--apply` файлы сохраняются. [Порядок очистки](../.github/workflows/mirrors.yml)

## Почему выбран маршрут

Используйте локальный `dist` или распакуйте `routing-evidence.zip` и положите рядом `manifest.json` из того же выпуска. Укажите этот каталог через `--build-dir`. Команда сверяет файлы с хешами манифеста и показывает совпадения в порядке правил. Выигрывает первое.

```sh
python scripts/explain.py chatgpt.com --profile smart
python scripts/explain.py 1.1.1.1
python scripts/explain.py --ip 162.158.0.1 --network udp --port 50001
python scripts/explain.py sberbank.com --ip 83.166.254.184 --ru-direct ru-lite.singbox.json --json
```

Последняя команда моделирует одновременное совпадение домена и IP. Это независимые входные данные. Команда не выполняет DNS-запросы и не читает настройки роутера.

По умолчанию выбран Full с Discord Voice, без широких CIDR и ru-direct. Для сравнения используйте `--no-voice`, `--wide-cidr` или укажите локальный [JSON Lite](https://github.com/kyoresuas/ru-direct/releases/latest/download/ru-lite.singbox.json). Для других вариантов добавьте `--ru-direct-tier standard` или `--ru-direct-tier full` и передайте соответствующий файл. Метка варианта задаётся вручную. В JSON результата есть время проверки и SHA-256 файла.

Пропущенные поля перечислены в `unknown`. По одному домену можно проверить доменные правила. Для Discord Voice нужны IP, протокол и порт назначения. Если в клиенте домен скрыт или выше стоит собственное правило, фактический маршрут может отличаться.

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
| `python scripts/validate_config.py` | Проверить конфигурацию |
| `python scripts/validate_outputs.py dist` | Проверить выходные файлы |
| `python scripts/validate_awg_outputs.py dist` | Сверить пресеты AWG, действия, порядок и URL. Для архивного каталога используйте `--legacy` |
| `python scripts/gen_routes.py` | Обновить примеры sing-box и порядок правил в инструкции. Для проверки добавьте `--check` |
| `python scripts/gen_docs.py --check` | Проверить сгенерированный справочник |

Передайте `--previous` для сравнения с предыдущим `manifest.json`. Файл `blocked-domains.json` берётся из того же каталога или из `--previous-rules`. Его SHA-256 должен совпасть с манифестом. В Actions файл `previous/baseline.json` указывает проверенный стабильный выпуск и время повторной проверки.

Для локальной проверки публикации используйте `python scripts/publish_release.py --input dist --dry-run` с переменными `GITHUB_REPOSITORY`, `GITHUB_SHA`, `GITHUB_RUN_ID`, `GITHUB_RUN_ATTEMPT`, `GITHUB_REF` и `GITHUB_EVENT_NAME` из доверенного запуска `main`.

Команда `python scripts/publish_release.py retention --keep 5` показывает кандидатов на удаление. `--apply` выполняет удаление. [Workflow](../.github/workflows/build.yml)

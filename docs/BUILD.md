# Сборка

Требуется Python 3.11+. Из корня репозитория создайте виртуальное окружение через `python -m venv .venv` и активируйте его.

```sh
python -m pip install --require-hashes -r requirements.txt
python scripts/install_tools.py
python scripts/build.py --output dist/first
python scripts/validate_outputs.py dist/first
```

Укажите новый или пустой каталог результата. Для разработки установите `requirements-dev.txt` с `--require-hashes`. [CLI](CLI.md) · [Версия sing-box](../config/tools-lock.json)

- Для повтора из кеша используйте `python scripts/build.py --offline --previous dist/first/manifest.json --output dist/replay`.
- Для замера RSS используйте `python scripts/measure_memory.py --seconds 5 dist/first/blocked-domains.srs`.

## Проверка Pages

Соберите сайт командой `python scripts/prepare_pages.py dist/first dist/site`. Откройте его по HTTP, например через `python -m http.server 8000 --bind 127.0.0.1 --directory dist/site`. Главная ограничена 100 КиБ HTML, CSS и JavaScript. Поиск загружает части выбранной базы по запросу.

Для браузерных тестов нужны Node.js 20+ и Chrome. Выполните `npm ci --prefix tests/browser --ignore-scripts`, задайте `ROUTING_BROWSER_TESTS=1` и запустите `python -m unittest discover -s tests -p test_pages.py`. Для другого Chromium укажите путь к исполняемому файлу в `CHROME_BIN`.

## Публикация

В форке включите GitHub Actions и Pages из GitHub Actions. Запустите **Build selective VPN rule sets** на `main`. После сверки SRS и контрольных сумм стабильный выпуск появляется в Releases, отчёт публикуется на Pages.

Скачивайте SRS и контрольную сумму из одного тега. `manifest.json` содержит источники и проверки, `domain-changes.json` показывает изменение покрытия, `routing-evidence.zip` содержит исходные правила и отчёт. [Релизы](https://github.com/Vanilla-SilQ-HD/Routing/releases) · [Форматы](DATA_FORMATS.md)

PR и сборки `main` сравниваются с одним стабильным выпуском. Сборщик сверяет тег, коммит, SHA-256, манифест и правила Full. Пустой репозиторий начинает с первой сборки. Если стабильный выпуск сменился до публикации, запустите сборку заново.

При совпадении SRS и рецепта выпуск сохраняется. Время последней проверки записывается отдельно, для IP и UDP независимо. Кандидат становится базой только после ручного продвижения в Latest.

## Если сборка остановилась

Проверьте ошибку в Actions и сравните источники с последним `manifest.json`. Пороги роста и падения задаёт [политика сборки](../config/policy.json).

- `allow_source_drop=true` допускает резкое сокращение источника, если Full по-прежнему покрывает все ранее принятые правила, включая поддомены. Нужен снимок из `cache/sources` с SHA-256 из предыдущего манифеста. Первый обычный запуск после обновления создаст такие снимки.
- `allow_large_change=true` отдельно разрешает рост сверх порога. При превышении обоих порогов нужны оба флага. Сокращение итогового набора сверх лимита всегда блокирует сборку.
- Если сработало одно из разрешений, сборка создаст кандидата для ревью. После проверки запустите **Promote a reviewed candidate release** с его тегом.
- `reset_baseline=true` задаёт новую базу после проверки намеренного изменения.
- При сбое источника сборщик восстанавливает сети IP и правила UDP независимо. Срок в 24 часа отсчитывается от последней успешной проверки соответствующего набора. Повторные сбои срок не продлевают. Для восстановления UDP нужны сохранённые правила с портами.

[Запуски сборки](https://github.com/Vanilla-SilQ-HD/Routing/actions/workflows/build.yml)

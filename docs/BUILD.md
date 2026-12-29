# Сборка

Требуется Python 3.11+. Из корня репозитория создайте виртуальное окружение через `python -m venv .venv` и активируйте его.

```sh
python -m pip install --require-hashes -r requirements.txt -r requirements-dev.txt
python scripts/install_tools.py
python scripts/build.py --output dist/first
python scripts/validate_outputs.py dist/first
python scripts/validate_awg_outputs.py dist/first
```

Укажите новый или пустой каталог результата. Проверка схем требует зависимостей из `requirements-dev.txt`. [CLI](CLI.md) · [Версия sing-box](../config/tools-lock.json)

- Для повтора из кеша используйте `python scripts/build.py --offline --previous dist/first/manifest.json --output dist/replay`.
- Для замера RSS используйте `python scripts/measure_memory.py --seconds 5 dist/first/blocked-domains.srs`.

## Проверка Pages

Соберите сайт командой `python scripts/prepare_pages.py dist/first dist/site`. Откройте его по HTTP, например через `python -m http.server 8000 --bind 127.0.0.1 --directory dist/site`. Главная ограничена 100 КиБ HTML, CSS и JavaScript. Поиск загружает части выбранной базы по запросу.

Для браузерных тестов нужны Node.js 20+ и Chrome. Выполните `npm ci --prefix tests/browser --ignore-scripts`, задайте `ROUTING_BROWSER_TESTS=1` и запустите `python -m unittest discover -s tests -p test_pages.py`. Для другого Chromium укажите путь к исполняемому файлу в `CHROME_BIN`.

## Проверки и публикация

Каждому PR в `main` нужны шесть успешных проверок. Это тесты на Python 3.11–3.14, `Python security analysis` и `build`. На фиксированных данных CI дважды воспроизводит восемь SRS и проверяет выбор выхода через sing-box.

Для изменений только в документации, тестах и [перечисленных файлах](../scripts/ci_scope.py) достаточно этого прогона и сверки стабильного выпуска. Остальные PR дополнительно загружают актуальные источники. В `main` полная проверка выполняется после каждого пуша и по расписанию раз в шесть часов.

В форке включите Actions, выберите GitHub Actions как источник Pages и запустите [сборку](../.github/workflows/build.yml) на `main`. Пустой репозиторий начинает с первой сборки. Дальше сравнение опирается на конкретный тег, коммит, SHA-256, манифест и правила Full. Если стабильный выпуск сменился до публикации, повторите сборку.

| Статус | Результат |
| --- | --- |
| `published` | Новый стабильный выпуск. Скачивайте SRS и контрольную сумму из одного тега. |
| `unchanged` | SRS и рецепт совпали. Время проверки хранится отдельно, для IP и UDP независимо. |
| `candidate` | Нужен ручной разбор изменений. До одобрения остаётся прежний Latest. |
| Ошибка | Откройте упавшее задание. Если выпуск уже опубликован, а зеркало отстало, восстановите его по инструкции ниже. |

## Восстановление

В Actions запустите [Restore mirrors, promote a candidate or roll back](https://github.com/Vanilla-SilQ-HD/Routing/actions/workflows/promote_candidate.yml) на `main`.

| Задача | Поле `tag` | Флаг `rollback` |
| --- | --- | --- |
| Повторить публикацию Pages и `data` из Latest | Оставьте пустым | Выключен |
| Одобрить проверенного кандидата на текущей базе | Тег `candidate-…` | Выключен |
| Вернуться к предыдущему выпуску | Значение `previous_release_tag` из текущего `release.json` | Включён |

Процедура проверяет файлы релиза и обновляет зеркала без пересборки. Содержимое тегов сохраняется. Откат не меняет сторонний ru-direct. После завершения сверьте тег [Latest](https://github.com/Vanilla-SilQ-HD/Routing/releases/latest) и результаты заданий `data` и `pages`. В обычной сборке очистка старых релизов запускается после обеих проверок.

## Мониторинг

[Отдельный workflow](https://github.com/Vanilla-SilQ-HD/Routing/actions/workflows/monitor.yml) ежедневно в 03:17 UTC проверяет доступность из России и сверяет внешний JSON Lite с клиентским SRS. Ручной запуск проверяет только Lite, пока не включён `measure`. Следующая публикация зеркал обновляет [отчёт](https://vanilla-silq-hd.github.io/Routing/monitoring.html).

При сбое Lite отчёт показывает предыдущий снимок с исходной датой. Через семь дней с момента успешной проверки данные считаются недоступными. Наблюдения не меняют правила.

Если не удалось получить историю ни из Actions, ни с Pages, мониторинг остановится до записи отчёта. Повторите запуск после восстановления доступа. Сборка правил продолжает работать независимо. Каждый домен учитывается в серии успешных ответов один раз за запуск.

## Если сборка остановилась

Проверьте ошибку в Actions и сравните источники с последним `manifest.json`. Пороги роста и падения задаёт [политика сборки](../config/policy.json).

- `allow_source_drop=true` допускает резкое сокращение источника, если Full по-прежнему покрывает все ранее принятые правила, включая поддомены. Нужен снимок из `cache/sources` с SHA-256 из предыдущего манифеста.
- `allow_large_change=true` отдельно разрешает рост сверх порога. При превышении обоих порогов нужны оба флага. Сокращение итогового набора сверх лимита всегда блокирует сборку.
- Если сработало одно из разрешений, сборка создаст кандидата для ревью. Проверьте `domain-changes.json`, `manifest.json` и `routing-evidence.zip` до одобрения.
- `reset_baseline=true` задаёт новую базу после проверки намеренного изменения.
- При сбое источника сборщик восстанавливает сети IP и правила UDP независимо. Срок в 24 часа отсчитывается от последней успешной проверки соответствующего набора. Повторные сбои срок не продлевают. Для восстановления UDP нужны сохранённые правила с портами.

[Запуски сборки](https://github.com/Vanilla-SilQ-HD/Routing/actions/workflows/build.yml) · [Форматы](DATA_FORMATS.md)

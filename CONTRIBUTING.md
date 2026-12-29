# Вклад в Routing

При ошибке маршрута укажите ресурс, провайдера и регион, ожидаемый и фактический маршрут, версию набора и сработавшее правило. [Форма отчёта](https://github.com/Vanilla-SilQ-HD/Routing/issues/new?template=unrouted.yml)

Для заявки с меткой `unrouted` проверьте предложение бота перед добавлением `approved`. Для VPN поддержаны домены, для Direct также точные публичные IP. Если GitHub запретил боту открыть PR, ссылка на сравнение веток будет в итогах запуска [Actions](https://github.com/Vanilla-SilQ-HD/Routing/actions/workflows/approved_candidate.yml). Проверьте изменения и дождитесь всех шести обязательных проверок.

Для предложения источника укажите публичный HTTPS-адрес, формат, примеры и пересечения с текущими списками. Для ручных правил укажите причину и дату пересмотра Direct-исключений. [Предложить источник](https://github.com/Vanilla-SilQ-HD/Routing/issues/new?template=source.yml) · [Примеры правил](config/example-config/README.md)

Проверки перед PR в активном окружении Python 3.11+

```sh
python -m pip install --require-hashes -r requirements.txt -r requirements-dev.txt
python scripts/install_tools.py
make lint typecheck security coverage
python scripts/validate_config.py
python scripts/gen_docs.py --check
python scripts/gen_routes.py --check
```

При изменении источников приложите изменения покрытия из `domain-changes.json`. Формулируйте сообщения коммитов на английском в повелительной форме. [Сборка](docs/BUILD.md) · [GitHub Actions](.github/workflows/build.yml)

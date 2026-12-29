"""Render monitoring JSON as an escaped static page, separate from the setup guide."""

from __future__ import annotations

import datetime as dt
import html
from pathlib import Path
from string import Template
from typing import Any

from .datasets import RU_DIRECT_RULESETS

STATUSES = {"works_direct": "Доступен", "blocked_or_geo": "Доступ ограничен", "down_or_error": "Ошибка", "unknown": "Нет данных"}


def esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def timestamp(value: Any) -> str:
    try:
        parsed = dt.datetime.fromisoformat(str(value))
    except ValueError:
        return esc(value)
    if parsed.tzinfo is None:
        return esc(value)
    return parsed.astimezone(dt.UTC).strftime("%d.%m.%Y в %H:%M UTC")


def _lite_section(observation: dict[str, Any]) -> str:
    snapshot = observation.get("snapshot")
    checked = timestamp(observation.get("checked_at", "—"))
    if not snapshot:
        return f'<p class="unavailable">Нет актуального проверенного снимка.</p><p class="meta">Последняя попытка · {checked}</p>'
    status = "verified" if observation.get("status") == "verified" else "stale"
    label = "Проверено" if status == "verified" else "Последняя успешная проверка"
    rows = []
    for key, title in (("compact", "Compact"), ("smart", "Smart"), ("full", "Full"), ("manual", "Ручные VPN"), ("registry", "Точные IP")):
        metric = snapshot["metrics"][key]
        delta = metric.get("delta")
        change = "—"
        if type(delta) is int:
            change = f"{delta:+d}" if delta else "Изменился состав" if metric.get("changed") else "Без изменений"
        rows.append(f"<tr><td>{title}</td><td>{esc(metric['count'])}</td><td>{change}</td></tr>")
    url = esc(RU_DIRECT_RULESETS["routing-ru-direct-lite"])
    return (
        f'<p class="{status}">{label} · {timestamp(snapshot["observed_at"])}</p>'
        '<p>При совпадении с Lite VPN-домены и сети сервисов имеют приоритет. Точные IP из реестра проверяются после Lite.</p>'
        '<div class="table-wrap"><table><thead><tr><th>Набор</th><th>Совпадений</th><th>Изменение</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table></div>'
        '<details><summary>Как считали и что проверяли</summary>'
        '<p>В доменных строках каждое правило Lite учитывается один раз, включая пересечения по поддоменам. '
        'В строке IP учитываются адреса реестра, попавшие в сети Lite. Изменения отсчитываются от предыдущего проверенного снимка.</p>'
        f'<p class="meta">Выпуск · {esc(snapshot["release"])}<br>Последняя попытка · {checked}<br>'
        f'<a href="{url}">Lite SRS</a> · SHA-256 <code>{esc(snapshot["sha256"])}</code></p></details>'
    )


def html_report(data: dict[str, Any]) -> str:
    latest = data["history"][-1]["results"] if data["history"] else []
    rows = (
        "".join(
            f"<tr><td>{esc(item['target'])}</td><td><span class='status {esc(item['status'])}'>{esc(STATUSES.get(item['status'], item['status']))}</span></td>"
            f"<td>{esc(item.get('http_status') or '—')}</td>"
            f"<td>{esc(', '.join(STATUSES.get(s, s) for s in item.get('probe_statuses', [])) or '—')}</td>"
            f"<td>{esc(', '.join(item.get('networks', [])) or '—')}</td>"
            f"<td>{esc(item.get('error') or '—')}</td></tr>"
            for item in latest
        )
        or "<tr><td colspan='6'>Измерений пока нет</td></tr>"
    )
    points = "".join(
        f"<tr><td>{timestamp(run['generated_at'])}</td><td>{esc(', '.join(sorted({STATUSES.get(item['status'], item['status']) for item in run['results']})))}</td></tr>"
        for run in reversed(data["history"][-14:])
    )
    stale = data.get("stale_candidates", [])
    stale_rows = "".join(f"<tr><td>{esc(item['domain'])}</td><td>{esc(item['consecutive_works_direct'])}</td></tr>" for item in stale)
    stale_section = (
        (
            "<details><summary>Кандидаты на ручную проверку</summary>"
            "<div class='table-wrap'><table><thead><tr><th>Домен</th><th>Успешных ответов подряд</th></tr></thead>"
            f"<tbody>{stale_rows}</tbody></table></div>"
            "<p><a href='stale-candidates.json'>Кандидаты JSON</a></p></details>"
        )
        if stale
        else ""
    )
    page = Template((Path(__file__).parent / "web/monitor.html").read_text(encoding="utf-8"))
    measured = "Последнее измерение · " + timestamp(data["history"][-1]["generated_at"]) if data["history"] else "Измерений пока нет"
    if data.get("history_restored") is False:
        measured += ". Предыдущую историю загрузить не удалось."
    return page.substitute(lite=_lite_section(data.get("lite") or {}), measured=measured, rows=rows, points=points, stale=stale_section)

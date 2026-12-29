"""Self-contained interactive HTML report for a Routing build."""

from __future__ import annotations

import json
from typing import Any

from routing.datasets import DATASETS, dataset_sizes


def make_report(manifest: dict[str, Any], exclusions: list[dict[str, Any]], probes: list[dict[str, Any]]) -> str:
    repository = manifest["environment"].get("repository", "Vanilla-SilQ-HD/Routing")
    owner, project = repository.split("/", 1)
    release_base = f"https://github.com/{repository}/releases/latest/download/"
    output = manifest["output"]
    services = manifest["service_networks"]
    registry = manifest["registry_ip"]
    direct = manifest["direct_exceptions"]
    changes = manifest["domain_diff"]
    sizes = dataset_sizes(manifest)
    data = {
        "meta": {
            "repository": repository,
            "builtAt": manifest["built_at"],
            "commit": manifest["environment"].get("github_commit"),
            "pagesUrl": f"https://{owner.lower()}.github.io/{project}/",
            "releaseUrl": f"https://github.com/{repository}/releases/latest",
            "runUrl": f"https://github.com/{repository}/actions",
        },
        "summary": {
            "domains": output["total_conditions"],
            "exact": output["exact"],
            "suffix": output["suffix"],
            "srsBytes": output["srs_bytes"],
            "coreDomains": manifest["core"]["output"]["total_conditions"],
            "smartDomains": manifest["smart"]["output"]["total_conditions"],
            "registryCidrPrefixes": manifest["registry_cidr"]["output"]["total_prefixes"],
            "sources": len(manifest["sources"]),
            "servicePrefixes": services["output"]["total_prefixes"],
            "registryPrefixes": registry["output"]["total_prefixes"],
            "directRules": direct["output"]["total_conditions"],
            "added": changes["added"],
            "removed": changes["removed"],
            "effectiveAdded": changes["effective_added"],
            "effectiveRemoved": changes["effective_removed"],
        },
        "downloads": [
            {
                "name": dataset.name,
                "title": dataset.title,
                "description": dataset.description,
                "url": release_base + dataset.name + ".srs",
                "shaUrl": release_base + dataset.name + ".srs.sha256",
                "sha256": output["files"][dataset.name + ".srs"],
                "bytes": sizes[dataset.name],
            }
            for dataset in DATASETS
        ],
        "sources": [
            {
                "id": source["id"],
                "url": source["url"],
                "conditions": source["unique_conditions"],
                "ips": source["ip_addresses"],
                "invalid": source["invalid"],
                "filtered": source["filtered_conditions"],
                "sha256": source["sha256"],
            }
            for source in manifest["sources"]
        ],
        "probes": probes,
        "changes": manifest.get("domain_changes", changes),
        "exclusions": exclusions,
        "services": {
            "baseline": services["validation"]["baseline"],
            "sources": [
                {
                    "service": source["service"],
                    "url": source["url"],
                    "ipv4": source["ipv4_prefixes"],
                    "ipv6": source["ipv6_prefixes"],
                }
                for source in services["sources"]
            ],
        },
        "lookup": {
            "base": "domains/",
            "index": "domains/index.json",
            "exact": output["exact"],
            "suffix": output["suffix"],
        },
        "registry": registry["output"],
        "registryCidr": manifest["registry_cidr"]["output"],
        "directRulesList": manifest["direct_exceptions"].get("rules", []),
        "validation": {
            "domainBaseline": manifest["validation"]["baseline"],
            "serviceBaseline": services["validation"]["baseline"],
            "registryBaseline": registry["validation"]["baseline"],
            "compiler": manifest["compiler"],
            "scope": manifest["scope"],
        },
    }
    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    template = r"""<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src https: data:; connect-src 'self'; base-uri 'none'; form-action 'none'">
<title>Routing Dashboard</title>
<style>
:root {
  color-scheme: dark;
  --background: #101318;
  --surface: #181d25;
  --border: #343e4c;
  --text: #ebeff5;
  --muted: #aab6c6;
  --link: #8bc6ff;
  --vpn: #73d7ab;
  --error: #ff9a9e;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--background); color: var(--text); font: 15px/1.55 system-ui, sans-serif; }
main { max-width: 1080px; margin: auto; padding: 32px 24px; }
h1 { margin: 0; font-size: 32px; font-weight: 650; }
h2 { font-size: 20px; }
h2, h3 { margin: 0 0 12px; }
p { margin: 0 0 14px; }
a { color: var(--link); text-underline-offset: .2em; }
a:focus-visible, button:focus-visible, input:focus-visible, select:focus-visible, summary:focus-visible {
  outline: 2px solid var(--link);
  outline-offset: 3px;
}
button, input, select {
  min-height: 38px; padding: 7px 10px; border: 1px solid var(--border);
  border-radius: 6px; background: var(--surface); color: var(--text); font: inherit;
}
button, summary { cursor: pointer; }
button:disabled { opacity: .6; cursor: default; }
.top, .links, .tabs, .toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; }
.top { justify-content: space-between; gap: 24px; }
.tabs { margin: 24px 0 18px; padding-bottom: 12px; border-bottom: 1px solid var(--border); gap: 6px; }
.tabs button { background: transparent; border-color: transparent; }
.tabs button[aria-pressed="true"] { border-color: var(--border); background: var(--surface); }
.panel { display: none; }
.panel.active { display: block; }
.toolbar { margin: 12px 0; }
.toolbar input { flex: 1 1 200px; min-width: 0; max-width: 420px; }
.table-wrap { overflow: auto; border: 1px solid var(--border); border-radius: 8px; }
table { width: 100%; border-collapse: collapse; }
th, td { padding: 9px 12px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }
th { background: var(--surface); font-weight: 600; }
tbody tr:last-child td { border-bottom: 0; }
td.domain, .prefixes code { font-family: ui-monospace, monospace; overflow-wrap: anywhere; }
.dataset-name { font-weight: 600; }
.size, .files { white-space: nowrap; }
.files a + a { margin-left: 10px; }
.small, .count, .empty { color: var(--muted); font-size: 14px; }
.count { margin: 8px 0; }
.vpn { color: var(--vpn); }
.direct { color: var(--link); }
.danger { color: var(--error); }
.badge { font-weight: 600; }
.columns, .prefixes { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.prefixes { gap: 4px 12px; }
.prefixes code { padding: 4px 0; border-bottom: 1px solid var(--border); }
.section, details { margin-top: 20px; }
details > summary { margin-bottom: 10px; }
#suffix-changes:not(:empty) { margin-bottom: 20px; }
.notice { margin: 12px 0; padding: 10px 12px; border: 1px solid var(--border); border-radius: 6px; }
.notice:empty { display: none; }
.stats { display: flex; flex-wrap: wrap; gap: 14px 28px; margin: 0 0 18px; }
.stats dt { color: var(--muted); }
.stats dd { margin: 0; font-size: 19px; font-weight: 600; }
.scope-row { display: flex; gap: 10px; overflow-wrap: anywhere; }
@media (max-width: 640px) {
  main { padding: 20px 14px; }
  .top { align-items: flex-start; }
  .columns { grid-template-columns: 1fr; }
  th, td { padding: 8px; }
}
</style>
</head>
<body>
<main>
<header class="top">
  <div>
    <h1>Routing</h1>
    <div id="built" class="small"></div>
  </div>
  <nav class="links" aria-label="Ссылки проекта">
    <a id="guide">Подключение</a>
    <a id="release">Релиз</a>
    <a href="monitoring.html">Мониторинг</a>
    <a id="repository">Код</a>
  </nav>
</header>
<nav class="tabs" aria-label="Разделы отчёта">
  <button type="button" data-tab="overview" aria-pressed="true">Наборы</button>
  <button type="button" data-tab="lookup" aria-pressed="false">Поиск домена</button>
  <button type="button" data-tab="probes" aria-pressed="false">VPN / Direct</button>
  <button type="button" data-tab="sources" aria-pressed="false">Источники</button>
  <button type="button" data-tab="changes" aria-pressed="false">Изменения</button>
  <button type="button" data-tab="networks" aria-pressed="false">Сети и IP</button>
  <button type="button" data-tab="validation" aria-pressed="false">Сборка</button>
</nav>
<section id="overview" class="panel active" aria-label="Наборы правил">
  <div class="table-wrap">
    <table>
      <thead><tr><th>Набор</th><th>Размер</th><th>Файлы</th></tr></thead>
      <tbody id="downloads"></tbody>
    </table>
  </div>
</section>
<section id="lookup" class="panel" aria-label="Поиск домена">
  <p class="small">Поиск по доменному набору Full.</p>
  <div class="toolbar">
    <input id="lookup-input" type="search" aria-label="Домен" placeholder="example.com" autocapitalize="off" autocomplete="off" spellcheck="false">
    <button type="button" id="lookup-run">Проверить</button>
  </div>
  <div id="lookup-result" class="notice" role="status"></div>
</section>
<section id="probes" class="panel" aria-label="Контрольные маршруты">
  <div class="toolbar">
    <input id="probe-search" type="search" aria-label="Фильтр контрольных маршрутов" placeholder="Домен, правило или источник">
    <select id="probe-filter" aria-label="Маршрут">
      <option value="">VPN и Direct</option><option value="VPN">Только VPN</option><option value="Direct">Только Direct</option>
    </select>
  </div>
  <div id="probe-count" class="count"></div>
  <div class="table-wrap"><table>
    <thead><tr><th>Ресурс</th><th>База</th><th>Итог</th><th>Ожидание</th><th>Правило</th><th>Источники</th></tr></thead>
    <tbody id="probe-rows"></tbody>
  </table></div>
</section>
<section id="sources" class="panel" aria-label="Источники">
  <div class="table-wrap"><table>
    <thead><tr><th>Источник</th><th>Домены</th><th>IP</th><th>Ошибки</th><th>Отфильтровано</th></tr></thead>
    <tbody id="source-rows"></tbody>
  </table></div>
  <details>
    <summary>Исключённые широкие условия</summary>
    <div class="toolbar"><input id="exclusion-search" type="search" aria-label="Фильтр исключений" placeholder="Домен или причина"></div>
    <div id="exclusion-count" class="count"></div>
    <div class="table-wrap"><table>
      <thead><tr><th>Условие</th><th>Тип</th><th>Причина</th><th>Источники</th></tr></thead>
      <tbody id="exclusion-rows"></tbody>
    </table></div>
  </details>
</section>
<section id="changes" class="panel" aria-label="Изменения">
  <dl id="change-stats" class="stats"></dl>
  <div id="suffix-changes"></div>
  <div class="columns">
    <div>
      <h3>Добавленные условия</h3>
      <div class="toolbar"><input id="added-search" type="search" aria-label="Фильтр добавленных условий" placeholder="Поиск"></div>
      <div class="table-wrap"><table><tbody id="added-rows"></tbody></table></div>
    </div>
    <div>
      <h3>Удалённые условия</h3>
      <div class="toolbar"><input id="removed-search" type="search" aria-label="Фильтр удалённых условий" placeholder="Поиск"></div>
      <div class="table-wrap"><table><tbody id="removed-rows"></tbody></table></div>
    </div>
  </div>
  <h3 class="section">Потерянное покрытие</h3>
  <div class="table-wrap"><table><tbody id="lost-rows"></tbody></table></div>
</section>
<section id="networks" class="panel" aria-label="Сети и IP">
  <h2>Сети приложений</h2>
  <div class="table-wrap"><table>
    <thead><tr><th>Сервис</th><th>IPv4</th><th>IPv6</th><th>Источник</th></tr></thead>
    <tbody id="service-rows"></tbody>
  </table></div>
  <details>
    <summary>Точные IP</summary>
    <div class="toolbar">
      <input id="registry-search" type="search" aria-label="Фильтр IP" placeholder="Найти IP">
      <button type="button" id="registry-prev">Назад</button><button type="button" id="registry-next">Дальше</button>
    </div>
    <div id="registry-count" class="count"></div>
    <div id="registry-list" class="prefixes"></div>
  </details>
  <details>
    <summary>Широкие CIDR</summary>
    <p class="small">Подключайте этот набор после проверки покрытия.</p>
    <div class="toolbar">
      <input id="registry-cidr-search" type="search" aria-label="Фильтр CIDR" placeholder="Найти CIDR">
      <button type="button" id="registry-cidr-prev">Назад</button><button type="button" id="registry-cidr-next">Дальше</button>
    </div>
    <div id="registry-cidr-count" class="count"></div>
    <div id="registry-cidr-list" class="prefixes"></div>
  </details>
  <details><summary>Direct-исключения</summary><div id="direct-rules"></div></details>
</section>
<section id="validation" class="panel" aria-label="Сборка">
  <div class="links section">
    <a id="actions">GitHub Actions</a>
    <a href="manifest.json">Манифест</a>
  </div>
  <div id="baselines" class="table-wrap section"></div>
  <details><summary>Область сборки</summary><div id="scope"></div></details>
</section>
</main>
<script>window.ROUTING_DATA=__PAYLOAD__;</script>
<script>
const D=window.ROUTING_DATA,S=D.summary;
const $=id=>document.getElementById(id);
const fmt=n=>Number(n).toLocaleString('ru-RU');
const bytes=n=>n<1024?n+' Б':n<1048576?(n/1024).toFixed(1)+' КБ':(n/1048576).toFixed(2)+' МБ';
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const safeUrl=u=>{const s=String(u??'');return s.startsWith('https://')?esc(s):'#'};
const badge=v=>`<span class="badge ${v==='VPN'?'vpn':v==='Direct'?'direct':'neutral'}">${esc(v||'—')}</span>`;
const empty=(text,colspan=1)=>`<tr><td colspan="${colspan}" class="empty">${esc(text)}</td></tr>`;
const repoUrl='https://github.com/'+D.meta.repository;
$('built').textContent='Собрано '+new Date(D.meta.builtAt).toLocaleString('ru-RU',{timeZone:'UTC'})+' UTC';
$('guide').href=location.protocol==='file:'?repoUrl+'/blob/main/docs/USER_GUIDE.md':'index.html';
$('repository').href=repoUrl;
$('release').href=D.meta.releaseUrl;
$('actions').href=D.meta.runUrl;
$('downloads').innerHTML=D.downloads.map(x=>`<tr>
  <td><div class="dataset-name">${esc(x.title)}</div><div class="small">${esc(x.description)}</div></td>
  <td class="size">${bytes(x.bytes)}</td>
  <td class="files">
    <a href="${safeUrl(x.url)}" aria-label="Скачать SRS · ${esc(x.title)}">SRS</a>
    <a href="${safeUrl(x.shaUrl)}" aria-label="SHA-256 · ${esc(x.title)}">SHA-256</a>
  </td>
</tr>`).join('');
function probes(){const q=$('probe-search').value.toLowerCase(),f=$('probe-filter').value;const rows=D.probes.filter(p=>(!f||p.final_decision===f)&&(!q||[p.domain,p.ip,p.network,p.port,p.matched_rule,p.profiles?.full?.winner,(p.sources||[]).join(' ')].join(' ').toLowerCase().includes(q)));$('probe-count').textContent=`Показано ${fmt(rows.length)} из ${fmt(D.probes.length)}`;$('probe-rows').innerHTML=rows.length?rows.map(p=>`<tr><td class="domain">${esc(p.domain||p.ip)}${p.network?` · ${esc(p.network.toUpperCase())}/${esc(p.port)}`:""}</td><td>${badge(p.base_decision)}</td><td>${badge(p.final_decision)}</td><td>${badge(p.expected)}</td><td class="domain">${esc(p.matched_rule||'—')}${p.profiles?.full?.winner?`<br><small>${esc(p.profiles.full.winner)}</small>`:''}</td><td>${esc((p.sources||[]).join(', ')||'—')}</td></tr>`).join(''):empty('Ничего не найдено',6)}
$('probe-search').addEventListener('input',probes);$('probe-filter').addEventListener('change',probes);probes();
$('source-rows').innerHTML=D.sources.map(s=>`<tr><td class="domain"><a href="${safeUrl(s.url)}">${esc(s.id)}</a></td><td>${fmt(s.conditions)}</td><td>${fmt(s.ips)}</td><td>${fmt(s.invalid)}</td><td>${fmt(s.filtered)}</td></tr>`).join('');
function exclusions(){const q=$('exclusion-search').value.toLowerCase();const rows=D.exclusions.filter(x=>!q||[x.domain,x.reason,(x.sources||[]).join(' ')].join(' ').toLowerCase().includes(q));$('exclusion-count').textContent=`Показано ${fmt(rows.length)} из ${fmt(D.exclusions.length)}`;$('exclusion-rows').innerHTML=rows.length?rows.map(x=>`<tr><td class="domain">${esc(x.domain)}</td><td><code>${esc(x.kind)}</code></td><td>${esc(x.reason)}</td><td>${esc((x.sources||[]).join(', '))}</td></tr>`).join(''):empty('Ничего не найдено',4)}
$('exclusion-search').addEventListener('input',exclusions);exclusions();
const C=D.changes;
const changeStats=[
  ['Добавлено условий',C.total_added??S.added],
  ['Удалено условий',C.total_removed??S.removed],
  ['Новое покрытие',C.effective_added??S.effectiveAdded],
  ['Потеряно покрытие',C.effective_removed??S.effectiveRemoved]
];
$('change-stats').innerHTML=changeStats.map(([label,count])=>`<div><dt>${label}</dt><dd>${fmt(count)}</dd></div>`).join('');
const scopes=[
  ['suffix_narrowed','Осталось только точное имя'],
  ['suffix_expanded','Теперь охвачены и поддомены']
];
$('suffix-changes').innerHTML=scopes.filter(([key])=>C[key]>0).map(([key,label])=>{
  const sample=C[key+'_sample']||[];
  const count=sample.length<C[key]?`${fmt(sample.length)} из ${fmt(C[key])}`:fmt(C[key]);
  return `<details><summary>${label} · ${count}</summary><div class="scope-row"><code>${sample.map(esc).join(', ')}</code></div></details>`;
}).join('');
function changeList(action,emptyText){
  const input=$(action+'-search'),output=$(action+'-rows');
  const items=Object.entries(C.by_kind||{}).flatMap(([kind,group])=>
    (group[action+'_sample']||[]).map(name=>[name,kind==='domain_suffix'?'Имя и поддомены':'Только имя']));
  function render(){
    const q=input.value.toLowerCase(),rows=items.filter(([name])=>name.toLowerCase().includes(q));
    output.innerHTML=rows.length?rows.map(([name,scope])=>`<tr><td class="domain">${esc(name)}</td><td class="small">${scope}</td></tr>`).join(''):empty(q?'Ничего не найдено':emptyText,2);
  }
  input.addEventListener('input',render);render();
}
changeList('added','Добавлений нет');
changeList('removed','Удалений нет');
const narrowed=new Set(C.suffix_narrowed_sample||[]),lost=C.effective_removed_sample||[];
$('lost-rows').innerHTML=lost.length?lost.map(name=>
  `<tr><td class="domain danger">${esc(name)}</td><td class="small">${narrowed.has(name)?'Только поддомены':''}</td></tr>`
).join(''):empty((C.effective_removed??S.effectiveRemoved)?'Примеры не сохранены':'Потерянного покрытия нет',2);
$('service-rows').innerHTML=D.services.sources.map(s=>`<tr><td>${esc(s.service)}</td><td>${fmt(s.ipv4)}</td><td>${fmt(s.ipv6)}</td><td><a href="${safeUrl(s.url)}">Список</a></td></tr>`).join('');
function paginatedNetwork(key,items,emptyText){
  const state={page:0},pageSize=250;
  const render=()=>{
    const q=$(key+'-search').value.toLowerCase(),rows=items.filter(x=>x.toLowerCase().includes(q));
    const pages=Math.max(1,Math.ceil(rows.length/pageSize));state.page=Math.max(0,Math.min(state.page,pages-1));
    const start=state.page*pageSize,visible=rows.slice(start,start+pageSize);
    $(key+'-count').textContent=rows.length?`${fmt(start+1)}–${fmt(start+visible.length)} из ${fmt(rows.length)}`:emptyText;
    $(key+'-list').innerHTML=visible.map(x=>`<code>${esc(x)}</code>`).join('');
    $(key+'-prev').disabled=state.page===0;$(key+'-next').disabled=state.page>=pages-1;
  };
  $(key+'-search').addEventListener('input',()=>{state.page=0;render()});
  $(key+'-prev').addEventListener('click',()=>{state.page=Math.max(0,state.page-1);render()});
  $(key+'-next').addEventListener('click',()=>{state.page+=1;render()});
  render();
}
paginatedNetwork('registry',D.registry.prefixes,'Нет адресов');
paginatedNetwork('registry-cidr',D.registryCidr.prefixes,'Нет сетей');
const lookupState={index:null,shards:{}};
const shardKey=d=>{const c=(d[0]||'').toLowerCase();return /[a-z0-9]/.test(c)?c:'_'};
async function loadIndex(){
  if(lookupState.index)return lookupState.index;
  try{
    const res=await fetch(D.lookup.index,{cache:'no-cache'});
    lookupState.index=res.ok?{shards:(await res.json()).shards||{}}:{shards:null};
  }catch{lookupState.index={shards:null}}
  return lookupState.index;
}
async function loadShard(key){
  if(lookupState.shards[key])return lookupState.shards[key];
  const set={domain:new Set(),domain_suffix:new Set()};
  const res=await fetch(D.lookup.base+encodeURIComponent(key)+'.json',{cache:'no-cache'});
  if(!res.ok)throw new Error('нет шарда '+key);
  const data=await res.json();
  for(const rule of data.rules||[]){for(const kind of ['domain','domain_suffix']){for(const v of rule[kind]||[])set[kind].add(String(v).toLowerCase())}}
  lookupState.shards[key]=set;return set;
}
async function loadShards(keys){
  const index=await loadIndex();
  const wanted=[...new Set(keys)].filter(key=>!index.shards||Object.prototype.hasOwnProperty.call(index.shards,key));
  return Promise.all(wanted.map(loadShard));
}
function explainDomain(input){
  const out=$('lookup-result'),domain=String(input||'').trim().toLowerCase().replace(/^\.+|\.+$/g,'');
  if(!/^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/.test(domain)){out.innerHTML='<span class="danger">Введите домен вида <code>example.com</code>.</span>';return}
  out.textContent='Поиск…';
  const labels=domain.split('.'),candidates=[];
  for(let i=0;i<labels.length;i++)candidates.push(labels.slice(i).join('.'));
  loadShards(candidates.map(shardKey)).then(sets=>{
    const merged={domain:new Set(),domain_suffix:new Set()};
    for(const set of sets){for(const kind of ['domain','domain_suffix']){for(const v of set[kind])merged[kind].add(v)}}
    let matched='',kind='';
    for(const candidate of candidates){
      if(candidate===domain&&merged.domain.has(candidate)){matched=candidate;kind='domain';break}
      if(merged.domain_suffix.has(candidate)){matched=candidate;kind='domain_suffix';break}
    }
    let html=`<div><b>${esc(domain)}</b></div>`;
    if(matched){
      html+=`<div class="small">Правило <code>${esc(kind)}</code> → <code>${esc(matched)}</code></div>`;
    }else{
      html+='<div class="small">Совпадений в наборе Full нет.</div>';
    }
    out.innerHTML=html;
  }).catch(err=>{out.innerHTML=`<span class="danger">Не удалось загрузить правила.</span> <span class="small">${esc(err.message)}</span>`});
}
$('lookup-run').addEventListener('click',()=>explainDomain($('lookup-input').value));
$('lookup-input').addEventListener('keydown',event=>{if(event.key==='Enter')explainDomain(event.target.value)});
$('direct-rules').innerHTML=`<p class="small">Правил · ${fmt(S.directRules)}</p>`+(D.directRulesList.length?'<div class="table-wrap"><table><thead><tr><th>Правило</th><th>Причина</th><th>Пересмотр</th></tr></thead><tbody>'+D.directRulesList.map(x=>`<tr><td class="domain">${esc(x.domain)}</td><td>${esc(x.reason)}</td><td>${esc(x.review_after)}</td></tr>`).join('')+'</tbody></table></div>':'');
$('baselines').innerHTML=`<table><tbody><tr><td>Доменный baseline</td><td><code>${esc(D.validation.domainBaseline)}</code></td></tr><tr><td>Сервисный baseline</td><td><code>${esc(D.validation.serviceBaseline)}</code></td></tr><tr><td>Registry baseline</td><td><code>${esc(D.validation.registryBaseline)}</code></td></tr><tr><td>Компилятор</td><td><code>${esc(D.validation.compiler.version)}</code></td></tr><tr><td>sing-box check</td><td><span class="badge vpn">${esc(D.validation.compiler.sing_box_check)}</span></td></tr></tbody></table>`;
$('scope').innerHTML=Object.entries(D.validation.scope).map(([k,v])=>`<div class="scope-row"><code>${esc(k)}</code><b>${esc(v)}</b></div>`).join('');
const tabs=document.querySelectorAll('.tabs button');
tabs.forEach(button=>button.addEventListener('click',()=>{
  tabs.forEach(tab=>tab.setAttribute('aria-pressed',String(tab===button)));
  document.querySelectorAll('.panel').forEach(panel=>panel.classList.toggle('active',panel.id===button.dataset.tab));
  history.replaceState(null,'','#'+button.dataset.tab);
}));
Array.from(tabs).find(tab=>tab.dataset.tab===location.hash.slice(1))?.click();
</script>
</body>
</html>"""
    return template.replace("__PAYLOAD__", payload)

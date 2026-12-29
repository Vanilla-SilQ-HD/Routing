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

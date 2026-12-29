"use strict";

const byId = id => document.getElementById(id);
const data = JSON.parse(byId("data").textContent);
const names = {smart: "Smart", compact: "Compact", full: "Full"};
const hints = {
  smart: "Compact и популярные домены из Full.",
  compact: "Короткий список для устройств с небольшим объёмом памяти.",
  full: "Все доменные правила. Потребуется больше памяти."
};

function element(tag, text, className) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}

function view() {
  const hash = location.hash.slice(1);
  if (["overview", "sources", "networks", "validation", "changes", "probes"].includes(hash)) {
    location.replace("report.html#" + hash);
    return;
  }
  const lookup = hash === "lookup";
  byId("setup").hidden = lookup;
  byId("lookup").hidden = !lookup;
  byId(lookup ? "nav-setup" : "nav-lookup").removeAttribute("aria-current");
  byId(lookup ? "nav-lookup" : "nav-setup").setAttribute("aria-current", "page");
  document.title = "Routing · " + (lookup ? "Проверка" : "Подключение");
  window.scrollTo(0, 0);
}

function settings() {
  const profile = data.profiles[byId("profile").value];
  const enabled = tag => !data.options[tag] || byId(data.options[tag]).checked;
  const route = {
    ...profile.route,
    rule_set: profile.route.rule_set.filter(item => enabled(item.tag)),
    rules: profile.route.rules.filter(item => !item.rule_set || item.rule_set.every(enabled))
  };
  return {route, dns: profile.dns};
}

function renderSetup() {
  const name = byId("profile").value;
  const awg = document.querySelector("input[name=client]:checked").value === "awg";
  byId("awg").hidden = !awg;
  byId("sing").hidden = awg;
  byId("hint").textContent = hints[name];
  const result = settings();
  byId("snippet").textContent = JSON.stringify(result, null, 2);
  const rows = [];
  for (const rule of result.route.rules) {
    if (!rule.rule_set) continue;
    const label = rule.rule_set.map(tag => data.labels[tag] || names[name]).join(" + ");
    const row = element("li", "");
    row.append(element("span", label), element("strong", rule.outbound === "vpn" ? "VPN" : "Direct", rule.outbound));
    rows.push(row);
  }
  byId("order").replaceChildren(...rows);
  const presets = [names[name], "Direct-исключения"];
  if (byId("lite").checked) presets.push("ru-direct Lite");
  if (byId("wide").checked) presets.push("Wide CIDR");
  byId("import").textContent = "Примените пресеты " + presets.join(", ") + ". " +
    (byId("voice").checked ? "Discord Voice уже входит в профиль." : "Отключите правило Discord Voice в профиле.");
  byId("feedback").textContent = "";
  byId("clipboard").hidden = true;
}

async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
    byId("feedback").textContent = "Скопировано";
    byId("clipboard").hidden = true;
  } catch {
    byId("feedback").textContent = "Выделенный текст можно скопировать вручную.";
    byId("clipboard").hidden = false;
    byId("clipboard").value = text;
    byId("clipboard").select();
  }
}

function showTrace(out, trace) {
  out.replaceChildren(element("div", trace.decision, "result " + trace.decision.toLowerCase()));
  if (!trace.matches.length) {
    out.append(element("p", "Совпадений нет. Действует маршрут по умолчанию."));
  }
  trace.matches.forEach((match, index) => {
    const row = element("div", index ? "Ниже по порядку · " : "Выбрано · ", "match");
    row.append(element("code", match.tag));
    row.append(element("div", match.value + (match.port_range ? " · UDP " + match.port_range : "")));
    out.append(row);
  });
}

function example() {
  const sample = data.samples[byId("sample").selectedIndex];
  if (!sample) {
    byId("sample-result").textContent = "В этой сборке нет примеров.";
    byId("sample").disabled = true;
    return;
  }
  showTrace(byId("sample-result"), sample.profiles[byId("lookup-profile").value]);
}

function normalize(input) {
  const raw = input.trim().toLowerCase().replace(/\.$/, "");
  if (!raw || /[\\/:@*?#%\s]/.test(raw)) return "";
  try {
    const host = new URL("https://" + raw).hostname;
    const labels = host.split(".");
    const valid = labels.length > 1 && labels.every(part => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part));
    return valid && host.length <= 253 && !/^[0-9.]+$/.test(host) ? host : "";
  } catch {
    return "";
  }
}

const cache = new Map();
async function fetchFile(path) {
  if (cache.has(path)) return cache.get(path);
  const response = await fetch(path + "?v=" + encodeURIComponent(data.version), {referrerPolicy: "no-referrer"});
  if (!response.ok) throw new Error("Missing shard");
  const file = await response.json();
  if (cache.size >= 12) cache.delete(cache.keys().next().value);
  cache.set(path, file);
  return file;
}

async function matchDomain(domain, profile) {
  const directory = profile.directory + "/";
  const index = await fetchFile(directory + "index.json");
  const labels = domain.split(".");
  for (let i = 0; i < labels.length; i++) {
    const name = labels.slice(i).join(".");
    const key = name[0];
    if (!Object.hasOwn(index.shards, key)) continue;
    const file = await fetchFile(directory + key + ".json");
    const conditions = file.rules[0];
    for (const kind of ["domain", "domain_suffix"]) {
      if (!Array.isArray(conditions[kind]) || conditions[kind].length !== index.shards[key][kind]) {
        throw new Error("Incomplete shard");
      }
    }
    if ((i === 0 && conditions.domain.includes(name)) || conditions.domain_suffix.includes(name)) return name;
  }
  return null;
}

let searchId = 0;
async function lookup(event) {
  event.preventDefault();
  const id = ++searchId;
  const out = byId("lookup-result");
  const name = normalize(byId("lookup-input").value);
  if (!name) {
    out.textContent = "Укажите домен без протокола и пути, например example.com.";
    return;
  }
  out.textContent = "Ищем в доменной базе…";
  const profile = data.profiles[byId("lookup-profile").value];
  try {
    const matched = await matchDomain(name, profile);
    if (id !== searchId) return;
    const direct = data.exceptions.find(rule => rule.kind === "domain" && name === rule.domain) ||
      data.exceptions.filter(rule => rule.kind === "domain_suffix" && (name === rule.domain || name.endsWith("." + rule.domain)))
        .sort((a, b) => b.domain.length - a.domain.length)[0];
    const matches = [];
    if (direct) matches.push({tag: data.directTag, value: direct.domain});
    if (matched) matches.push({tag: profile.tag, value: matched});
    showTrace(out, {decision: direct || !matched ? "Direct" : "VPN", matches});
  } catch {
    if (id === searchId) out.textContent = "Не удалось загрузить часть базы. Повторите проверку позже.";
  }
}

function clearResult() {
  searchId++;
  byId("lookup-result").replaceChildren();
}

// A direct link from the old report searched the Full database.
if (location.hash === "#lookup") byId("lookup-profile").value = "full";
for (const sample of data.samples) byId("sample").add(new Option(sample.target));
byId("sample").addEventListener("change", example);
byId("profile").addEventListener("change", () => {
  byId("lookup-profile").value = byId("profile").value;
  clearResult();
  example();
});
byId("lookup-profile").addEventListener("change", () => {
  clearResult();
  example();
});
byId("lookup-form").addEventListener("submit", lookup);
byId("lookup-input").addEventListener("input", clearResult);
byId("setup").addEventListener("change", renderSetup);
byId("catalog").addEventListener("click", () => copy(data.base + "catalog.json"));
for (const key of ["route", "dns"]) {
  byId("copy-" + key).addEventListener("click", () => copy(JSON.stringify({[key]: settings()[key]}, null, 2)));
}
byId("built").dateTime = data.version;
byId("built").textContent = new Date(data.version).toLocaleDateString("ru-RU", {day: "numeric", month: "long", year: "numeric"});
window.addEventListener("hashchange", view);
view();
renderSetup();
example();

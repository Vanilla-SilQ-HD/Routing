"use strict";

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

// The index must describe the same profile bytes as this page. Each shard is
// then checked by the browser before its JSON enters the lookup cache.
const lookupCache = new Map();
async function lookupFile(path, digest, integrity, validate) {
  const url = path + "?v=" + digest;
  if (lookupCache.has(url)) return lookupCache.get(url);
  const response = await fetch(url, {cache: "no-cache", referrerPolicy: "no-referrer", integrity});
  if (!response.ok) throw new Error("Missing domain data");
  const file = await response.json();
  if (!validate(file)) throw new Error("Incomplete or outdated domain data");
  if (lookupCache.size >= 12) lookupCache.delete(lookupCache.keys().next().value);
  lookupCache.set(url, file);
  return file;
}

function validIndex(index, digest) {
  if (index.source_sha256 !== digest) return false;
  const keys = Object.keys(index.shards);
  if (!keys.every(k => /^sha256-[A-Za-z0-9+/]{43}=$/.test(index.integrity[k]))) return false;
  return ["domain", "domain_suffix"].every(kind =>
    keys.reduce((total, key) => total + index.shards[key][kind], 0) === index.total[kind]);
}

async function matchDomain(domain, {base, sha256, indexIntegrity = ""}) {
  if (!/^[a-f0-9]{64}$/.test(sha256)) throw new Error("Missing domain source digest");
  const index = await lookupFile(base + "index.json", sha256, indexIntegrity, file => validIndex(file, sha256));
  const labels = domain.split(".");
  for (let i = 0; i < labels.length; i++) {
    const name = labels.slice(i).join(".");
    const key = name[0];
    if (!Object.hasOwn(index.shards, key)) continue;
    const file = await lookupFile(base + key + ".json", sha256, index.integrity[key], data =>
      ["domain", "domain_suffix"].every(kind => Array.isArray(data.rules[0][kind]) &&
        data.rules[0][kind].length === index.shards[key][kind]));
    const conditions = file.rules[0];
    if (i === 0 && conditions.domain.includes(name)) return {kind: "domain", value: name};
    if (conditions.domain_suffix.includes(name)) return {kind: "domain_suffix", value: name};
  }
  return null;
}

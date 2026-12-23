"use strict";
const $ = id => document.getElementById(id);
let selected = null;
let snapshots = [];
let busy = false;
function node(tag, value, className) {
  const el = document.createElement(tag);
  el.textContent = value;
  if (className) el.className = className;
  return el;
}
async function api(path, payload) {
  const res = await fetch(path, payload === undefined ? {} : {
    method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(payload)
  });
  const result = await res.json();
  if (!res.ok) throw Error(typeof result.detail === "string" ? result.detail : "Request failed");
  return result;
}
function status(message) { $("status").textContent = message; }
function controls() { $("run").disabled = busy || !$("scope-select").value; }
async function scopes(preferred) {
  const data = await api("/api/scopes");
  const current = preferred || $("scope-select").value;
  $("scope-select").replaceChildren(...data.map(x => new Option(x.domain, x.domain)));
  if (data.some(x => x.domain === current)) $("scope-select").value = current;
  controls();
}
function renderSubdomains(item) {
  const list = $("subdomain-list");
  list.replaceChildren();
  const coverage = item?.subdomain_coverage;
  $("coverage").textContent = !item ? "No assessment selected" : !coverage ? "This older snapshot does not include subdomain DNS checks." :
    coverage.checked + " / " + coverage.discovered + " discovered subdomains checked · certificate source: " + coverage.discovery_status + " · discovery cap: " + coverage.limit;
  const query = $("subdomain-search").value.toLowerCase();
  const names = (item?.subdomains || []).filter(x => x.name.toLowerCase().includes(query));
  for (const sub of names) {
    const row = document.createElement("tr");
    const values = [sub.name, sub.status, ...["A","AAAA","CNAME"].map(k =>
      sub.queries[k] === "unavailable" ? "Unavailable" : sub.queries[k] === "not_checked" ? "Not checked" :
        (sub.records[k] || []).join(", ") || "—")];
    for (const value of values) row.append(node("td",value));
    list.append(row);
  }
  if (!names.length) {
    const row = document.createElement("tr"), cell = node("td","No matching subdomain observations.");
    cell.colSpan = 5; row.append(cell); list.append(row);
  }
}
function render(item) {
  selected = item;
  renderSubdomains(item);
  $("download").disabled = !item;
  for (const id of ["asset-list","findings-list","changes","evidence","warnings"]) $(id).replaceChildren();
  if (!item) {
    for (const id of ["assets-count","findings-count","new-count","health"]) $(id).textContent = "—";
    $("timestamp").textContent = "No assessment selected";
    return;
  }
  $("timestamp").textContent = item.domain + " · " + item.mode.toUpperCase() + " · " + new Date(item.created_at).toLocaleString();
  $("assets-count").textContent = item.assets.length;
  $("findings-count").textContent = item.findings.length;
  $("new-count").textContent = item.changes.baseline ? "Baseline" : item.changes.added.length;
  $("health").textContent = item.complete ? "Complete" : "Partial";
  for (const a of item.assets) {
    const row = document.createElement("tr");
    for (const val of [a.name,a.kind,a.source]) row.append(node("td", val));
    row.title = a.evidence;
    $("asset-list").append(row);
  }
  if (!item.assets.length) $("asset-list").append(node("tr","No assets observed."));
  for (const f of item.findings) {
    const card = node("div","", "finding");
    card.append(node("span",f.severity,"severity "+f.severity),node("b",f.title),node("p",f.evidence),node("p",f.recommendation));
    $("findings-list").append(card);
  }
  if (!item.findings.length) $("findings-list").append(node("p","No policy findings returned. This does not establish security.","muted"));
  if (item.changes.baseline) $("changes").append(node("p","First usable baseline; no previous comparison."));
  else {
    for (const [key,label] of [["added","Newly observed"],["not_observed","Not observed in latest complete snapshot"]]) {
      $("changes").append(node("h3",label),node("pre",item.changes[key].join("\n") || "None"));
    }
  }
  if (item.changes.dns_changed) $("changes").append(node("h3","Subdomain DNS records changed"),node("pre",item.changes.dns_changed.join("\n") || "None"));
  $("evidence").append(node("pre",JSON.stringify({sources:item.sources,records:item.records},null,2)));
  for (const w of item.warnings) $("warnings").append(node("div",w,"warning"));
}
let historyToken = 0;
async function load() {
  const token = ++historyToken;
  const domain = $("scope-select").value;
  const data = domain ? await api("/api/assessments?domain="+encodeURIComponent(domain)) : [];
  if (token !== historyToken) return;
  snapshots = data;
  $("history").replaceChildren(...snapshots.map(x => new Option(new Date(x.created_at).toLocaleString()+" · #"+x.id,x.id)));
  render(snapshots[0] || null);
}
$("scope-form").addEventListener("submit",async e=>{
  e.preventDefault();
  try {const result=await api("/api/scopes",{domain:$("domain-input").value,authorized:$("approval").checked});
    await scopes(result.domain); await load(); status("Scope saved.");
  } catch(err){status(err.message);}
});
for(const id of ["scope-select"]) $(id).addEventListener("change",()=>load().catch(e=>status(e.message)));
$("history").addEventListener("change",()=>render(snapshots.find(x=>String(x.id)===$("history").value)||null));
$("run").addEventListener("click",async()=>{
  busy=true;controls();status("Collecting certificates and checking discovered subdomains. Large assessments may take a few minutes…");
  try{
    await api("/api/assessments",{domain:$("scope-select").value});
    await load();status("Assessment saved.");
  }catch(e){status(e.message);}
  finally{busy=false;controls();}
});
$("subdomain-search").addEventListener("input",()=>renderSubdomains(selected));
$("download").addEventListener("click",()=>{
  if(!selected)return;
  const url=URL.createObjectURL(new Blob([JSON.stringify(selected,null,2)],{type:"application/json"}));
  const a=document.createElement("a");a.href=url;a.download="surfacescope-"+selected.id+".json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
});
(async()=>{try{await scopes();await load();
}catch(e){status(e.message);}})();

package main

import (
	"net/http"
)

func serveDashboard(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(dashboardHTML))
}

const dashboardHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Exposure dashboard</title>
<style>
:root{color-scheme:light dark;font:16px/1.5 system-ui,sans-serif;background:#101820;color:#f3f6f8}body{margin:0}main{max-width:1100px;margin:auto;padding:clamp(1rem,4vw,3rem)}h1{font-size:clamp(1.8rem,5vw,3rem);margin:.2rem 0 1rem}.controls,.summaries{display:flex;gap:.75rem;flex-wrap:wrap;align-items:end}.field{display:grid;gap:.3rem;flex:1 1 220px}input,select,button{font:inherit;padding:.65rem .8rem;border-radius:.5rem;border:1px solid #72808c}button{background:#b8edda;color:#10251d;font-weight:700;cursor:pointer}button:focus-visible,input:focus-visible,select:focus-visible{outline:3px solid #79d9ff;outline-offset:2px}.summary{background:#1c2b36;border:1px solid #40515e;border-radius:.7rem;padding:1rem;flex:1 1 150px}.summary strong{display:block;font-size:1.7rem}.error{margin:1rem 0;padding:.8rem;border-radius:.5rem;background:#5b2029;color:#fff}.table-wrap{overflow-x:auto}table{width:100%;border-collapse:collapse;margin-top:1rem}th,td{text-align:left;padding:.7rem;border-bottom:1px solid #40515e}th{color:#bbd3df}#fleet[hidden],#dashboard-error[hidden]{display:none}#fleet{margin-top:2rem}@media(max-width:600px){main{padding:1rem}.summary{flex-basis:42%}th,td{padding:.55rem}}
</style></head><body><main>
<h1>Exposure dashboard</h1><p>Open the fleet with an operations token. The token is sent only to this service.</p>
<div class="controls"><label class="field" for="token">Operations token<input id="token" data-testid="dashboard-token" type="text" autocomplete="off"></label><button id="open" data-testid="dashboard-open" type="button">Open fleet</button><button id="refresh" data-testid="dashboard-refresh" type="button" disabled>Refresh</button></div>
<p id="dashboard-error" class="error" data-testid="dashboard-error" role="alert" hidden></p>
<section id="fleet" hidden aria-live="polite"><div class="summaries">
<div class="summary">Day<strong data-testid="summary-day"></strong></div><div class="summary">Open exposures<strong data-testid="summary-open-exposures"></strong></div><div class="summary">Overdue<strong data-testid="summary-overdue"></strong></div><div class="summary">Exploited and open<strong data-testid="summary-exploited-open"></strong></div><div class="summary">Risk<strong data-testid="summary-risk"></strong></div>
</div><div class="controls" style="margin-top:1.5rem"><label class="field" for="ecosystem">Ecosystem<select id="ecosystem" data-testid="exposures-ecosystem"><option value="">All ecosystems</option><option value="plain">plain</option><option value="wren">wren</option><option value="heron">heron</option><option value="crane">crane</option></select></label></div>
<div class="table-wrap"><table><thead><tr><th>Deployment</th><th>Advisory</th><th>Package</th><th>Version</th><th>Fix by</th><th>State</th></tr></thead><tbody id="exposures" data-testid="exposures"></tbody></table></div></section>
<script>
(()=>{const token=document.getElementById('token'),open=document.getElementById('open'),refresh=document.getElementById('refresh'),filter=document.getElementById('ecosystem'),fleet=document.getElementById('fleet'),error=document.getElementById('dashboard-error'),rows=document.getElementById('exposures');let opened=false;
const tell=s=>{error.textContent=s;error.hidden=!s};const hide=()=>{fleet.hidden=true;opened=false;refresh.disabled=true;rows.replaceChildren()};
const get=async(path)=>{const r=await fetch(path,{headers:{Authorization:'Bearer '+token.value}});if(!r.ok)throw new Error(r.status===401||r.status===403?'The operations token is not valid.':'Could not read the fleet.');return r.json()};
const exposures=async()=>{const q=new URLSearchParams({limit:'50'});if(filter.value)q.set('ecosystem',filter.value);const data=await get('/exposures?'+q.toString());return data.exposures};
const text=(parent,tag,id,value)=>{const e=document.createElement(tag);if(id)e.setAttribute('data-testid',id);e.textContent=String(value);parent.append(e);return e};
const renderRows=list=>{rows.replaceChildren();for(const x of list){const tr=document.createElement('tr'),base='exposure-'+x.deployment_id+'/'+x.advisory_id;tr.setAttribute('data-testid',base);text(tr,'td',null,x.deployment_id);text(tr,'td',null,x.advisory_id);text(tr,'td',base+'-package',x.ecosystem+' '+x.package);text(tr,'td',base+'-version',x.version);text(tr,'td',base+'-due',x.fix_by);text(tr,'td',base+'-state',x.exploited?'exploited':x.overdue?'overdue':'open');rows.append(tr)}};
const load=async()=>{hide();tell('');try{const [s,e]=await Promise.all([get('/summary'),exposures()]);for(const [id,key] of [['summary-day','day'],['summary-open-exposures','open_exposures'],['summary-overdue','overdue'],['summary-exploited-open','exploited_open'],['summary-risk','risk']])document.querySelector('[data-testid="'+id+'"]').textContent=String(s[key]);renderRows(e);fleet.hidden=false;opened=true;refresh.disabled=false}catch(err){tell(err.message)}};
open.addEventListener('click',load);refresh.addEventListener('click',load);filter.addEventListener('change',async()=>{if(!opened)return;try{renderRows(await exposures());tell('')}catch(err){hide();tell(err.message)}});})();
</script></main></body></html>`

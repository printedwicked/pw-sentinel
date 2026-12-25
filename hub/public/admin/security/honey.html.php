<?php if (!defined('SY_PAGE')) { http_response_code(404); exit; } ?>
<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>PW Sentinel — Honey</title>
<style>
  :root{--bg:#04070d;--panel:#0a131c;--panel2:#0d1a26;--line:#123a4e;--ink:#d6f6ff;--dim:#5f8698;--accent:#00e5ff;--ok:#1affc6;--warn:#ffcc33;--bad:#ff7a2c;--chip:#0a1b27;--glow:0,229,255}
  :root[data-theme="light"]{--bg:#eef4f7;--panel:#fff;--panel2:#e7f2f6;--line:#bfe3ee;--ink:#06303a;--dim:#4a7585;--accent:#0091b0;--ok:#009a76;--warn:#b5851c;--bad:#d1521a;--chip:#e2f2f6;--glow:0,145,176}
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;-webkit-font-smoothing:antialiased}
  body::before{content:"";position:fixed;inset:0;z-index:0;pointer-events:none;background:linear-gradient(rgba(var(--glow),.055) 1px,transparent 1px) 0 0/46px 46px,linear-gradient(90deg,rgba(var(--glow),.055) 1px,transparent 1px) 0 0/46px 46px,radial-gradient(ellipse at 50% -8%,rgba(var(--glow),.14),transparent 62%);-webkit-mask-image:linear-gradient(#000,transparent 86%);mask-image:linear-gradient(#000,transparent 86%)}
  header,main{position:relative;z-index:1}
  header{display:flex;align-items:center;gap:12px;flex-wrap:wrap;padding:12px 20px;border-bottom:1px solid var(--line);position:sticky;top:0;z-index:9;background:color-mix(in srgb,var(--bg) 85%,transparent);backdrop-filter:blur(9px);box-shadow:0 1px 0 rgba(var(--glow),.3)}
  header h1{font-size:16px;margin:0;letter-spacing:2.5px;white-space:nowrap;text-transform:uppercase;font-weight:700;text-shadow:0 0 12px rgba(var(--glow),.45)} header h1 b{color:var(--accent)}
  .badge{font-size:11px;padding:3px 10px;border-radius:4px;border:1px solid var(--line);text-transform:uppercase;letter-spacing:.9px;white-space:nowrap}
  .badge.observe{color:var(--warn);border-color:var(--warn)} .badge.enforce{color:var(--ok);border-color:var(--ok)} .badge.off{color:var(--bad);border-color:var(--bad)} .badge.on{color:var(--ok);border-color:var(--ok)}
  .grow{flex:1 1 auto}
  a.back{color:var(--dim);text-decoration:none;font-size:12px;border:1px solid var(--line);border-radius:6px;padding:5px 11px;white-space:nowrap} a.back:hover{color:var(--accent);border-color:var(--accent)}
  .ctl{display:flex;align-items:center;gap:6px;font-size:12px;color:var(--dim);text-transform:uppercase;letter-spacing:.5px}
  select,button.t{background:var(--chip);color:var(--ink);border:1px solid var(--line);border-radius:6px;padding:5px 9px;font-size:13px;font-family:inherit}
  button.t{cursor:pointer;transition:.2s} button.t:hover{border-color:var(--accent);color:var(--accent)} button.t.sm{padding:2px 7px;font-size:11px} button.t.ok{color:var(--ok)} button.t[disabled]{opacity:.5;cursor:default}
  main{padding:16px 20px 60px;max-width:1500px;margin:0 auto}
  .panel{background:var(--panel);border:1px solid var(--line);border-radius:8px;margin-bottom:16px;overflow:hidden}
  .panel h2{font-size:12px;text-transform:uppercase;letter-spacing:1px;color:var(--accent);margin:0;padding:12px 16px;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:10px}
  .panel h2 .meta{text-transform:none;letter-spacing:0;color:var(--dim);font-weight:400}
  .pad{padding:14px 16px} .hint{color:var(--dim);font-size:12px} .mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
  .notice{border:1px solid var(--warn);background:color-mix(in srgb,var(--warn) 8%,transparent);border-radius:8px;padding:12px 16px;margin-bottom:16px;font-size:13px} .notice code{background:var(--chip);padding:1px 5px;border-radius:4px}
  .stats{display:flex;gap:18px;flex-wrap:wrap;padding:12px 16px;border-bottom:1px solid var(--line)}
  .stats .s .n{font-size:22px;font-weight:700;line-height:1} .stats .s .n.bad{color:var(--bad)} .stats .s .n.ok{color:var(--ok)} .stats .s .l{font-size:10px;color:var(--dim);text-transform:uppercase;letter-spacing:.6px;margin-top:3px}
  table{border-collapse:collapse;width:100%;font-size:12px}
  th{font-size:10px;text-transform:uppercase;letter-spacing:.6px;color:var(--dim);text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);font-weight:500}
  td{padding:7px 10px;border-bottom:1px solid color-mix(in srgb,var(--line) 55%,transparent);vertical-align:top} tr:hover td{background:color-mix(in srgb,var(--accent) 4%,transparent)}
  .sc{display:inline-block;min-width:24px;text-align:center;border-radius:6px;padding:1px 6px;font-weight:700;font-size:11px}
  .sc.z{color:var(--dim)} .sc.lo{color:var(--warn);background:color-mix(in srgb,var(--warn) 16%,transparent)} .sc.hi{color:var(--bad);background:color-mix(in srgb,var(--bad) 18%,transparent)}
  .chip{display:inline-block;font-size:10px;padding:1px 6px;border-radius:4px;border:1px solid var(--line);color:var(--dim);margin:1px 2px 1px 0;text-transform:uppercase;letter-spacing:.4px}
  .chip.b{color:var(--bad);border-color:var(--bad)} .chip.t{color:var(--accent);border-color:var(--accent)} .chip.f{color:var(--ok);border-color:var(--ok)} .chip.w{color:var(--warn);border-color:var(--warn)}
  .u{max-width:360px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;display:block}
  .two{display:grid;grid-template-columns:1fr 1fr;gap:16px} @media(max-width:1000px){.two{grid-template-columns:1fr}}
  .toast{position:fixed;bottom:18px;right:18px;background:var(--panel);border:1px solid var(--accent);border-radius:8px;padding:9px 14px;font-size:13px;z-index:60;display:none;max-width:420px}
  .st{font-weight:600} .st.ok{color:var(--ok)} .st.error{color:var(--bad)} .st.never,.st.off{color:var(--dim)} .st.skipped{color:var(--warn)}
  .key{font-size:12px;padding:8px 10px;background:var(--chip);border:1px dashed var(--line);border-radius:8px;word-break:break-all;color:var(--dim)}
</style>
<style>
  :root{--accent:#ffcc33;--glow:255,204,51} :root[data-theme="light"]{--accent:#b5851c;--glow:181,133,28}
  .bars{display:flex;align-items:flex-end;gap:3px;height:54px;padding:10px 16px} .bars .b{flex:1;min-width:3px;background:var(--accent);opacity:.55;border-radius:2px 2px 0 0;position:relative}
  .cred{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:var(--warn)}
  .three{display:grid;grid-template-columns:1fr 1fr 1fr;gap:16px} @media(max-width:1100px){.three{grid-template-columns:1fr}}
  .bar{height:6px;background:var(--chip);border-radius:3px;overflow:hidden;min-width:60px} .bar i{display:block;height:100%;background:var(--accent)}
</style>
<?php /* Shared Sentinel layout + contrast layer, after the page's own styles. */ $__sv = (int) @filemtime(__DIR__ . '/sentinel.css') + (int) @filemtime(__DIR__ . '/sentinel.js'); ?>
<link rel="stylesheet" href="/admin/security/sentinel.css?v=<?= $__sv ?>">
<script src="/admin/security/sentinel.js?v=<?= $__sv ?>" defer></script>
</head>
<body>
<header>
  <h1>PW <b>Sentinel</b> · Honey</h1>
  <span class="badge <?= htmlspecialchars($BOOT['mode']) ?>" title="site mode"><?= htmlspecialchars($BOOT['mode']) ?></span>
  <span class="badge" id="repBadge">abuseipdb</span>
  <span class="grow"></span>
  <label class="ctl">window <select id="days"><option value="1">24 h</option><option value="3">3 d</option><option value="7" selected>7 d</option><option value="14">14 d</option><option value="30">30 d</option></select></label>
  <a class="back" id="dashLink" href="#">dashboard</a>
  <a class="back" id="sitesLink" href="#">sites</a>
  <a class="back" id="intelLink" href="#">intel</a>
  <button class="t" id="themeBtn" title="light / dark">☾</button>
</header>
<main>
<?php if (!$BOOT['migrated']): ?>
  <div class="notice">The tables for this page are missing: load <code>hub/schema/schema.sql</code>; until then nothing is captured here.</div>
<?php endif; ?>
<div class="notice" id="setup" style="display:none"><b>No honeypot site is enrolled yet.</b> On the <a id="sitesLink2" href="#">Sites</a> page add a site and tick <i>honeypot</i>, install <code>hub/honeypot/</code> on a throwaway domain with the agent config it prints (<code>hub/honeypot/README.md</code>), and point the domain at it. Everything that domain ever receives lands here — the shape of it; it serves no imitation pages and keeps no credential values.</div>

<div class="panel">
  <h2>Honey domains <span class="meta" id="meta"></span></h2>
  <div class="stats" id="stats"></div>
  <div class="bars" id="bars"></div>
  <table><thead><tr><th>site</th><th>hosts</th><th>status</th><th>agent</th><th>last seen</th><th>events</th></tr></thead><tbody id="sites"></tbody></table>
</div>

<div class="three">
  <div class="panel"><h2>Bait taken</h2><table><thead><tr><th>bait</th><th></th><th>hits</th><th>ips</th></tr></thead><tbody id="baits"></tbody></table></div>
  <div class="panel"><h2>Form fields posted <span class="meta">names only — values are never kept</span></h2><table><thead><tr><th>fields</th><th>n</th><th>ips</th></tr></thead><tbody id="fields"></tbody></table></div>
  <div class="panel"><h2>Tools that came</h2><table><thead><tr><th>user-agent</th><th>n</th><th>ips</th></tr></thead><tbody id="agents"></tbody></table></div>
</div>

<div class="two">
  <div class="panel"><h2>Who came <span class="meta" id="ipMeta"></span></h2>
    <table><thead><tr><th>ip</th><th>cc</th><th>hits</th><th>baits</th><th>posts</th><th>first</th><th>last</th><th>agent</th><th>wall</th><th></th></tr></thead><tbody id="ips"></tbody></table></div>
  <div class="panel"><h2>Paths asked for</h2><table><thead><tr><th>path</th><th>hits</th><th>ips</th></tr></thead><tbody id="paths"></tbody></table></div>
</div>

<div class="panel">
  <h2>Captures <span class="meta" id="recentMeta">newest first</span></h2>
  <table><thead><tr><th>when</th><th>ip</th><th>cc</th><th>bait</th><th>request</th><th>fields posted</th><th>body</th><th>agent</th><th></th></tr></thead><tbody id="recent"></tbody></table>
</div>
</main>
<div class="toast" id="toast"></div>

<script>
const KEY = <?= json_encode($BOOT['key']) ?>;
const $ = s => document.querySelector(s);
const esc = s => (s==null?'':String(s)).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
$('#dashLink').href = 'index.php?key=' + encodeURIComponent(KEY);
$('#sitesLink').href = $('#sitesLink2').href = 'sites.php?key=' + encodeURIComponent(KEY);
$('#intelLink').href = 'intel.php?key=' + encodeURIComponent(KEY);
const ago = s => { if(!s) return '—'; const d=Date.now()/1000-(+s); if(d<90) return Math.round(d)+' s'; if(d<5400) return Math.round(d/60)+' min'; if(d<172800) return Math.round(d/3600)+' h'; return Math.round(d/86400)+' d'; };
let toastT; function toast(m){ const t=$('#toast'); t.textContent=m; t.style.display='block'; clearTimeout(toastT); toastT=setTimeout(()=>t.style.display='none',5000); }
async function act(body){ const fd=new URLSearchParams({key:KEY,fmt:'action',...body}); const r=await fetch(location.pathname,{method:'POST',body:fd}); return r.json(); }
const bar=(n,mx)=>`<div class="bar"><i style="width:${Math.max(2,100*n/Math.max(1,mx))}%"></i></div>`;

function render(d){
  const t=d.totals||{}, c=d.config||{};
  $('#repBadge').textContent='abuseipdb '+(c.report?'reporting':'off'); $('#repBadge').className='badge '+(c.report?'on':'off');
  $('#setup').style.display=(d.sites||[]).length?'none':'';
  $('#stats').innerHTML=`<div class="s"><div class="n">${t.n}</div><div class="l">requests · window</div></div><div class="s"><div class="n bad">${t.ips}</div><div class="l">attackers</div></div>
    <div class="s"><div class="n">${t.posts}</div><div class="l">posts</div></div><div class="s"><div class="n">${t.forms}</div><div class="l">form submissions</div></div>
    <div class="s"><div class="n ok">${t.blocked}</div><div class="l">blocked fleet-wide · ${c.block_days} d</div></div><div class="s"><div class="n">${t.countries}</div><div class="l">countries</div></div>`;
  $('#meta').textContent='last '+d.days+' d';
  const hrs=d.hours||[], mx=Math.max(1,...hrs.map(h=>h.n|0));
  $('#bars').innerHTML=hrs.map(h=>`<div class="b" style="height:${Math.max(2,100*h.n/mx)}%" title="${esc(h.h)} UTC · ${h.n} requests · ${h.ips} ips"></div>`).join('');
  $('#sites').innerHTML=(d.sites||[]).map(s=>`<tr><td><b>${esc(s.name)}</b> <span class="hint mono">${esc(s.slug)}</span></td><td class="hint">${esc(s.hosts||'')}</td><td>${esc(s.status)}</td><td>${esc(s.agent_mode||'—')}</td><td>${s.last_seen?ago(s.last_seen)+' ago':'<span class="hint">never</span>'}</td><td>${(s.events_total|0).toLocaleString()}</td></tr>`).join('')||'<tr><td colspan=6 class="hint">none enrolled</td></tr>';
  const b=d.baits||[], bmx=Math.max(1,...b.map(x=>x.n|0));
  $('#baits').innerHTML=b.map(x=>`<tr><td class="mono" style="color:var(--warn)">${esc(x.bait)}</td><td style="width:40%">${bar(x.n,bmx)}</td><td>${x.n}</td><td>${x.ips}</td></tr>`).join('')||'<tr><td colspan=4 class="hint">nothing yet</td></tr>';
  $('#fields').innerHTML=(d.fields||[]).map(x=>`<tr><td class="cred">${esc(x.v)}</td><td>${x.n}</td><td>${x.ips}</td></tr>`).join('')||'<tr><td colspan=3 class="hint">nothing yet</td></tr>';
  $('#agents').innerHTML=(d.agents||[]).map(x=>`<tr><td><span class="u hint" title="${esc(x.v)}">${esc(x.v)}</span></td><td>${x.n}</td><td>${x.ips}</td></tr>`).join('')||'<tr><td colspan=3 class="hint">nothing yet</td></tr>';
  $('#paths').innerHTML=(d.paths||[]).map(x=>`<tr><td><span class="u mono" title="${esc(x.uri)}">${esc(x.uri)}</span></td><td>${x.n}</td><td>${x.ips}</td></tr>`).join('')||'<tr><td colspan=3 class="hint">nothing yet</td></tr>';
  $('#ipMeta').textContent=(d.ips||[]).length+' addresses';
  $('#ips').innerHTML=(d.ips||[]).map(r=>`<tr><td class="mono">${esc(r.ip_str)}</td><td>${esc(r.country||'')}</td><td>${r.n}</td><td>${r.baits}</td><td>${r.posts|0}</td><td>${ago(r.first)}</td><td>${ago(r.last)}</td><td><span class="u hint" title="${esc(r.ua||'')}">${esc(r.ua||'')}</span></td>
    <td>${r.wall?'<span class="chip b">'+esc(r.wall)+'</span>':'<span class="hint">—</span>'}</td><td>${r.wall?'<button class="t sm" data-un="'+esc(r.ip_str)+'">lift</button>':'<button class="t sm" data-bl="'+esc(r.ip_str)+'">block</button>'}</td></tr>`).join('')||'<tr><td colspan=10 class="hint">nobody in this window</td></tr>';
  $('#recent').innerHTML=(d.recent||[]).map(r=>{let h=''; try{h=r.headers?Object.entries(JSON.parse(r.headers)).map(([k,v])=>k+': '+v).join('\n'):''}catch(e){h=r.headers||''}
    return `<tr><td>${ago(r.ts)} ago</td><td class="mono">${esc(r.ip_str)}</td><td>${esc(r.country||'')}</td><td class="mono" style="color:var(--warn)">${esc(r.bait||'')}</td><td><span class="u mono" title="${esc(r.method+' '+r.host+r.uri+(r.qs?'?'+r.qs:''))}">${esc(r.method)} ${esc(r.uri)}${r.qs?'?'+esc(r.qs):''}</span>${h?'<div class="hint" style="white-space:pre-wrap;font-size:10px">'+esc(h)+'</div>':''}</td>
      <td>${r.fields?'<span class="cred">'+esc(r.fields)+'</span>':'<span class="hint">—</span>'}</td><td>${r.body_len!=null?r.body_len+' B':'<span class="hint">—</span>'}</td><td><span class="u hint" title="${esc(r.ua||'')}">${esc(r.ua||'')}</span></td><td>${r.blocked?'<span class="chip b">blocked</span>':''}</td></tr>`}).join('')||'<tr><td colspan=9 class="hint">nothing captured yet</td></tr>';
}
async function load(){ const r=await fetch(location.pathname+'?key='+encodeURIComponent(KEY)+'&fmt=json&days='+$('#days').value); const d=await r.json(); if(d.error){toast('load failed: '+d.error);return;} render(d); }
$('#days').addEventListener('change',load);
document.addEventListener('click',async e=>{ const b=e.target.closest('button'); if(!b) return;
  if(b.dataset.un){ const r=await act({action:'unblock',ip:b.dataset.un}); toast(r.ok?b.dataset.un+' lifted':'failed'); load(); }
  else if(b.dataset.bl){ const r=await act({action:'block',ip:b.dataset.bl}); toast(r.ok?b.dataset.bl+' blocked fleet-wide':'failed'); load(); } });
const root=document.documentElement, tk='pw-sentinel-theme';
try{ const t=localStorage.getItem(tk); if(t) root.dataset.theme=t; }catch(e){}
$('#themeBtn').onclick=()=>{ root.dataset.theme=root.dataset.theme==='light'?'dark':'light'; try{localStorage.setItem(tk,root.dataset.theme);}catch(e){} };
load(); setInterval(load, 30000);
</script>
</body>
</html>

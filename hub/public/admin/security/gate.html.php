<?php if (!defined('SG_PAGE')) { http_response_code(404); exit; } ?>
<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>PW Sentinel — Gate</title>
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
  .big{font-size:26px} .bars{display:flex;align-items:flex-end;gap:3px;height:54px;padding:10px 16px}
  .bars .b{flex:1;min-width:3px;background:var(--accent);opacity:.5;border-radius:2px 2px 0 0;position:relative} .bars .b i{position:absolute;left:0;right:0;bottom:0;background:var(--ok);border-radius:2px 2px 0 0}
  .why{color:var(--dim);font-size:11px;max-width:300px;white-space:normal}
</style>
<?php /* Shared Sentinel layout + contrast layer, after the page's own styles. */ $__sv = (int) @filemtime(__DIR__ . '/sentinel.css') + (int) @filemtime(__DIR__ . '/sentinel.js'); ?>
<link rel="stylesheet" href="/admin/security/sentinel.css?v=<?= $__sv ?>">
<script src="/admin/security/sentinel.js?v=<?= $__sv ?>" defer></script>
</head>
<body>
<header>
  <h1>PW <b>Sentinel</b> · Gate</h1>
  <span class="badge <?= htmlspecialchars($BOOT['mode']) ?>" title="site mode"><?= htmlspecialchars($BOOT['mode']) ?></span>
  <span class="badge <?= $BOOT['challenge']==='on'?'on':($BOOT['challenge']==='shadow'?'observe':'off') ?>" id="chBadge">challenge <?= htmlspecialchars($BOOT['challenge']) ?></span>
  <label class="ctl" title="Overrides config.php's 'challenge'. 'config' hands control back to the file.">mode <select id="modeSel"><option value="off">off</option><option value="shadow">shadow</option><option value="on">on</option><option value="config">config.php</option></select></label>
  <span class="grow"></span>
  <label class="ctl">window <select id="days"><option value="1">24 h</option><option value="3">3 d</option><option value="7" selected>7 d</option><option value="14">14 d</option><option value="30">30 d</option></select></label>
  <a class="back" id="dashLink" href="#">dashboard</a>
  <a class="back" id="intelLink" href="#">intel</a>
  <a class="back" id="sitesLink" href="#">sites</a>
  <button class="t" id="themeBtn" title="light / dark">☾</button>
</header>
<main>
<?php if (!$BOOT['migrated']): ?>
  <div class="notice">The tables for this page are missing: load <code>hub/schema/schema.sql</code>; until then nothing is recorded here.</div>
<?php endif; ?>
<?php if ($BOOT['challenge'] === 'off'): ?>
  <div class="notice"><b>The gate is off.</b> Pick <b>shadow</b> above to see who <em>would</em> be challenged (the rows below fill, nobody sees a puzzle), tune <code>challenge_min_score</code>, then <b>on</b> — or arm the autopilot and let it flip the switch when the shadow run looks right. It works in observe mode — it is its own switch, and it never blocks anyone.</div>
<?php endif; ?>

<div class="panel">
  <h2>Autopilot <span class="meta" id="apMeta"></span></h2>
  <div class="pad" id="ap"></div>
</div>

<div class="panel">
  <h2>Challenges <span class="meta" id="meta"></span></h2>
  <div class="stats" id="stats"></div>
  <div class="pad hint" id="cfg"></div>
  <table><thead><tr><th>difficulty</th><th>solved</th><th>median</th><th>p90</th><th>slowest</th></tr></thead><tbody id="diff"></tbody></table>
</div>

<div class="two">
  <div class="panel">
    <h2>Shadow list <span class="meta">would be challenged · from the request log</span></h2>
    <table><thead><tr><th>ip</th><th>cc</th><th>hits</th><th>peak</th><th>flags</th><th>last path</th><th>agent</th><th>last</th><th></th></tr></thead><tbody id="shadow"></tbody></table>
  </div>
  <div class="panel">
    <h2>Who is being challenged <span class="meta" id="ipMeta"></span></h2>
    <table><thead><tr><th>ip</th><th>cc</th><th>issued</th><th>solved</th><th>failed</th><th>prior</th><th>why</th><th>last</th><th></th></tr></thead><tbody id="byip"></tbody></table>
  </div>
</div>

<div class="panel">
  <h2>On "challenge" by hand <span class="meta">blocklist rows in mode challenge — puzzle on every visit until they expire; never refused; not sent to agents</span>
    <span class="grow"></span><input type="text" id="addIp" placeholder="203.0.113.4" class="mono" style="padding:4px 8px;background:var(--chip);color:var(--ink);border:1px solid var(--line);border-radius:6px;font-size:12px"><button class="t sm" id="addBtn">challenge this address</button></h2>
  <table><thead><tr><th>ip</th><th>reason</th><th>added</th><th>expires</th><th>hits</th><th></th></tr></thead><tbody id="listed"></tbody></table>
</div>

<div class="panel">
  <h2>Recent <span class="meta" id="recentMeta"></span></h2>
  <table><thead><tr><th>when</th><th>ip</th><th>cc</th><th>wanted</th><th>prior</th><th>why</th><th>bits</th><th>result</th><th>solve</th><th>agent</th></tr></thead><tbody id="recent"></tbody></table>
</div>
</main>
<div class="toast" id="toast"></div>

<script>
const KEY = <?= json_encode($BOOT['key']) ?>;
const $ = s => document.querySelector(s);
const esc = s => (s==null?'':String(s)).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const scoreClass = n => n>=30?'hi':(n>0?'lo':'z');
$('#dashLink').href = 'index.php?key=' + encodeURIComponent(KEY);
$('#intelLink').href = 'intel.php?key=' + encodeURIComponent(KEY);
$('#sitesLink').href = 'sites.php?key=' + encodeURIComponent(KEY);
const ago = s => { if(!s) return '—'; const d=Date.now()/1000-(+s); if(d<90) return Math.round(d)+' s'; if(d<5400) return Math.round(d/60)+' min'; if(d<172800) return Math.round(d/3600)+' h'; return Math.round(d/86400)+' d'; };
const ms = n => n==null?'—':(n<1000?n+' ms':(n/1000).toFixed(1)+' s');
let toastT; function toast(m){ const t=$('#toast'); t.textContent=m; t.style.display='block'; clearTimeout(toastT); toastT=setTimeout(()=>t.style.display='none',5000); }
async function act(body){ const fd=new URLSearchParams({key:KEY,fmt:'action',...body}); const r=await fetch(location.pathname,{method:'POST',body:fd}); return r.json(); }
const wall = w => w?'<span class="chip '+(w==='challenge'?'w':(w==='tarpit'?'t':'b'))+'">'+esc(w)+'</span>':'';
const actBtn = (ip,w) => w==='challenge'?'<button class="t sm" data-lift="'+esc(ip)+'">lift</button>':(w?'':'<button class="t sm" data-ch="'+esc(ip)+'">challenge</button>');

function renderAp(a, c){
  const m=c.mode||'off';
  $('#modeSel').value = c.mode_src==='config' ? 'config' : m;
  $('#chBadge').textContent='challenge '+m; $('#chBadge').className='badge '+(m==='on'?'on':(m==='shadow'?'observe':'off'));
  if(!a){ $('#apMeta').textContent='not armed'; $('#ap').innerHTML='<span class="hint">Shadow now, self-monitor, engage when ready (within 24 h). It needs ≥3 h of shadow, ≥10 would-be challenges from ≥3 addresses, under 10% of traffic gated, no crawler agents on the list and a passing solver self-test; at the deadline it engages unless something is actually wrong, and holds in shadow (and says why) if it is.</span> <button class="t sm" data-ap="arm">arm: shadow → on</button>'; return; }
  const r=a.last_report||{}, st=a.status;
  const fmt=t=>t?new Date(t*1000).toLocaleString():'—';
  const left=a.deadline_at? Math.max(0,a.deadline_at-Date.now()/1000):0;
  $('#apMeta').textContent=st+(st==='armed'?' · '+Math.floor(left/3600)+' h '+Math.floor(left%3600/60)+' m to deadline':'');
  let h='<div class="hint">armed '+fmt(a.armed_at)+' · deadline '+fmt(a.deadline_at)+(a.engaged_at?' · <b class="ok">engaged '+fmt(a.engaged_at)+'</b>':'')+(a.last_tick?' · last check '+fmt(a.last_tick):'')+'</div>';
  h+='<div style="margin:6px 0">'+esc(a.note||'')+'</div>';
  if(r.summary){ h+='<div class="hint">'+esc(r.summary)+'</div>'; }
  if(r.blockers&&r.blockers.length) h+='<div class="st error" style="margin-top:4px">blockers: '+esc(r.blockers.join(' · '))+'</div>';
  if(r.waiting&&r.waiting.length) h+='<div class="hint" style="margin-top:4px">waiting on: '+esc(r.waiting.join(' · '))+'</div>';
  if(r.why&&Object.keys(r.why).length) h+='<div class="hint" style="margin-top:4px">would gate because: '+esc(Object.entries(r.why).map(([k,v])=>k+' '+v).join(', '))+'</div>';
  h+='<div style="margin-top:8px">'+(st==='armed'?'<button class="t sm" data-ap="tick">check now</button> <button class="t sm" data-ap="cancel">cancel</button>':'<button class="t sm" data-ap="arm">arm again: shadow → on</button>')+'</div>';
  $('#ap').innerHTML=h;
}
function render(d){
  const t=d.totals||{}, c=d.config||{};
  renderAp(d.autopilot, Object.assign({}, c, {mode_src: d.mode_src}));
  const rate = t.n? Math.round(100*t.solved/t.n):0;
  $('#stats').innerHTML=`<div class="s"><div class="n">${t.n}</div><div class="l">issued</div></div><div class="s"><div class="n ok">${t.solved}</div><div class="l">solved · ${rate}%</div></div>
    <div class="s"><div class="n ${t.failed?'bad':''}">${t.failed}</div><div class="l">failed</div></div><div class="s"><div class="n">${t.expired}</div><div class="l">never solved</div></div>
    <div class="s"><div class="n">${t.ips}</div><div class="l">addresses</div></div><div class="s"><div class="n">${d.served|0}</div><div class="l">pages replaced</div></div>`;
  $('#meta').textContent='last '+d.days+' d';
  $('#cfg').textContent='threshold '+c.min+' · base difficulty '+c.difficulty+' bits (+1 per 20 points over, max 20) · pass '+c.ttl_h+' h bound to '+c.bind+' · lists '+(c.feeds||[]).join(',')+(c.datacenter?' · datacenter addresses challenged':'')+' · skip '+(c.skip||[]).join(' ')+(c.bots?' · verified crawlers pass':'');
  $('#diff').innerHTML=(d.diff||[]).map(x=>`<tr><td>${x.difficulty} bits</td><td>${x.n}</td><td>${ms(x.p50)}</td><td>${ms(x.p90)}</td><td>${ms(x.max)}</td></tr>`).join('')||'<tr><td colspan=5 class="hint">no solves yet</td></tr>';
  $('#shadow').innerHTML=(d.shadow||[]).map(s=>`<tr><td class="mono">${esc(s.ip_str)}</td><td>${esc(s.country||'')}</td><td>${s.n}</td><td><span class="sc ${scoreClass(s.max_score|0)}">${s.max_score|0}</span></td>
    <td>${(s.flags||'').split(',').filter(x=>x&&x!=='would_challenge').map(x=>'<span class="chip'+(['sqli','cmdi','traversal','xss','scanner','decoy'].includes(x)?' b':(x.startsWith('feed:')?' t':''))+'">'+esc(x)+'</span>').join('')}</td>
    <td><span class="u mono" title="${esc(s.top_uri||'')}">${esc(s.top_uri||'')}</span></td><td><span class="u hint" title="${esc(s.ua||'')}">${esc(s.ua||'')}</span></td><td>${ago(s.last)}</td><td>${wall(s.wall)} ${actBtn(s.ip_str,s.wall)}</td></tr>`).join('')||'<tr><td colspan=9 class="hint">'+(c.mode==='shadow'?'nobody crossed the line in this window':'fills while challenge = shadow (and stays useful in on: these are the rows tagged before the switch)')+'</td></tr>';
  $('#byip').innerHTML=(d.by_ip||[]).map(r=>`<tr><td class="mono">${esc(r.ip_str)}</td><td>${esc(r.country||'')}</td><td>${r.n}</td><td class="st ok">${r.solved|0}</td><td class="${r.failed>0?'st error':''}">${r.failed|0}</td><td><span class="sc ${scoreClass(r.prior|0)}">${r.prior|0}</span></td><td class="why">${esc(r.why||'')}</td><td>${ago(r.last)}</td><td>${wall(r.wall)} ${actBtn(r.ip_str,r.wall)}</td></tr>`).join('')||'<tr><td colspan=9 class="hint">no challenges issued in this window</td></tr>';
  $('#ipMeta').textContent=(d.by_ip||[]).length+' addresses';
  $('#listed').innerHTML=(d.listed||[]).map(r=>`<tr><td class="mono">${esc(r.ip_str)}</td><td class="hint">${esc(r.reason||'')}</td><td>${ago(r.added)} ago</td><td>${r.expires?ago(r.expires).replace(/^-?/,'in '):'never'}</td><td>${r.hits}</td><td><button class="t sm" data-lift="${esc(r.ip_str)}">lift</button></td></tr>`).join('')||'<tr><td colspan=6 class="hint">none</td></tr>';
  $('#recent').innerHTML=(d.recent||[]).map(r=>`<tr><td>${ago(r.ts)} ago</td><td class="mono">${esc(r.ip_str)}</td><td>${esc(r.country||'')}</td><td><span class="u mono" title="${esc(r.uri||'')}">${esc(r.uri||'')}</span></td><td><span class="sc ${scoreClass(r.prior|0)}">${r.prior|0}</span></td><td class="why">${esc(r.why||'')}</td><td>${r.difficulty}</td><td class="st ${r.result==='solved'?'ok':(r.result==='failed'?'error':'never')}">${esc(r.result)}</td><td>${ms(r.solve_ms)}</td><td><span class="u hint" title="${esc(r.ua||'')}">${esc(r.ua||'')}</span></td></tr>`).join('')||'<tr><td colspan=10 class="hint">nothing yet</td></tr>';
  $('#recentMeta').textContent=(d.recent||[]).length+' shown';
}
async function load(){ const r=await fetch(location.pathname+'?key='+encodeURIComponent(KEY)+'&fmt=json&days='+$('#days').value); const d=await r.json(); if(d.error){toast('load failed: '+d.error);return;} render(d); }
$('#days').addEventListener('change',load);
document.addEventListener('click',async e=>{
  const b=e.target.closest('button'); if(!b) return;
  if(b.dataset.ch){ const r=await act({action:'challenge',ip:b.dataset.ch}); toast(r.ok?b.dataset.ch+' on challenge':'failed: '+(r.err||'')); load(); }
  else if(b.dataset.lift){ const r=await act({action:'lift',ip:b.dataset.lift}); toast(r.ok?b.dataset.lift+' lifted':'failed: '+(r.err||'')); load(); }
  else if(b.id==='addBtn'){ const ip=$('#addIp').value.trim(); if(!ip) return; const r=await act({action:'challenge',ip}); toast(r.ok?ip+' on challenge':'failed: '+(r.err||'')); $('#addIp').value=''; load(); }
  else if(b.dataset.ap){ const r=await act({action:'autopilot',what:b.dataset.ap,ip:'0.0.0.0'}); toast(r.ok?'autopilot '+b.dataset.ap+(r.state&&r.state.status?' → '+r.state.status:''):'failed: '+(r.err||'')); load(); }
});
$('#modeSel').addEventListener('change',async e=>{ const m=e.target.value; const r=await act({action:'mode',mode:m,ip:'0.0.0.0'}); toast(r.ok?'challenge mode: '+m:'failed: '+(r.err||'')); load(); });
const root=document.documentElement, tk='pw-sentinel-theme';
try{ const t=localStorage.getItem(tk); if(t) root.dataset.theme=t; }catch(e){}
$('#themeBtn').onclick=()=>{ root.dataset.theme=root.dataset.theme==='light'?'dark':'light'; try{localStorage.setItem(tk,root.dataset.theme);}catch(e){} };
load();
</script>
</body>
</html>

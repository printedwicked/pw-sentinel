<?php if (!defined('SI_PAGE')) { http_response_code(404); exit; } ?>
<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>PW Sentinel — Intel</title>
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
<?php /* Shared Sentinel layout + contrast layer, after the page's own styles. */ $__sv = (int) @filemtime(__DIR__ . '/sentinel.css') + (int) @filemtime(__DIR__ . '/sentinel.js'); ?>
<link rel="stylesheet" href="/admin/security/sentinel.css?v=<?= $__sv ?>">
<script src="/admin/security/sentinel.js?v=<?= $__sv ?>" defer></script>
</head>
<body>
<header>
  <h1>PW <b>Sentinel</b> · Intel</h1>
  <span class="badge <?= htmlspecialchars($BOOT['mode']) ?>"><?= htmlspecialchars($BOOT['mode']) ?></span>
  <span class="badge" id="scoreBadge">feeds</span>
  <span class="badge" id="pubBadge">feed out</span>
  <span class="badge" id="abuseBadge">abuseipdb</span>
  <span class="grow"></span>
  <label class="ctl">window <select id="days"><option value="1">24 h</option><option value="3">3 d</option><option value="7" selected>7 d</option><option value="14">14 d</option><option value="30">30 d</option></select></label>
  <a class="back" id="dashLink" href="#">dashboard</a>
  <a class="back" id="sitesLink" href="#">sites</a>
  <a class="back" href="/projects/blocklist/feed.txt" target="_blank" rel="noopener">public tab ↗</a>
  <button class="t" id="themeBtn" title="light / dark">☾</button>
</header>
<main>
<?php if (!$BOOT['migrated']): ?>
  <div class="notice">The tables for this page are missing: load <code>hub/schema/schema.sql</code>; until then nothing is pulled and nothing is tagged.</div>
<?php endif; ?>

<div class="panel">
  <h2>Inbound lists <span class="meta" id="inMeta"></span><span class="grow"></span><button class="t sm" id="refreshAll">pull all now</button></h2>
  <div class="pad hint">Pulled by the nightly sweep (each source's own minimum interval is respected). Every request is checked against them after its response is flushed and tagged <span class="mono">feed:&lt;name&gt;</span>; the tag adds to the score. In enforce mode, lists named in <span class="mono">feed_block</span> are refused outright.</div>
  <table><thead><tr><th>list</th><th>status</th><th>entries</th><th>last pulled</th><th>weight</th><th>tagged · window</th><th>hostile</th><th>note</th><th></th></tr></thead><tbody id="feeds"></tbody></table>
</div>

<div class="panel">
  <h2>Listed addresses that showed up <span class="meta" id="seenMeta"></span></h2>
  <table><thead><tr><th>ip</th><th>cc</th><th>on</th><th>hits</th><th>peak</th><th>flags</th><th>top path</th><th>last</th><th>wall</th></tr></thead><tbody id="seen"></tbody></table>
</div>

<div class="two">
  <div class="panel">
    <h2>Outbound feed <span class="meta" id="outMeta"></span><span class="grow"></span><button class="t sm" id="rebuild">rebuild now</button></h2>
    <div class="stats" id="outStats"></div>
    <div class="pad">
      <div class="hint" style="margin-bottom:6px">signing key (Ed25519, hex) — the same key the agents trust:</div>
      <div class="key mono" id="pubkey">—</div>
      <div class="hint" style="margin-top:8px">public feed: <span class="mono">/projects/blocklist/feed.txt</span> · endpoints <span class="mono">/projects/blocklist/feed.txt</span> · <span class="mono">feed.json</span> · <span class="mono">feed.sig</span> · <span class="mono">feed.pub</span></div>
    </div>
    <table><thead><tr><th>consumer</th><th>cc</th><th>fetches</th><th>files</th><th>agent</th><th>last</th></tr></thead><tbody id="consumers"></tbody></table>
  </div>
  <div class="panel">
    <h2>AbuseIPDB <span class="meta" id="abuseMeta"></span><span class="grow"></span><button class="t sm" id="reportDue">report all due</button></h2>
    <div class="stats" id="abuseStats"></div>
    <div class="pad hint" id="abuseHint"></div>
    <table><thead><tr><th>ip</th><th>mode</th><th>reason</th><th>added</th><th>reported</th><th></th></tr></thead><tbody id="blocks"></tbody></table>
  </div>
</div>

<?php /* 2026-11-20, the owner's "payload layers 1-5" (includes/sec/payloads.php, migration 071) */ ?>
<div class="panel">
  <h2>Payload history <span class="meta" id="plMeta"></span><span class="grow"></span>
    <span class="badge" id="plBadge">layers</span>
    <button class="t sm" data-pl="on">on</button><button class="t sm" data-pl="off">off</button><button class="t sm" data-pl="config" title="forget the switch; config.php decides">config</button></h2>
  <div class="pad hint">Validated attackers (3 hostile requests in an hour, or a decoy/honey trip in a day) get responses marked with a value only they were given. Per attacker, 30 days: what was handed out, and whether it came back — where, from whom. <b>Confirmed</b> = it came back from someone else, or it was a one-response value (toggle, input-derived).
    <span style="display:inline-flex;gap:6px;align-items:center;margin-left:8px">fp <input id="plFp" class="mono" size="13" maxlength="12" placeholder="12 hex" style="background:var(--chip);color:var(--ink);border:1px solid var(--line);border-radius:6px;padding:3px 6px">
    ip <input id="plIp" class="mono" size="18" maxlength="45" style="background:var(--chip);color:var(--ink);border:1px solid var(--line);border-radius:6px;padding:3px 6px">
    <button class="t sm" id="plGo">show</button><button class="t sm" id="plAll">all</button></span></div>
  <table><thead><tr><th>attacker</th><th>when</th><th>value</th><th>kind</th><th>hits</th><th>first path</th><th>seen again</th></tr></thead><tbody id="plRows"></tbody></table>
</div>
</main>
<div class="toast" id="toast"></div>

<script>
const KEY = <?= json_encode($BOOT['key']) ?>;
const $ = s => document.querySelector(s);
const esc = s => (s==null?'':String(s)).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const scoreClass = n => n>=30?'hi':(n>0?'lo':'z');
$('#dashLink').href = 'index.php?key=' + encodeURIComponent(KEY);
$('#sitesLink').href = 'sites.php?key=' + encodeURIComponent(KEY);
const ago = s => { if(!s) return '—'; const d=Date.now()/1000-(+s); if(d<90) return Math.round(d)+' s'; if(d<5400) return Math.round(d/60)+' min'; if(d<172800) return Math.round(d/3600)+' h'; return Math.round(d/86400)+' d'; };
let toastT; function toast(m){ const t=$('#toast'); t.textContent=m; t.style.display='block'; clearTimeout(toastT); toastT=setTimeout(()=>t.style.display='none',5000); }
async function act(body){ const fd=new URLSearchParams({key:KEY,fmt:'action',...body}); const r=await fetch(location.pathname,{method:'POST',body:fd}); return r.json(); }

function render(d){
  const c = d.config||{};
  const bs=$('#scoreBadge'); bs.textContent='feeds '+(c.feeds_score?'scoring':'off'); bs.className='badge '+(c.feeds_score?'on':'off');
  const bp=$('#pubBadge'); bp.textContent='feed out '+(c.feed_public?'public':'off'); bp.className='badge '+(c.feed_public?'on':'off');
  const ba=$('#abuseBadge'); ba.textContent='abuseipdb '+(c.abuse_key?(c.abuse_report?'reporting':'read-only'):'no key'); ba.className='badge '+(c.abuse_key?'on':'off');
  if(c.feed_block&&c.feed_block.length) bs.textContent+=' · refusing '+c.feed_block.join(',');

  const tg=d.tagged||{};
  $('#feeds').innerHTML=(d.feeds||[]).map(f=>{const t=tg[f.name]||{};return `<tr><td><b>${esc(f.label)}</b><br><span class="hint mono">${esc(f.name)}</span></td>
    <td><span class="st ${esc(f.status)}">${esc(f.status)}</span></td><td>${(f.entries||0).toLocaleString()}</td><td>${f.last_ok?ago(f.last_ok)+' ago':'—'}${f.last_fetch&&f.status==='error'?'<br><span class="hint">tried '+ago(f.last_fetch)+' ago</span>':''}</td>
    <td>+${f.weight|0}</td><td>${t.hits||0} <span class="hint">· ${t.ips||0} ips</span></td><td>${t.hostile?'<span class="sc hi">'+t.hostile+'</span>':'<span class="sc z">0</span>'}</td>
    <td class="hint"><span class="u" title="${esc(f.note||'')}">${esc(f.note||f.credit||'')}</span></td>
    <td>${f.status==='off'?'':'<button class="t sm" data-refresh="'+esc(f.name)+'">pull</button>'}</td></tr>`}).join('')||'<tr><td colspan=9 class="hint">no lists configured</td></tr>';
  $('#inMeta').textContent=(d.feeds||[]).reduce((a,f)=>a+(f.entries||0),0).toLocaleString()+' entries';

  const seen=d.seen||[];
  $('#seenMeta').textContent=seen.length+' in the last '+d.days+' d';
  $('#seen').innerHTML=seen.map(s=>`<tr><td class="mono">${esc(s.ip_str)}</td><td>${esc(s.country||'')}</td>
    <td>${(s.listed_in||[]).map(x=>'<span class="chip t">'+esc(x)+'</span>').join('')||(s.feeds||[]).map(x=>'<span class="chip">'+esc(x.replace('feed:',''))+'</span>').join('')}</td>
    <td>${s.hits}</td><td><span class="sc ${scoreClass(s.max_score|0)}">${s.max_score|0}</span></td>
    <td>${(s.flags||'').split(',').filter(x=>x&&!x.startsWith('feed:')).map(x=>'<span class="chip'+(['sqli','cmdi','traversal','xss','scanner','decoy'].includes(x)?' b':'')+'">'+esc(x)+'</span>').join('')}</td>
    <td><span class="u mono" title="${esc(s.top_uri||'')}">${esc(s.top_uri||'')}</span></td><td>${ago(s.last_seen)}</td>
    <td>${s.block?'<span class="chip b">'+esc(s.block)+'</span>':'<span class="hint">—</span>'}</td></tr>`).join('')||'<tr><td colspan=9 class="hint">no listed address has visited in this window (or the lists are not pulled yet)</td></tr>';

  const o=d.outbound||{}, f=o.feed;
  $('#outStats').innerHTML=`<div class="s"><div class="n">${f?f.count:'—'}</div><div class="l">addresses published</div></div>
    <div class="s"><div class="n ${f&&f.signed?'ok':'bad'}">${f?(f.signed?'signed':'unsigned'):'off'}</div><div class="l">ed25519</div></div>
    <div class="s"><div class="n">${f?ago(f.generated):'—'}</div><div class="l">built · cache ${c.cache_s||300}s</div></div>
    <div class="s"><div class="n">${(o.consumers||[]).reduce((a,x)=>a+(x.fetches|0),0)}</div><div class="l">fetches · ${(o.consumers||[]).length} consumers</div></div>
    <div class="s"><div class="n">${o.page_views|0}</div><div class="l">page views</div></div>`;
  $('#outMeta').textContent=c.feed_public?'':'feed_public is off — endpoints answer 404';
  $('#pubkey').textContent=c.pubkey||'no hub_sign_seed — feed is served unsigned';
  $('#consumers').innerHTML=(o.consumers||[]).map(x=>`<tr><td class="mono">${esc(x.ip_str)}</td><td>${esc(x.country||'')}</td><td>${x.fetches}</td><td class="hint">${esc(x.files||'')}</td><td><span class="u hint" title="${esc(x.ua||'')}">${esc(x.ua||'')}</span></td><td>${ago(x.last)}</td></tr>`).join('')||'<tr><td colspan=6 class="hint">nobody has fetched the feed in this window</td></tr>';

  const a=d.abuse||{};
  $('#abuseStats').innerHTML=`<div class="s"><div class="n ok">${a.sent|0}</div><div class="l">reported · window</div></div><div class="s"><div class="n ${a.due?'bad':''}">${a.due|0}</div><div class="l">due (unreported blocks, 14 d)</div></div>`;
  $('#abuseHint').textContent=c.abuse_key?(c.abuse_report?'Reporting is on: the sweep reports every new fleet-wide block once; decoy trips are reported the moment they happen. Free plan: 1,000 reports a day, one per IP per 15 minutes.':'Key present, reporting off — set abuseipdb_report => true in config.php to send. Buttons below will refuse until then.'):'No abuseipdb_key in config.php. Get one at abuseipdb.com/account/api (free) to pull the blacklist and to report what Sentinel blocks.';
  $('#reportDue').disabled=!(c.abuse_key&&c.abuse_report);
  $('#blocks').innerHTML=(a.recent||[]).map(b=>`<tr><td class="mono">${esc(b.ip_str)}</td><td><span class="chip ${b.mode==='tarpit'?'t':'b'}">${esc(b.mode)}</span></td><td><span class="u hint" title="${esc(b.reason||'')}">${esc(b.reason||'')}</span></td><td>${ago(b.added)}</td><td>${b.reported_at?'<span class="chip f">'+ago(b.reported_at)+' ago</span>':'<span class="hint">—</span>'}</td>
    <td>${b.reported_at||!(c.abuse_key&&c.abuse_report)?'':'<button class="t sm" data-report="'+esc(b.ip_str)+'">report</button>'}</td></tr>`).join('')||'<tr><td colspan=6 class="hint">no active blocks</td></tr>';
}
async function load(){ const r=await fetch(location.pathname+'?key='+encodeURIComponent(KEY)+'&fmt=json&days='+$('#days').value); const d=await r.json(); if(d.error){toast('load failed: '+d.error);return;} render(d); }
$('#days').addEventListener('change',load);

/* ---- Payload history (payload layers; every string below is escaped: paths and details are attacker text) ---- */
const PLK={etag:'etag',body:'body',toggle:'toggle',harvest:'harvest','input-nonce':'input'};
let plF={fp:'',ip:''};
try{ const u=new URL(location.href); plF.fp=(u.searchParams.get('pfp')||'').toLowerCase(); plF.ip=u.searchParams.get('pip')||''; }catch(e){}
function plSeen(s){ return s.length?s.map(x=>`<div>${x.confirmed?'<span class="chip b">confirmed</span>':'<span class="chip">seen</span>'}${x.kind==='slow-trigger'?'<span class="chip w">slow trigger</span>':''} ${x.where?'<span class="chip t">'+esc(x.where)+'</span>':''}
    by <span class="mono">${esc(x.fp||x.ip||'?')}</span>${x.fp&&x.ip?' <span class="hint mono">'+esc(x.ip)+'</span>':''}${x.same_identity?' <span class="hint">(itself)</span>':''}
    <span class="hint">· ${x.hits}× · ${ago(x.last)} ago</span> <span class="u mono hint" title="${esc(x.path||'')}">${esc(x.path||'')}</span></div>`).join(''):'<span class="hint">—</span>'; }
function plRender(d){
  if(d.installed===false){ $('#plBadge').textContent='layers not installed'; $('#plBadge').className='badge off'; $('#plMeta').textContent=''; $('#plRows').innerHTML='<tr><td colspan=7 class="hint">includes/sec/payloads.php is not part of this build</td></tr>'; return; }
  const st=d.state||{}, b=$('#plBadge');
  b.textContent='layers '+(st.enabled?'on':'off')+' · '+(st.source==='setting'?'switch':'config')+(st.secret?'':' · no secret'); b.className='badge '+(st.enabled&&st.secret?'on':'off');
  $('#plFp').value=plF.fp; $('#plIp').value=plF.ip;
  if(!d.migrated){ $('#plMeta').textContent=''; $('#plRows').innerHTML='<tr><td colspan=7 class="hint">migration 071-sentinel-payloads.sql has not run yet — nothing is marked until it has</td></tr>'; return; }
  const ids=d.identities||[];
  $('#plMeta').textContent=ids.length+' attacker'+(ids.length===1?'':'s')+' · 30 d'+(plF.fp?' · fp '+plF.fp:(plF.ip?' · ip '+plF.ip:''));
  $('#plRows').innerHTML=ids.map(I=>I.nonces.map((n,i)=>`<tr>${i===0?`<td rowspan="${I.nonces.length}"><a href="#" class="mono" ${I.fp?`data-pfp="${esc(I.fp)}"`:`data-pip="${esc(I.identity)}"`}>${esc(I.identity)}</a>
      <div class="hint mono">${(I.ips||[]).map(esc).join('<br>')}</div>${I.confirmed?'<span class="chip b">'+I.confirmed+' confirmed</span>':''}${I.sightings?'<span class="chip">'+I.sightings+' sightings</span>':''}</td>`:''}
      <td class="hint">${ago(n.ts)} ago</td><td class="mono">${esc(n.nonce)}</td><td><span class="chip ${n.kind==='harvest'?'w':(n.kind==='toggle'||n.kind==='input-nonce'?'t':'')}">${esc(PLK[n.kind]||n.kind)}</span>${n.detail?'<div class="hint u" title="'+esc(n.detail)+'">'+esc(n.detail)+'</div>':''}</td>
      <td>${n.hits}</td><td><span class="u mono" title="${esc(n.path||'')}">${esc(n.path||'')}</span></td><td>${plSeen(n.seen||[])}</td></tr>`).join('')).join('')
    ||'<tr><td colspan=7 class="hint">no payloads handed out in 30 days'+(plF.fp||plF.ip?' for this attacker':'')+'</td></tr>';
}
async function plLoad(){
  const q=new URLSearchParams({key:KEY,fmt:'payloads'}); if(plF.fp) q.set('pfp',plF.fp); else if(plF.ip) q.set('pip',plF.ip);
  try{ const r=await fetch(location.pathname+'?'+q); const d=await r.json(); if(d.error){toast('payload history: '+d.error);return;} plRender(d); }catch(e){ toast('payload history failed to load'); }
}
document.addEventListener('click',e=>{ const a=e.target.closest('a[data-pfp],a[data-pip]'); if(!a) return; e.preventDefault(); plF={fp:a.dataset.pfp||'',ip:a.dataset.pip||''}; plLoad(); });
$('#plGo').onclick=()=>{ plF={fp:$('#plFp').value.trim().toLowerCase(),ip:$('#plFp').value.trim()?'':$('#plIp').value.trim()}; plLoad(); };
$('#plAll').onclick=()=>{ plF={fp:'',ip:''}; plLoad(); };
document.addEventListener('click',async e=>{ const b=e.target.closest('button[data-pl]'); if(!b) return; const r=await act({action:'payloads',value:b.dataset.pl}); toast(r.ok?'payload layers: '+b.dataset.pl+' (reaches every request within a minute)':'switch failed: '+(r.err||'')); plLoad(); });
plLoad();
document.addEventListener('click',async e=>{
  const b=e.target.closest('button'); if(!b) return;
  if(b.dataset.refresh){ b.disabled=true; b.textContent='pulling…'; const r=await act({action:'refresh',feed:b.dataset.refresh}); const x=(r.result||{})[b.dataset.refresh]||{}; toast(b.dataset.refresh+': '+(x.status||r.err||'?')+(x.entries!=null?' · '+x.entries+' entries':'')+(x.note?' · '+x.note:'')); load(); }
  else if(b.id==='refreshAll'){ b.disabled=true; b.textContent='pulling…'; const r=await act({action:'refresh',feed:'all'}); toast(Object.entries(r.result||{}).map(([k,v])=>k+' '+v.status+(v.entries!=null?' ('+v.entries+')':'')).join(' · ')||r.err||'done'); b.disabled=false; b.textContent='pull all now'; load(); }
  else if(b.id==='rebuild'){ const r=await act({action:'rebuild'}); toast(r.ok?'rebuilt · '+r.count+' addresses':'rebuild failed'); load(); }
  else if(b.dataset.report){ b.disabled=true; const r=await act({action:'report',ip:b.dataset.report}); toast((r.ok?'reported ':'not reported: ')+(r.msg||r.err||'')); load(); }
  else if(b.id==='reportDue'){ b.disabled=true; b.textContent='reporting…'; const r=await act({action:'report_due'}); toast('sent '+(r.sent|0)+', failed '+(r.failed|0)+(r.msg?' · '+r.msg:'')); b.textContent='report all due'; load(); }
});
const root=document.documentElement, tk='pw-sentinel-theme';
try{ const t=localStorage.getItem(tk); if(t) root.dataset.theme=t; }catch(e){}
$('#themeBtn').onclick=()=>{ root.dataset.theme=root.dataset.theme==='light'?'dark':'light'; try{localStorage.setItem(tk,root.dataset.theme);}catch(e){} };
load();
</script>
</body>
</html>

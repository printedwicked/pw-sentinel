<?php if (!defined('SH_PAGE')) { http_response_code(404); exit; } ?>
<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>PW Sentinel — Sites</title>
<style>
  :root{
    --bg:#04070d; --panel:#0a131c; --panel2:#0d1a26; --line:#123a4e;
    --ink:#d6f6ff; --dim:#5f8698; --accent:#00e5ff; --ok:#1affc6;
    --warn:#ffcc33; --bad:#ff7a2c; --chip:#0a1b27; --glow:0,229,255;
  }
  :root[data-theme="light"]{
    --bg:#eef4f7; --panel:#ffffff; --panel2:#e7f2f6; --line:#bfe3ee;
    --ink:#06303a; --dim:#4a7585; --accent:#0091b0; --ok:#009a76;
    --warn:#b5851c; --bad:#d1521a; --chip:#e2f2f6; --glow:0,145,176;
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;-webkit-font-smoothing:antialiased}
  body::before{content:"";position:fixed;inset:0;z-index:0;pointer-events:none;
    background:linear-gradient(rgba(var(--glow),.055) 1px,transparent 1px) 0 0/46px 46px,
      linear-gradient(90deg,rgba(var(--glow),.055) 1px,transparent 1px) 0 0/46px 46px,
      radial-gradient(ellipse at 50% -8%, rgba(var(--glow),.14), transparent 62%);
    -webkit-mask-image:linear-gradient(#000,transparent 86%);mask-image:linear-gradient(#000,transparent 86%)}
  header,main{position:relative;z-index:1}
  header{display:flex;align-items:center;gap:12px;flex-wrap:wrap;padding:12px 20px;border-bottom:1px solid var(--line);position:sticky;top:0;z-index:9;
    background:color-mix(in srgb,var(--bg) 85%,transparent);backdrop-filter:blur(9px);box-shadow:0 1px 0 rgba(var(--glow),.3)}
  header h1{font-size:16px;margin:0;letter-spacing:2.5px;white-space:nowrap;text-transform:uppercase;font-weight:700;text-shadow:0 0 12px rgba(var(--glow),.45)}
  header h1 b{color:var(--accent)}
  .badge{font-size:11px;padding:3px 10px;border-radius:4px;border:1px solid var(--line);text-transform:uppercase;letter-spacing:.9px;white-space:nowrap}
  .badge.observe{color:var(--warn);border-color:var(--warn)} .badge.enforce{color:var(--ok);border-color:var(--ok)}
  .badge.off{color:var(--bad);border-color:var(--bad)} .badge.on{color:var(--ok);border-color:var(--ok)}
  .grow{flex:1 1 auto}
  a.back{color:var(--dim);text-decoration:none;font-size:12px;border:1px solid var(--line);border-radius:6px;padding:5px 11px;white-space:nowrap}
  a.back:hover{color:var(--accent);border-color:var(--accent)}
  .ctl{display:flex;align-items:center;gap:6px;font-size:12px;color:var(--dim);text-transform:uppercase;letter-spacing:.5px}
  select,input[type=text],textarea,button.t,a.t{background:var(--chip);color:var(--ink);border:1px solid var(--line);border-radius:6px;padding:5px 9px;font-size:13px;font-family:inherit}
  button.t,a.t{cursor:pointer;transition:.2s;text-decoration:none;display:inline-block} button.t:hover,a.t:hover{border-color:var(--accent);color:var(--accent)}
  button.t.bad{color:var(--bad);border-color:color-mix(in srgb,var(--bad) 45%,var(--line))} button.t.bad:hover{border-color:var(--bad)}
  button.t.ok{color:var(--ok)} button.t.sm{padding:2px 7px;font-size:11px}
  main{padding:16px 20px 60px;max-width:1500px;margin:0 auto}
  .panel{background:var(--panel);border:1px solid var(--line);border-radius:8px;margin-bottom:16px;overflow:hidden}
  .panel h2{font-size:12px;text-transform:uppercase;letter-spacing:1px;color:var(--accent);margin:0;padding:12px 16px;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:10px}
  .panel h2 .meta{text-transform:none;letter-spacing:0;color:var(--dim);font-weight:400}
  .pad{padding:14px 16px}
  .hint{color:var(--dim);font-size:12px} .mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
  .notice{border:1px solid var(--warn);background:color-mix(in srgb,var(--warn) 8%,transparent);border-radius:8px;padding:12px 16px;margin-bottom:16px;font-size:13px}
  .notice code{background:var(--chip);padding:1px 5px;border-radius:4px}
  pre.code{background:var(--chip);border:1px solid var(--line);border-radius:8px;padding:12px;font-size:12px;overflow:auto;margin:8px 0;white-space:pre}
  .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(330px,1fr));gap:12px;padding:14px 16px}
  .card{background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:12px 14px;cursor:pointer;position:relative;transition:.15s}
  .card:hover{border-color:color-mix(in srgb,var(--accent) 55%,var(--line))}
  .card.sel{border-color:var(--accent);box-shadow:0 0 16px -6px var(--accent)}
  .card.paused{opacity:.7} .card.revoked{opacity:.45}
  .card .top{display:flex;align-items:center;gap:8px;margin-bottom:4px}
  .card .name{font-weight:600;font-size:14px} .card .slug{color:var(--dim);font-size:12px}
  .card .dot{width:9px;height:9px;border-radius:50%;background:var(--dim);flex:none}
  .card .dot.live{background:var(--ok);box-shadow:0 0 8px var(--ok)} .card .dot.stale{background:var(--warn)} .card .dot.dead{background:var(--bad)}
  .card .nums{display:flex;gap:14px;margin:8px 0 6px}
  .card .n{font-size:20px;font-weight:700;line-height:1} .card .n.bad{color:var(--bad)} .card .l{font-size:10px;color:var(--dim);text-transform:uppercase;letter-spacing:.6px}
  .card .sub{font-size:11px;color:var(--dim);display:flex;gap:10px;flex-wrap:wrap}
  .card .acts{display:flex;gap:6px;margin-top:8px;flex-wrap:wrap}
  .stats{display:flex;gap:18px;flex-wrap:wrap;padding:12px 16px;border-bottom:1px solid var(--line)}
  .stats .s .n{font-size:22px;font-weight:700;line-height:1} .stats .s .n.bad{color:var(--bad)} .stats .s .l{font-size:10px;color:var(--dim);text-transform:uppercase;letter-spacing:.6px;margin-top:3px}
  table{border-collapse:collapse;width:100%;font-size:12px}
  th{font-size:10px;text-transform:uppercase;letter-spacing:.6px;color:var(--dim);text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);font-weight:500}
  td{padding:7px 10px;border-bottom:1px solid color-mix(in srgb,var(--line) 55%,transparent);vertical-align:top}
  tr:hover td{background:color-mix(in srgb,var(--accent) 4%,transparent)}
  .sc{display:inline-block;min-width:24px;text-align:center;border-radius:6px;padding:1px 6px;font-weight:700;font-size:11px}
  .sc.z{color:var(--dim)} .sc.lo{color:var(--warn);background:color-mix(in srgb,var(--warn) 16%,transparent)} .sc.hi{color:var(--bad);background:color-mix(in srgb,var(--bad) 18%,transparent)}
  .chip{display:inline-block;font-size:10px;padding:1px 6px;border-radius:4px;border:1px solid var(--line);color:var(--dim);margin:1px 2px 1px 0;text-transform:uppercase;letter-spacing:.4px}
  .chip.b{color:var(--bad);border-color:var(--bad)} .chip.t{color:var(--accent);border-color:var(--accent)} .chip.f{color:var(--ok);border-color:var(--ok)}
  .bars{display:flex;align-items:flex-end;gap:2px;height:60px;padding:10px 16px}
  .bars .b{flex:1;min-width:3px;background:var(--accent);opacity:.55;border-radius:2px 2px 0 0;position:relative}
  .bars .b i{position:absolute;left:0;right:0;bottom:0;background:var(--bad);border-radius:2px 2px 0 0}
  .u{max-width:420px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;display:block}
  .two{display:grid;grid-template-columns:1fr 1fr;gap:16px} @media(max-width:1000px){.two{grid-template-columns:1fr}}
  form.add{display:grid;grid-template-columns:1fr 1fr;gap:10px;padding:14px 16px} form.add label{display:flex;flex-direction:column;gap:4px;font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:.5px}
  form.add label.row{flex-direction:row;align-items:center;gap:8px;text-transform:none;font-size:13px;color:var(--ink)} form.add .full{grid-column:1/-1}
  .modal{position:fixed;inset:0;background:rgba(0,0,0,.6);display:none;align-items:center;justify-content:center;z-index:50} .modal.on{display:flex}
  .modal .box{background:var(--panel);border:1px solid var(--accent);border-radius:12px;max-width:760px;width:95%;max-height:90vh;overflow:auto;padding:18px 20px;box-shadow:0 0 40px -10px var(--accent)}
  .modal h3{margin:0 0 8px;font-size:14px;letter-spacing:1px;text-transform:uppercase;color:var(--accent)}
  .key{font-size:15px;padding:10px 12px;background:var(--chip);border:1px dashed var(--ok);border-radius:8px;word-break:break-all;color:var(--ok)}
  .toast{position:fixed;bottom:18px;right:18px;background:var(--panel);border:1px solid var(--accent);border-radius:8px;padding:9px 14px;font-size:13px;z-index:60;display:none}
  .st4{color:var(--warn)} .st5{color:var(--bad)} .st2{color:var(--ok)}
</style>
<?php /* Shared Sentinel layout + contrast layer, after the page's own styles. */ $__sv = (int) @filemtime(__DIR__ . '/sentinel.css') + (int) @filemtime(__DIR__ . '/sentinel.js'); ?>
<link rel="stylesheet" href="/admin/security/sentinel.css?v=<?= $__sv ?>">
<script src="/admin/security/sentinel.js?v=<?= $__sv ?>" defer></script>
</head>
<body>
<header>
  <h1>PW <b>Sentinel</b> · Sites</h1>
  <span class="badge <?= htmlspecialchars($BOOT['mode']) ?>" title="this hub's own mode"><?= htmlspecialchars($BOOT['mode']) ?></span>
  <span class="badge <?= $BOOT['enabled'] ? 'on' : 'off' ?>" id="hubBadge">hub <?= $BOOT['enabled'] ? 'on' : 'off' ?></span>
  <span class="grow"></span>
  <label class="ctl">window <select id="days"><option value="1">24 h</option><option value="3">3 d</option><option value="7" selected>7 d</option><option value="14">14 d</option><option value="30">30 d</option></select></label>
  <label class="ctl">hostile ≥ <select id="thr"><?php /* preselect the configured hostile line */ $hm = sec_hostile_min(); $thrOpts = [10, 20, 30, 50, 70]; if (!in_array($hm, $thrOpts, true)) { $thrOpts[] = $hm; sort($thrOpts); } foreach ($thrOpts as $v): ?><option<?= $v === $hm ? ' selected' : '' ?>><?= $v ?></option><?php endforeach; ?></select></label>
  <a class="back" id="dashLink" href="#">dashboard</a>
  <a class="back" id="viewsLink" href="#">views</a>
  <button class="t" id="themeBtn" title="light / dark">☾</button>
</header>
<main>
<?php if (!$BOOT['migrated']): ?>
  <div class="notice">The tables for this page are missing: load <code>hub/schema/schema.sql</code>; nothing on this page works until then.</div>
<?php elseif (!$BOOT['enabled']): ?>
  <div class="notice">
    <b>The hub is off.</b> In <code>includes/sec/config.php</code> set <code>'multisite' =&gt; true</code> and
    <code>'hub_sign_seed' =&gt; '&lt;64 hex&gt;'</code>. Need a seed? Here is a fresh one, made in your browser just now (keep it; the matching public key goes to every agent):
    <pre class="code mono" id="seedGen"></pre>
    Until both are set, <code>hub/ingest.php</code> and <code>hub/policy.php</code> answer 404 and no agent can talk to this server.
    <?php if (!$BOOT['sodium']): ?><br><b>Note:</b> PHP's sodium extension is not loaded here, so policies would be HMAC-signed only (the agent falls back to it automatically). Ed25519 needs <code>sodium</code>.<?php endif; ?>
  </div>
<?php endif; ?>

<div class="panel" id="fleetPanel">
  <h2>Fleet <span class="meta" id="fleetMeta"></span><span class="grow"></span><button class="t sm ok" id="enfAllBtn" title="turn the hub enforce switch on for every site (agents must also be in enforce mode to actually refuse)">all → enforce</button><button class="t sm" id="obsAllBtn" title="turn the hub enforce switch off for every site">all → observe</button><button class="t sm" id="fleetEnrolBtn" title="one command any new box can run to enrol itself">self-enrol</button><button class="t sm" id="addBtn">+ add a site</button></h2>
  <form class="add" id="addForm" style="display:none" autocomplete="off">
    <label>name <input type="text" name="name" placeholder="Example Agency — www" required></label>
    <label>slug <input type="text" name="slug" placeholder="auto from name"></label>
    <label class="full">hosts (informational) <input type="text" name="hosts" placeholder="www.example.gov, example.gov"></label>
    <label class="row"><input type="checkbox" name="inherit_fleet" checked> receive fleet-wide blocks decided on other sites</label>
    <label class="row"><input type="checkbox" name="store_qs"> store query strings (they are scored either way; off = scored then discarded)</label>
    <label class="row"><input type="checkbox" name="kind" value="honeypot"> <b>honeypot</b> — this domain serves nothing real (hub/honeypot/): every visitor is blocked fleet-wide, reported, and the shape of what they tried is kept on the Honey page</label>
    <label class="full">notes <input type="text" name="notes" placeholder="who runs it, where the agent is installed, change ticket"></label>
    <div class="full" style="display:flex;gap:8px"><button class="t ok" type="submit">create site + key</button><button class="t" type="button" id="addCancel">cancel</button></div>
  </form>
  <div class="grid" id="fleet"><div class="hint">loading…</div></div>
</div>

<div id="siteWrap" style="display:none">
  <div class="panel">
    <h2><span id="siteTitle">site</span><span class="meta" id="siteMeta"></span><span class="grow"></span>
      <button class="t sm" id="enfBtn">enforce</button>
      <button class="t sm" id="setupBtn">install command</button>
      <button class="t sm" id="connBtn" title="one PHP file: key + agent baked in">connector</button>
      <button class="t sm" id="keyBtn">rotate key</button>
      <button class="t sm" id="pauseBtn">pause</button>
      <button class="t sm bad" id="revokeBtn">revoke</button>
    </h2>
    <div class="stats" id="siteStats"></div>
    <div class="bars" id="siteBars"></div>
    <div class="pad hint" id="siteFlags"></div>
  </div>
  <div class="two">
    <div class="panel">
      <h2>Hostile IPs <span class="meta" id="hostMeta"></span></h2>
      <div style="overflow:auto"><table id="hostTbl"><thead><tr><th>ip</th><th>score</th><th>hits</th><th>flags</th><th>top path</th><th>last</th><th>status</th><th></th></tr></thead><tbody></tbody></table></div>
    </div>
    <div class="panel">
      <h2>Policy this site receives <span class="meta" id="polMeta"></span></h2>
      <div style="overflow:auto;max-height:420px"><table id="polTbl"><thead><tr><th>ip</th><th>mode</th><th>until</th><th>why</th><th></th></tr></thead><tbody></tbody></table></div>
    </div>
  </div>
  <div class="panel">
    <h2>Recent requests <span class="meta">last 60 the agent shipped</span></h2>
    <div style="overflow:auto"><table id="tailTbl"><thead><tr><th>when</th><th>ip</th><th>method</th><th>path</th><th>status</th><th>ms</th><th>score</th><th>flags</th></tr></thead><tbody></tbody></table></div>
  </div>
  <div class="panel">
    <h2>History</h2>
    <div style="overflow:auto"><table id="auditTbl"><thead><tr><th>when</th><th>who</th><th>action</th><th>detail</th></tr></thead><tbody></tbody></table></div>
  </div>
</div>

<div class="panel" id="auditPanel"><h2>Hub history</h2><div style="overflow:auto"><table id="fleetAudit"><thead><tr><th>when</th><th>site</th><th>who</th><th>action</th><th>detail</th></tr></thead><tbody></tbody></table></div></div>
</main>

<div class="modal" id="keyModal"><div class="box">
  <h3>Install the agent</h3>
  <div class="hint" style="margin-bottom:8px">Run this on the other server as the user that owns the site, from anywhere, with the site's document root as the argument. It fetches the agent from this hub, writes the config, adds the <span class="mono">auto_prepend_file</span> line and checks in. The command is single-use and expires in <span id="instHours">24</span> h; the site's key travels inside it and is never shown.</div>
  <div class="key mono" id="instCmd"></div>
  <div class="hint" style="margin:8px 0">Not a PHP site? Add <span class="mono">--log=/var/log/nginx/access.log</span> (or the IIS W3C log) and it installs the log shipper instead. Install dir: <span class="mono">--dir=/opt/sentinel-agent</span> (default <span class="mono">~/sentinel-agent/&lt;slug&gt;</span>).</div>
  <div style="display:flex;gap:8px;margin:10px 0;flex-wrap:wrap"><button class="t ok" id="instCopy">copy install command</button><a class="t" id="connDl" href="#" download>download connector instead</a><button class="t" id="keyToggle">install by hand instead</button><span class="grow"></span><button class="t" id="keyClose">done</button></div>
  <div class="hint" style="margin:0 0 8px">Connector: a single PHP file with this site's key, the hub's public key, the agent and the shipper inside. Copy it to the box and run <span class="mono">php sentinel-connect-&lt;slug&gt;.php /path/to/docroot</span> (or <span class="mono">--log=…</span>) — no curl, no bash, works on Windows/IIS. <b>Downloading mints a new key</b> (the install command above then stops working); the file is the key — it offers to delete itself after the install.</div>
  <div id="keyManual" style="display:none">
    <div class="hint" style="margin:6px 0">By hand: this key is shown once (if the install command above is used later, it replaces this key). Paste it into <span class="mono">sentinel-agent.config.php</span>; the agent files are <span class="mono">includes/sec/agent/</span> in the repo.</div>
    <div class="key mono" id="keyText"></div>
    <div style="display:flex;gap:8px;margin:10px 0"><button class="t" id="keyCopy">copy key</button><button class="t" id="snipCopy">copy config</button></div>
    <pre class="code mono" id="keySnippet"></pre>
  </div>
</div></div>
<div class="modal" id="fleetModal"><div class="box">
  <h3>Self-enrol: one command, any new box</h3>
  <div class="hint">A <b>fleet secret</b> lets a server create its own site here and install in one go — nothing to click on the hub per site. It can do only that: it reads nothing, blocks nothing, cannot touch an existing site, and new enrolments are capped at 20 an hour. Rotate or revoke it when the onboarding round is over.</div>
  <div class="hint" id="fleetState" style="margin:8px 0"></div>
  <div style="display:flex;gap:8px;margin:10px 0;align-items:center;flex-wrap:wrap">
    <label class="hint">valid for <select id="fleetHours"><option value="24">24 h</option><option value="168" selected>7 days</option><option value="720">30 days</option><option value="0">no expiry</option></select></label>
    <button class="t ok" id="fleetMint">generate secret</button><button class="t bad" id="fleetRevoke">revoke</button><span class="grow"></span><button class="t" id="fleetClose">close</button>
  </div>
  <div id="fleetOut" style="display:none">
    <div class="hint">Shown once. On the new server, as the user that owns the site (set <span class="mono">name=</span>; add <span class="mono">&amp;host=www.example.com</span> if you like):</div>
    <div class="key mono" id="fleetCmd"></div>
    <div style="display:flex;gap:8px;margin:8px 0"><button class="t ok" id="fleetCopy">copy command</button><button class="t" id="fleetCopy2">copy connector-download variant</button></div>
    <div class="hint">Connector variant: downloads the one-file PHP connector for the new site instead of running the bash installer — then <span class="mono">php sentinel-connect.php /path/to/docroot</span>. Use it on Windows/IIS, or when you want to look before you run.</div>
    <div class="key mono" id="fleetCmd2" style="margin-top:6px"></div>
  </div>
</div></div>
<div class="modal" id="setupModal"><div class="box">
  <h3>Reinstall / move the agent</h3>
  <div class="hint">A new install command for this site. <b>Running it mints a new key</b>, so an agent already installed on this site stops reporting until it is reinstalled with this command — fine for a move or a fresh box, not for "just checking".</div>
  <div style="display:flex;gap:8px;margin:12px 0"><button class="t ok" id="setupMint">generate install command</button><span class="grow"></span><button class="t" id="setupClose">close</button></div>
</div></div>
<div class="toast" id="toast"></div>

<script>
const BOOT = <?= json_encode($BOOT, JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP) ?>;
const KEY = BOOT.key, TTL = BOOT.ttl|0;
const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let FLEET = null, SITE = null, SEL = 0, timer = null, DBOFF = 0, KEYSITE = 0;   // DBOFF: seconds the DB clock is ahead of UTC; KEYSITE: site the install dialog is about

$('#dashLink').href = './?key=' + encodeURIComponent(KEY);
$('#viewsLink').href = 'views.php?key=' + encodeURIComponent(KEY);
(function theme(){ const k='pw-sentinel-theme'; const t=localStorage.getItem(k); if(t) document.documentElement.dataset.theme=t;
  $('#themeBtn').onclick=()=>{const n=document.documentElement.dataset.theme==='light'?'dark':'light';document.documentElement.dataset.theme=n;localStorage.setItem(k,n);}; })();
if ($('#seedGen')) { const a=new Uint8Array(32); crypto.getRandomValues(a); $('#seedGen').textContent="'hub_sign_seed' => '"+[...a].map(b=>b.toString(16).padStart(2,'0')).join('')+"',"; }

function toast(m, bad){ const t=$('#toast'); t.textContent=m; t.style.borderColor=bad?'var(--bad)':'var(--accent)'; t.style.display='block'; clearTimeout(t._h); t._h=setTimeout(()=>t.style.display='none',3200); }
async function api(view, extra){ const u=new URL(location.href); u.search=''; u.searchParams.set('key',KEY); u.searchParams.set('fmt','json'); u.searchParams.set('view',view); u.searchParams.set('days',$('#days').value); u.searchParams.set('thr',$('#thr').value); for(const k in (extra||{})) u.searchParams.set(k,extra[k]);
  const r=await fetch(u,{headers:{'Accept':'application/json'}}); const j=await r.json(); if(!j.ok) throw new Error(j.err||'failed'); if(typeof j.db_off==='number') DBOFF=j.db_off; return j; }
async function act(o){ const b=new FormData(); b.set('key',KEY); b.set('fmt','action'); for(const k in o) b.set(k,o[k]); const r=await fetch(location.pathname,{method:'POST',body:b}); const j=await r.json(); if(!j.ok){ toast(j.err||'failed',true); throw new Error(j.err); } return j; }
const dbDate = ts => new Date(new Date(ts.replace(' ','T')+'Z').getTime()-DBOFF*1000);
const ago = ts => { if(!ts) return 'never'; const s=(Date.now()-dbDate(ts))/1000; if(s<60) return Math.round(s)+'s ago'; if(s<3600) return Math.round(s/60)+'m ago'; if(s<86400) return Math.round(s/3600)+'h ago'; return Math.round(s/86400)+'d ago'; };
const when = ts => ts ? dbDate(ts).toLocaleString(undefined,{timeZone:BOOT.tz,month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'}) : '';
const sc = n => `<span class="sc ${n>=40?'hi':n>0?'lo':'z'}">${n}</span>`;
const chips = f => (f||'').split(',').filter(Boolean).map(x=>`<span class="chip ${x==='blocked'||x==='decoy'?'b':''}">${esc(x)}</span>`).join('');
// Gate sites: no agent check-in, so the last request the gate tagged is the heartbeat.
const liveness = s => { if(s.status!=='active') return 'dead'; const seen=s.gate?((s.stats||{}).last_event||''):s.last_seen; if(!seen) return ''; const m=(Date.now()-dbDate(seen))/60000; return m<5?'live':m<60?'stale':'dead'; };
const GATE_ENF_TITLE = "site enforce switch on the shared gate. off = monitor: an IP blocked for THIS site only is let through and flagged site_would_block. Fleet-wide blocks, the challenge and retaliation apply either way.";

function snippet(site, key, hubUrl, pubkey){
  return '<' + '?php' + `
// sentinel-agent.config.php — ${site.name} (${site.slug})
return [
    'hub_url'     => '${hubUrl}',
    'site_key'    => '${key || 'pws_'+site.id+'_… (the key shown when this site was created or last rotated)'}',
    'hub_pubkey'  => '${pubkey || ''}',   // Ed25519; '' = HMAC only
    'mode'        => 'observe',          // 'enforce' only after the hub's enforce switch is on too
    'trusted_ips' => [],                 // never blocked by this agent, e.g. your office egress
    'skip_prefix' => [],                 // paths never reported, e.g. ['/health']
    'strip_query' => false,              // true = query strings never leave this server (weaker SQLi/XSS tagging)
    'anon_ip'     => false,              // true = IPs leave as a salted hash (observe-only: hashed IPs cannot be blocked)
    'spool_dir'   => '',                 // writable dir for the spool + policy cache; '' = system temp
];
`;
}

/* ---------------- fleet ---------------- */
async function loadFleet(){
  try{ FLEET=await api('fleet'); }catch(e){ $('#fleet').innerHTML='<div class="hint">'+esc(e.message)+'</div>'; return; }
  const sites=FLEET.sites.filter(s=>s.id!==1);
  const hub=FLEET.sites.find(s=>s.id===1);
  const devices=FLEET.devices||[];
  const agoE=t=>{ if(!t) return 'never'; const s=Date.now()/1000-t; return s<60?Math.round(s)+'s ago':s<3600?Math.round(s/60)+'m ago':s<86400?Math.round(s/3600)+'h ago':Math.round(s/86400)+'d ago'; };
  $('#fleetMeta').textContent=`${sites.length} site${sites.length===1?'':'s'}${devices.length?` · ${devices.length} device${devices.length===1?'':'s'}`:''} · blocklist ${FLEET.blocklist.n} (${FLEET.blocklist.fleet} fleet-wide, ${FLEET.blocklist.scoped} site-scoped)`;
  const hubHtml=hub?`
    <div class="card ${hub.status}" data-hub="1" title="the site this hub runs on — this hub">
      <div class="top"><span class="dot ${liveness(hub)}"></span><span class="name">${esc(hub.name)}</span><span class="chip" style="color:var(--accent);border-color:var(--accent)">this hub</span><span class="grow"></span>
        <span class="t sm ${hub.enforce?'ok':''}" title="hub enforce state — managed on the Gate / main dashboard, not here">${hub.enforce?'enforce':'observe'}</span></div>
      <div class="sub"><span>the hub's own traffic lives on the</span><span><a class="u" data-dash="1" style="cursor:pointer">main dashboard ↗</a></span><span class="mono">${esc(hub.key_prefix||'hub')}</span></div>
    </div>`:'';
  const siteHtml=sites.map(s=>{ const l=liveness(s), st=s.stats||{}; return `
    <div class="card ${s.status} ${SEL===s.id?'sel':''}" data-id="${s.id}">
      <div class="top"><span class="dot ${l}" title="${l||'no check-in yet'}"></span><span class="name">${esc(s.name)}</span><span class="slug">${esc(s.slug)}</span>${s.kind==='honeypot'?'<span class="chip" style="color:var(--warn);border-color:var(--warn)">honeypot</span>':'<span class="chip">site</span>'}<span class="grow"></span>
        <button class="t sm enf ${s.enforce?'ok':''}" data-enf="${s.id}" data-on="${s.enforce?0:1}" title="${s.gate?GATE_ENF_TITLE:`hub enforce switch — the agent must ALSO be in enforce mode to actually refuse (it reports '${esc(s.agent_mode||'—')}' now)`}">${s.enforce?'enforce':(s.gate?'monitor':'observe')}</button></div>
      <div class="nums"><div><div class="n">${st.hits||0}</div><div class="l">requests</div></div><div><div class="n ${st.hostile?'bad':''}">${st.hostile||0}</div><div class="l">hostile</div></div><div><div class="n ${st.hostile_ips?'bad':''}">${st.hostile_ips||0}</div><div class="l">hostile ips</div></div><div><div class="n">${s.policy_count||0}</div><div class="l">policy</div></div></div>
      <div class="sub">${s.gate?`<span>fed by this server's gate (no agent)</span><span>last request ${ago(st.last_event)}</span>`:`<span>agent ${esc(s.agent_ver||'—')} · ${esc(s.agent_mode||'—')}</span><span>seen ${ago(s.last_seen)}</span><span class="mono">${esc(s.key_prefix||'no key')}</span>`}${s.status!=='active'?'<span>'+esc(s.status)+'</span>':''}${!s.gate&&s.install_pending?'<span class="chip t">install command pending</span>':''}</div>
      ${s.install_note?'<div class="sub" style="margin-top:4px"><span title="what the installer reported">'+esc(s.install_note)+'</span></div>':''}
    </div>`; }).join('');
  const devHtml=devices.map(d=>{ const sec=d.last_seen_ts?Date.now()/1000-d.last_seen_ts:null, live=sec===null?'':sec<300?'live':sec<3600?'stale':'dead'; return `
    <div class="card ${d.status||'active'}" data-dev="${d.id}" title="device — open Devices for the full view">
      <div class="top"><span class="dot ${d.status!=='active'?'dead':live}" title="${live||'no check-in yet'}"></span><span class="name">${esc(d.name||('device '+d.id))}</span>${d.model?`<span class="slug">${esc(d.model)}</span>`:''}<span class="chip" style="color:var(--accent);border-color:var(--accent)">device</span><span class="grow"></span>
        <span class="t sm ${d.guard_on?'ok':''}" title="on-device guard">${d.guard_on?'guard on':'guard off'}</span></div>
      <div class="sub"><span>${({windows:'PC running the Sentinel agent',linux:'Linux box running the Sentinel agent',macos:'Mac running the Sentinel agent',ios:'iPhone on the VPN'})[d.platform]||'phone running the Sentinel app'}</span><span>seen ${agoE(d.last_seen_ts)}</span>${d.status&&d.status!=='active'?'<span>'+esc(d.status)+'</span>':''}</div>
    </div>`; }).join('');
  const body=hubHtml+siteHtml+devHtml;
  $('#fleet').innerHTML=body||'<div class="hint">No sites or devices yet. Add a site, hand its key to the agent on that server, and it shows up here on the first check-in.</div>';
  document.querySelectorAll('#fleet .card[data-id]').forEach(c=>c.onclick=()=>openSite(+c.dataset.id));
  const _hubCard=document.querySelector('#fleet .card[data-hub]'); if(_hubCard) _hubCard.onclick=()=>{ location.href='index.php?key='+encodeURIComponent(KEY); };
  document.querySelectorAll('#fleet [data-dash]').forEach(a=>a.onclick=e=>{ e.stopPropagation(); location.href='index.php?key='+encodeURIComponent(KEY); });
  document.querySelectorAll('#fleet .card[data-dev]').forEach(c=>c.onclick=()=>{ location.href='devices.php?key='+encodeURIComponent(KEY); });
  document.querySelectorAll('#fleet [data-enf]').forEach(b=>b.onclick=async e=>{ e.stopPropagation();
    const id=+b.dataset.enf, on=+b.dataset.on, s=sites.find(x=>x.id===id)||{};
    if(on && !confirm(s.gate?`Turn ENFORCE on for ${s.name||('site '+id)}?\n\nIPs blocked for this site only start being refused on its domains at the shared gate (within a minute). Fleet-wide rules already apply and are not changed.`:`Turn hub ENFORCE on for ${s.name||('site '+id)}?\n\nHUB side only — the agent must ALSO be set to enforce in its own config (it reports '${s.agent_mode||'—'}' now) before it refuses anything. Observe on the agent still wins.`)) return;
    await act({action:'enforce',id,on}); toast(on?'enforce ON (hub side)':'enforce off'); loadFleet(); });
  $('#fleetAudit tbody').innerHTML=(FLEET.audit||[]).map(a=>`<tr><td>${when(a.ts)}</td><td>${esc(a.slug||a.site_id)}</td><td>${esc(a.actor)}</td><td>${esc(a.action)}</td><td class="hint">${esc(a.detail||'')}</td></tr>`).join('')||'<tr><td colspan="5" class="hint">nothing yet</td></tr>';
}

/* ---------------- site ---------------- */
async function openSite(id){ SEL=id; $('#siteWrap').style.display='block'; await loadSite(); document.querySelectorAll('#fleet .card').forEach(c=>c.classList.toggle('sel',+c.dataset.id===id)); $('#siteWrap').scrollIntoView({behavior:'smooth',block:'start'}); }
async function loadSite(){
  if(!SEL) return;
  try{ SITE=await api('site',{id:SEL}); }catch(e){ toast(e.message,true); return; }
  const s=SITE.site, st=SITE.stats;
  // Gate sites: no agent, so no install / connector / key; meta says where the data comes from.
  $('#siteTitle').textContent=s.name; $('#siteMeta').textContent=s.gate?`${s.slug} · ${s.hosts||''} · fed by this server's gate (no agent) · last request ${st.last_event?ago(st.last_event):'—'} · ${s.status}`:`${s.slug} · ${s.hosts||''} · agent ${s.agent_ver||'—'} (${s.agent_mode||'—'}, php ${s.agent_php||'—'}) from ${s.last_ip||'—'} · seen ${ago(s.last_seen)} · ${s.status}`;
  ['#setupBtn','#connBtn','#keyBtn'].forEach(b=>$(b).style.display=s.gate?'none':'');
  $('#enfBtn').textContent=s.enforce?'enforce: ON':(s.gate?'monitor (enforce: off)':'enforce: off'); $('#enfBtn').className='t sm '+(s.enforce?'ok':''); $('#enfBtn').title=s.gate?GATE_ENF_TITLE:'';
  $('#pauseBtn').textContent=s.status==='paused'?'resume':'pause';
  $('#siteStats').innerHTML=[['requests',st.hits],['unique ips',st.ips],['hostile',st.hostile,1],['hostile ips',st.hostile_ips,1],['4xx/5xx',st.errs],[s.gate?'refused at the gate':'refused by agent',st.refused],['last event',st.last_event?ago(st.last_event):'—']]
    .map(([l,n,b])=>`<div class="s"><div class="n ${b&&n?'bad':''}">${n}</div><div class="l">${l}</div></div>`).join('')
    +`<div class="s"><div class="n">${SITE.policy.count}</div><div class="l">policy rows · rev ${esc(SITE.policy.rev)}${s.gate?' (applied at the gate)':s.policy_rev===SITE.policy.rev?' ✓':' (agent has '+esc(s.policy_rev||'none')+')'}</div></div>`;
  const mx=Math.max(1,...SITE.hours.map(h=>+h.n));
  $('#siteBars').innerHTML=SITE.hours.map(h=>`<div class="b" style="height:${Math.max(2,100*h.n/mx)}%" title="${esc(h.h)} UTC · ${h.n} req · ${h.bad} hostile"><i style="height:${100*h.bad/Math.max(1,h.n)}%"></i></div>`).join('')||'<span class="hint">no traffic in the window</span>';
  $('#siteFlags').innerHTML=Object.keys(SITE.flags).length?'flags in window: '+Object.entries(SITE.flags).map(([f,n])=>`<span class="chip ${f==='blocked'||f==='decoy'?'b':''}">${esc(f)} ${n}</span>`).join(''):'no signatures tagged in the window';
  $('#hostMeta').textContent=`${SITE.hostile.length} · score ≥ ${SITE.thr} · ${SITE.days} d`;
  $('#hostTbl tbody').innerHTML=SITE.hostile.map(h=>{ const blk=h.block_mode?`<span class="chip ${h.block_mode==='tarpit'?'t':'b'}">${h.block_mode} · ${h.block_scope}</span>`:''; return `<tr>
    <td class="mono">${esc(h.ip_str)} <span class="hint">${esc(h.country||'')}</span></td><td>${sc(h.max_score)}</td><td>${h.hits}<span class="hint"> / ${h.errs} err</span></td><td>${chips(h.flags)}</td>
    <td><span class="u mono" title="${esc(h.top_uri)}">${esc(h.top_uri)}</span></td><td class="hint">${ago(h.last_seen)}</td><td>${blk}</td>
    <td style="white-space:nowrap">${h.block_mode?`<button class="t sm" data-un="${esc(h.ip_str)}">unblock</button>`:`<button class="t sm bad" data-blk="${esc(h.ip_str)}" data-scope="site" title="block on this site only">site</button> <button class="t sm bad" data-blk="${esc(h.ip_str)}" data-scope="all" title="block fleet-wide, including this hub's Cloudflare edge">fleet</button> <button class="t sm" data-blk="${esc(h.ip_str)}" data-scope="site" data-mode="tarpit" title="tarpit on this site">tarpit</button>`}</td></tr>`; }).join('')||'<tr><td colspan="8" class="hint">nothing hostile in the window</td></tr>';
  $('#polMeta').textContent=`rev ${SITE.policy.rev} · ${SITE.policy.enforce?'enforce':'observe'} · ${SITE.policy.count} rows`;
  $('#polTbl tbody').innerHTML=SITE.policy.block.map(b=>`<tr><td class="mono">${esc(b.ip)}</td><td><span class="chip ${b.mode==='tarpit'?'t':'b'}">${b.mode}</span></td><td class="hint">${b.until?new Date(b.until*1000).toLocaleDateString():'permanent'}</td><td class="hint">${esc(b.why)}</td><td><button class="t sm" data-un="${esc(b.ip)}">unblock</button></td></tr>`).join('')||'<tr><td colspan="5" class="hint">empty — the agent has nothing to refuse</td></tr>';
  $('#tailTbl tbody').innerHTML=SITE.tail.map(e=>`<tr><td class="hint">${when(e.cts||e.ts)}</td><td class="mono">${esc(e.ip_str||'')}</td><td>${esc(e.method||'')}</td><td><span class="u mono" title="${esc(e.uri)}${e.qs?'?'+esc(e.qs):''}">${esc(e.uri)}${e.qs?'<span class="hint">?'+esc(e.qs)+'</span>':''}</span></td><td class="st${String(e.status||'')[0]}">${e.status??''}</td><td class="hint">${e.dur_ms??''}</td><td>${sc(e.score)}</td><td>${chips(e.flags)}</td></tr>`).join('')||'<tr><td colspan="8" class="hint">'+(s.gate?'no requests tagged for this site yet (gate sites start counting once migration 088 has run)':'no events yet — is the agent installed and able to reach '+esc(SITE.hub_url)+'?')+'</td></tr>';
  $('#auditTbl tbody').innerHTML=SITE.audit.map(a=>`<tr><td class="hint">${when(a.ts)}</td><td>${esc(a.actor)}</td><td>${esc(a.action)}</td><td class="hint">${esc(a.detail||'')}</td></tr>`).join('')||'<tr><td colspan="4" class="hint">nothing yet</td></tr>';
  document.querySelectorAll('[data-blk]').forEach(b=>b.onclick=async()=>{ if(!confirm(`${b.dataset.mode||'block'} ${b.dataset.blk} — scope: ${b.dataset.scope==='all'?'WHOLE FLEET (and this hub\'s edge)':'this site only'}. ${TTL?TTL+' day TTL':'permanent'}. Go?`)) return; await act({action:'block',ip:b.dataset.blk,site_id:SEL,scope:b.dataset.scope,mode:b.dataset.mode||'block',why:'hostile on '+s.slug}); toast('blocked '+b.dataset.blk); loadSite(); loadFleet(); });
  document.querySelectorAll('[data-un]').forEach(b=>b.onclick=async()=>{ await act({action:'unblock',ip:b.dataset.un}); toast('unblocked '+b.dataset.un); loadSite(); loadFleet(); });
}

$('#enfBtn').onclick=async()=>{ const s=SITE.site; if(!s.enforce && !confirm(s.gate?`Turn ENFORCE on for ${s.name}? IPs blocked for this site only start being refused on its domains at the shared gate (within a minute). Fleet-wide rules already apply and are not changed.`:`Turn ENFORCE on for ${s.name}? The agent there will start refusing (429) every IP in its policy — but only if its own config also says enforce. Observe mode on the agent still wins.`)) return; await act({action:'enforce',id:SEL,on:s.enforce?0:1}); toast(s.enforce?'enforce off':'enforce ON'); loadSite(); loadFleet(); };
$('#pauseBtn').onclick=async()=>{ const s=SITE.site; await act({action:'status',id:SEL,status:s.status==='paused'?'active':'paused'}); toast(s.status==='paused'?'resumed':'paused — its key gets 404 until resumed'); loadSite(); loadFleet(); };
$('#revokeBtn').onclick=async()=>{ const s=SITE.site; if(!confirm(`Revoke ${s.name}? Its key is destroyed now; the agent fails open (keeps running the site, stops enforcing, cannot report). Rotate to re-enrol.`)) return; await act({action:'status',id:SEL,status:'revoked'}); toast('revoked'); loadSite(); loadFleet(); };
$('#keyBtn').onclick=async()=>{ const s=SITE.site; if(!confirm(`Rotate the key for ${s.name}? The old key stops working immediately; the agent fails open until the new key is in its config.`)) return; const j=await act({action:'key',id:SEL}); showKey(j); loadSite(); loadFleet(); };


$('#enfAllBtn').onclick=async()=>{ const sites=(FLEET&&FLEET.sites||[]).filter(s=>s.id!==1); if(!sites.length){ toast('no sites'); return; } if(!confirm(`Turn hub ENFORCE on for ALL ${sites.length} sites?\n\nHUB side only. Each agent must ALSO be in enforce mode in its own config before it refuses anything — dormant or observe-mode agents will not block until that is done on the box.`)) return; let n=0; for(const s of sites){ if(!s.enforce){ try{ await act({action:'enforce',id:s.id,on:1}); n++; }catch(e){} } } toast(`hub enforce on for ${n} site${n===1?'':'s'}`); loadFleet(); };
$('#obsAllBtn').onclick=async()=>{ const sites=(FLEET&&FLEET.sites||[]).filter(s=>s.id!==1); if(!confirm(`Turn hub enforce OFF for all ${sites.length} sites?`)) return; let n=0; for(const s of sites){ if(s.enforce){ try{ await act({action:'enforce',id:s.id,on:0}); n++; }catch(e){} } } toast(`hub enforce off for ${n} site${n===1?'':'s'}`); loadFleet(); };

function connUrl(id){ return location.pathname+'?key='+encodeURIComponent(KEY)+'&fmt=connector&id='+id; }
function showKey(j){ KEYSITE=(j.site&&j.site.id)||j.id||SEL; $('#instCmd').textContent=j.install||'(no install token — hub off?)'; $('#instHours').textContent=j.install_expires_h||24; $('#keyText').textContent=j.key||''; $('#keySnippet').textContent=snippet(j.site,j.key||'',j.hub_url||BOOT.hub_url,j.pubkey||BOOT.pubkey); $('#keyManual').style.display='none'; $('#connDl').href=connUrl(KEYSITE); $('#connDl').setAttribute('download','sentinel-connect-'+((j.site&&j.site.slug)||'site')+'.php'); $('#keyModal').classList.add('on'); }
$('#connDl').onclick=e=>{ if(!confirm('Download the connector? It mints a NEW key for this site: the install command shown here (and any agent already installed with the old key) stops working.')) e.preventDefault(); else setTimeout(()=>{ toast('connector downloaded — it holds the key'); loadFleet(); if(SEL) loadSite(); },800); };
$('#connBtn').onclick=()=>{ const s=SITE.site; if(!confirm(`Download the connector for ${s.name}? This mints a NEW key: an agent already installed on that site stops reporting until it is reinstalled with this file.`)) return; const a=document.createElement('a'); a.href=connUrl(SEL); a.download='sentinel-connect-'+s.slug+'.php'; document.body.appendChild(a); a.click(); a.remove(); setTimeout(()=>{ toast('connector downloaded — it holds the key'); loadSite(); loadFleet(); },800); };
/* ---- fleet self-enrol ---- */
const whenEpoch = s => s ? new Date(s*1000).toLocaleString(undefined,{timeZone:BOOT.tz,month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'}) : '';
function fleetState(){ const f=(FLEET&&FLEET.fleet_enrol)||{active:false}; const el=$('#fleetState'); if(!f.active){ el.innerHTML='Fleet secret: <b>off</b>'+(f.prefix?' (revoked or expired)':'')+'. Generate one to allow self-enrol.'; $('#fleetRevoke').style.display='none'; return; }
  el.innerHTML=`Fleet secret <span class="mono">${esc(f.prefix)}…</span> is <b>active</b> — made ${whenEpoch(f.created)}, ${f.expires?'expires '+whenEpoch(f.expires):'<b>no expiry</b>'}, used ${f.count|0} time${f.count===1?'':'s'}. Generating again replaces it.`; $('#fleetRevoke').style.display=''; }
$('#fleetEnrolBtn').onclick=()=>{ $('#fleetOut').style.display='none'; fleetState(); $('#fleetModal').classList.add('on'); };
$('#fleetClose').onclick=()=>$('#fleetModal').classList.remove('on');
$('#fleetMint').onclick=async()=>{ const j=await act({action:'fleet_enrol',hours:$('#fleetHours').value}); $('#fleetCmd').textContent=j.cmd; $('#fleetCmd2').textContent=j.cmd_connector; $('#fleetOut').style.display='block'; await loadFleet(); fleetState(); toast('fleet secret generated — shown once'); };
$('#fleetRevoke').onclick=async()=>{ if(!confirm('Revoke the fleet secret? Boxes that have not enrolled yet cannot self-enrol until you generate a new one. Sites already enrolled are not affected.')) return; await act({action:'fleet_revoke'}); $('#fleetOut').style.display='none'; await loadFleet(); fleetState(); toast('fleet secret revoked'); };
$('#fleetCopy').onclick=()=>navigator.clipboard.writeText($('#fleetCmd').textContent).then(()=>toast('command copied'));
$('#fleetCopy2').onclick=()=>navigator.clipboard.writeText($('#fleetCmd2').textContent).then(()=>toast('command copied'));
$('#instCopy').onclick=()=>navigator.clipboard.writeText($('#instCmd').textContent).then(()=>toast('install command copied'));
$('#keyToggle').onclick=()=>{ const m=$('#keyManual'); m.style.display=m.style.display==='none'?'block':'none'; };
$('#keyCopy').onclick=()=>navigator.clipboard.writeText($('#keyText').textContent).then(()=>toast('key copied'));
$('#snipCopy').onclick=()=>navigator.clipboard.writeText($('#keySnippet').textContent).then(()=>toast('config copied'));
$('#keyClose').onclick=()=>$('#keyModal').classList.remove('on');
$('#setupBtn').onclick=()=>$('#setupModal').classList.add('on');
$('#setupClose').onclick=()=>$('#setupModal').classList.remove('on');
$('#setupMint').onclick=async()=>{ const j=await act({action:'enrol',id:SEL}); $('#setupModal').classList.remove('on'); showKey({install:j.install,install_expires_h:j.install_expires_h,site:j.site,key:''}); loadFleet(); };
$('#addBtn').onclick=()=>{ $('#addForm').style.display=$('#addForm').style.display==='none'?'grid':'none'; };
$('#addCancel').onclick=()=>$('#addForm').style.display='none';
$('#addForm').onsubmit=async e=>{ e.preventDefault(); const f=new FormData(e.target); const o={action:'add'}; for(const [k,v] of f) o[k]=v; const j=await act(o); e.target.reset(); $('#addForm').style.display='none'; showKey(j); await loadFleet(); openSite(j.id); };

$('#days').onchange=$('#thr').onchange=()=>{ loadFleet(); loadSite(); };
loadFleet();
timer=setInterval(()=>{ if(document.hidden) return; loadFleet(); if(SEL && !document.querySelector('.modal.on')) loadSite(); }, 15000);
</script>
</body>
</html>

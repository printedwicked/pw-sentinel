<?php if (!defined('SD_PAGE')) { http_response_code(404); exit; } ?>
<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>PW Sentinel — Devices</title>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css"/>
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<style>
  :root{--bg:#04070d;--panel:#0a131c;--panel2:#0d1a26;--line:#123a4e;--ink:#d6f6ff;--dim:#5f8698;--accent:#00e5ff;--ok:#1affc6;--warn:#ffcc33;--bad:#ff7a2c;--chip:#0a1b27;--glow:0,229,255}
  :root[data-theme="light"]{--bg:#eef4f7;--panel:#fff;--panel2:#e7f2f6;--line:#bfe3ee;--ink:#06303a;--dim:#4a7585;--accent:#0091b0;--ok:#009a76;--warn:#b5851c;--bad:#d1521a;--chip:#e2f2f6;--glow:0,145,176}
  *{box-sizing:border-box} html,body{max-width:100%;overflow-x:hidden}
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
  /* --- devices page --- */
  .fleet{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:12px;padding:14px 16px}
  .dev{border:1px solid var(--line);border-radius:8px;padding:12px 14px;background:var(--panel2);cursor:pointer;transition:.15s;position:relative}
  .dev:hover,.dev.sel{border-color:var(--accent);box-shadow:0 0 0 1px rgba(var(--glow),.35)}
  .dev .nm{font-weight:700;font-size:15px;display:flex;align-items:center;flex-wrap:wrap;gap:4px 8px} .dev .nm .t{overflow-wrap:anywhere} .dev .md{color:var(--dim);font-size:12px;margin-top:2px}
  .dev .row{display:flex;gap:14px;margin-top:10px;flex-wrap:wrap} .dev .row .k{font-size:10px;color:var(--dim);text-transform:uppercase;letter-spacing:.5px} .dev .row .v{font-size:14px;font-weight:600}
  .dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--dim)} .dot.on{background:var(--ok);box-shadow:0 0 8px var(--ok)} .dot.off{background:var(--bad)} .dot.stale{background:var(--warn)}
  .pill{font-size:10px;padding:1px 7px;border-radius:10px;border:1px solid var(--line);color:var(--dim);text-transform:uppercase;letter-spacing:.5px;white-space:nowrap}
  .pill.ok{color:var(--ok);border-color:var(--ok)} .pill.bad{color:var(--bad);border-color:var(--bad)} .pill.warn{color:var(--warn);border-color:var(--warn)} .pill.acc{color:var(--accent);border-color:var(--accent)}
  .three{display:grid;grid-template-columns:1fr 1fr 1fr;gap:16px} @media(max-width:1200px){.three{grid-template-columns:1fr 1fr}} @media(max-width:800px){.three{grid-template-columns:1fr}}
  .kv{display:grid;grid-template-columns:auto 1fr;gap:4px 14px;font-size:12px} .kv .k{color:var(--dim);text-transform:uppercase;letter-spacing:.5px;font-size:10px;padding-top:2px}
  .post{display:grid;grid-template-columns:1fr 1fr;gap:6px 14px;font-size:12px} .post .i{display:flex;align-items:center;gap:8px}
  .spark{display:flex;align-items:flex-end;gap:2px;height:54px;padding:10px 16px 4px} .spark .b{flex:1;background:var(--accent);opacity:.55;min-width:2px;border-radius:2px 2px 0 0;position:relative} .spark .b .x{position:absolute;left:0;right:0;bottom:0;background:var(--bad);opacity:1;border-radius:2px 2px 0 0}
  .spark .b:hover{opacity:1}
  .tabs{display:flex;flex-wrap:wrap;gap:4px;padding:8px 12px 0;border-bottom:1px solid var(--line)} .tabs button{background:none;border:1px solid transparent;border-bottom:none;color:var(--dim);padding:7px 12px;border-radius:6px 6px 0 0;cursor:pointer;font:inherit;font-size:12px;text-transform:uppercase;letter-spacing:.6px}
  .tabs button.on{color:var(--accent);border-color:var(--line);background:var(--panel2)}
  .tab{display:none} .tab.on{display:block} .tab{overflow-x:auto;-webkit-overflow-scrolling:touch} .tab table{min-width:560px}
  input.t{background:var(--chip);color:var(--ink);border:1px solid var(--line);border-radius:6px;padding:5px 9px;font-size:13px;font-family:inherit} input.t.sm{padding:3px 7px;font-size:12px}
  .rulebar{display:flex;gap:6px;flex-wrap:wrap;align-items:center;padding:10px 16px;border-bottom:1px solid var(--line)}
  .map{width:100%;height:260px;border:0;border-radius:0 0 8px 8px;display:block;filter:saturate(.8)}
  .search{margin-left:auto} @media(max-width:700px){ .search{margin-left:0;flex:1 1 100%} .tabs button{padding:6px 9px} }
  tr.rm td{opacity:.45;text-decoration:line-through}
  .empty{padding:40px 16px;text-align:center;color:var(--dim)}
  .enrol{font-size:12px;padding:10px 12px;background:var(--chip);border:1px dashed var(--line);border-radius:8px;color:var(--dim);line-height:1.6}
  .qrwrap{display:flex;gap:18px;flex-wrap:wrap}
  .qrwrap figure{margin:0;width:230px;max-width:100%}
  .qrwrap svg{display:block;width:100%;height:auto;border:1px solid var(--line);border-radius:8px}
  .qrwrap figcaption{font-size:12px;color:var(--dim);line-height:1.55;margin-top:8px}
  .qrwrap figcaption b{color:var(--ink)}
  .qrkey{font-size:11px;word-break:break-all;color:var(--dim);margin-top:8px}
  .qrbar{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:12px;font-size:12px;color:var(--dim)}
  .qrbar select{background:var(--chip);color:var(--ink);border:1px solid var(--line);border-radius:6px;padding:4px 8px;font:inherit;font-size:12px}
  /* a one-day enrolment code is still a credential: never on paper by accident */
  @media print{#qrBox{display:none!important}}
  .pill.own{border-color:#c084fc;color:#c084fc}   /* 065: a crew member's device */
  .seg{display:inline-flex;border:1px solid var(--line);border-radius:6px;overflow:hidden} .seg button{background:none;border:0;color:var(--dim);padding:5px 12px;font:inherit;font-size:12px;text-transform:uppercase;letter-spacing:.6px;cursor:pointer}
  .seg button.on{background:var(--chip);color:var(--accent)}
  .netmap{display:block;width:100%;max-width:720px;margin:0 auto;height:auto}
  .netmap .edge{stroke:var(--line);stroke-width:1.5} .netmap .edge.live{stroke:var(--accent);opacity:.55}
  .netmap text{fill:var(--ink);font-size:12px;paint-order:stroke;stroke:var(--panel);stroke-width:3px;stroke-linejoin:round} .netmap .sub{fill:var(--dim);font-size:10px}
  .netmap .lead{stroke:var(--line);stroke-width:1;opacity:.8}
  .netmap .n{cursor:pointer} .netmap .n:hover circle.ring{stroke:var(--accent)}
  .nodes{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:10px;padding:0 16px 16px}
  .node{border:1px solid var(--line);border-radius:8px;padding:10px 12px;background:var(--panel2)} .node.me{border-color:var(--accent);box-shadow:0 0 0 1px rgba(var(--glow),.35)}
  .node .nm{font-weight:700;display:flex;align-items:center;gap:8px} .node .st{font-size:11px;color:var(--dim);margin-top:4px}
  .node .row{display:flex;gap:12px;margin-top:8px} .node .row .k{font-size:9px;color:var(--dim);text-transform:uppercase;letter-spacing:.5px} .node .row .v{font-size:13px;font-weight:600}
  @media(max-width:700px){ header{padding:10px 12px} main{padding:10px 10px 60px} .three{gap:10px} .stats{gap:12px} .fleet{padding:10px}
    .panel h2{flex-wrap:wrap} .panel h2 .meta{flex-basis:100%;font-size:11px} }
</style>
<?php /* Shared Sentinel layout + contrast layer, after the page's own styles. */ $__sv = (int) @filemtime(__DIR__ . '/sentinel.css') + (int) @filemtime(__DIR__ . '/sentinel.js'); ?>
<link rel="stylesheet" href="/admin/security/sentinel.css?v=<?= $__sv ?>">
<script src="/admin/security/sentinel.js?v=<?= $__sv ?>" defer></script>
</head>
<body>
<header>
  <h1>PW <b>Sentinel</b> · Devices</h1>
<?php if ($BOOT['crew']): /* 065: a crew key — its own devices only; the admin-only links and buttons stay hidden */ ?>
  <span class="badge" title="crew key: these are the devices under your VPN user"><?= htmlspecialchars($BOOT['crew']) ?>'s devices</span>
<?php endif; ?>
  <span class="badge <?= htmlspecialchars($BOOT['mode']) ?>"><?= htmlspecialchars($BOOT['mode']) ?></span>
  <span class="badge" id="fleetBadge">devices</span>
  <span class="seg" id="modeSeg" style="display:none"><button data-mode="mine" class="on">My node</button><button data-mode="network">Full network</button></span>
  <span class="grow"></span>
  <label class="ctl">window <select id="days"><option value="1" selected>24 h</option><option value="3">3 d</option><option value="7">7 d</option><option value="14">14 d</option><option value="30">30 d</option></select></label>
<?php if (!$BOOT['crew']): ?>
  <a class="back" id="dashLink" href="#">dashboard</a>
  <a class="back" id="sitesLink" href="#">sites</a>
  <a class="back" id="intelLink" href="#">intel</a>
<?php endif; ?>
  <button class="t" id="themeBtn" title="light / dark">☾</button>
</header>
<main>
<?php if (!$BOOT['migrated']): ?>
  <div class="notice">The tables for this page are missing: load <code>hub/schema/schema.sql</code>; until then phones cannot enrol and nothing lands here.</div>
<?php endif; ?>

<div class="panel" id="networkPanel" style="display:none">
  <h2>Network <span class="meta" id="netMeta"></span><span class="grow"></span><?php if (!$BOOT['crew']): ?><a class="back" id="sitesLink2" href="#">sites page</a><?php endif; ?></h2>
  <div class="pad" style="padding-bottom:4px"><svg class="netmap" id="netmap" viewBox="0 0 720 420" role="img" aria-label="nodes around the hub"></svg></div>
  <div class="nodes" id="nodes"></div>
</div>

<div class="panel" id="fleetPanel">
  <h2>Fleet <span class="meta" id="fleetMeta"></span><span class="grow"></span><?php if (!$BOOT['crew']): ?><button class="t sm" id="vpnAdd" title="a VPN device with no app and no agent (iPad, Mac): PW Guard reports its DNS into a card and your rules reach it">add VPN device</button><?php endif; ?><button class="t sm" id="enrolQr" title="QR codes carrying this page's key: the phone's camera enrols PW Sentinel without typing it">enrol QR</button><button class="t sm" id="enrolHelp">how a device joins</button></h2>
  <div class="pad" id="enrolBox" style="display:none">
<?php if ($BOOT['crew']): ?>
    <div class="enrol"><b>Phone:</b> install <b>PW Sentinel</b> from your join link, paste your crew key (<span class="mono">pwc_…</span>) in the key field, open the <b>Guard</b> tab and turn protection on. The phone enrols itself under your VPN user and shows up here.<br>
      <b>Windows PC</b> or <b>Linux / Proxmox box:</b> run the one-liner from your join link in an administrator (or root) shell — it joins the VPN and installs the Sentinel agent; the card appears on its first report.<br>
      Your crew key opens this page and nothing else; the rules and policy you set here reach only your own devices.</div>
<?php else: ?>
    <div class="enrol"><b>Android:</b> this repository has no phone app. An app you build on the device protocol (<span class="mono">hub/device.php</span>), given the dashboard key once, enrols itself at
      <span class="mono"><?= htmlspecialchars($BOOT['enrol_url']) ?></span> with that key, receives its own device key (<span class="mono">pwd_…</span>, shown nowhere), and reports on its own schedule.
      Revoke or rotate a lost phone's key from its card.<br>
      <b>iPhone, or any phone already on the VPN:</b> no app. Join the VPN (Tailscale app → custom coordination server <span class="mono">https://vpn.example.com</span>), then on the server:
      <span class="mono">pw-guard.py enrol &lt;node&gt; "Name"</span>. PW Guard filters that phone's DNS on the server and reports it here under its own key; rules you add here reach it within a minute.<br>
      <b>Windows PC, laptop or tablet on the VPN:</b> run <span class="mono">agents/windows/legacy/Install-PWSentinelAgent.ps1</span> as administrator (it installs the signed <span class="mono">pwsentinel.exe</span> service). The agent runs as SYSTEM, reports posture, network and installed apps over the VPN only (to the server's VPN address — it holds no key; the VPN identifies the machine) and keeps this card's <b>Policy</b> applied. Its card appears on the first report.<br>
      <b>Anything else on the VPN</b> (iPad, Mac): <b>add VPN device</b> above with its node name — its DNS lands in a card and your domain rules reach it through PW Guard.</div>
<?php endif; ?>
  </div>
  <div class="pad" id="qrBox" style="display:none">
    <div class="qrbar">
<?php if ($BOOT['crew']): ?>
      <span>A fresh code, good for <b>one</b> phone for <b>one day</b>, under your own VPN user.</span>
<?php else: ?>
      <label>Joins as <select id="qrTrust">
        <option value="trusted" selected>trusted — reaches what your own devices reach</option>
        <option value="member">member — Guard DNS, agent gateway, the intranet page</option>
        <option value="guest">guest — Guard DNS only, node disappears when it goes offline</option>
      </select></label>
      <span>· good for <b>one</b> phone for <b>one day</b></span>
<?php endif; ?>
      <span class="grow"></span>
      <button class="t sm" id="qrNew">new code</button>
    </div>
    <div id="qrOut"><div class="empty">generating…</div></div>
    <div class="enrol" style="margin-top:12px">The code is a single-use invite, not the key that opened
      this page — anything that scans it keeps a copy, so one that leaks is worth one enrolment for one day
      and expires on its own. Scanning enrols the phone as a <b>new</b> card; if it is a phone that was
      enrolled before, <b>forget</b> the old card once the new one reports.
<?php if (!$BOOT['crew']): ?> Codes are listed and can be spent or left to expire; the dashboard key itself never goes in one.<?php endif; ?></div>
  </div>
  <div class="pad hint" id="releaseLine" style="padding-bottom:0"></div>
  <div class="fleet" id="fleet"></div>
</div>

<div id="detail" style="display:none">
  <div class="panel">
    <h2><span id="dName">device</span> <span class="meta" id="dMeta"></span><span class="grow"></span>
      <button class="t sm" id="rename">rename</button>
      <button class="t sm" id="vpnnode" title="the phone's VPN node name: PW Guard on the server then reports its DNS into this card, so the phone runs one tunnel (the VPN) instead of two">VPN node</button>
      <button class="t sm" id="pause">pause</button>
      <button class="t sm" id="rotate">rotate key</button>
      <button class="t sm" id="pushKey" style="display:none" title="hand this PC's PW Sentinel window its dashboard (or crew) key without anyone at the keyboard: the agent stores it on its next check-in (2.2.4+)">push dash key</button>
      <button class="t sm" id="purge" title="delete this device's events and inventory">purge data</button>
      <button class="t sm" id="forget" title="remove the device entirely">forget</button>
    </h2>
    <div class="stats" id="dStats"></div>
    <div class="spark" id="spark" title="lookups per hour (red = refused)"></div>
  </div>

  <div class="three">
    <div class="panel">
      <h2>Posture <span class="meta" id="postMeta"></span></h2>
      <div class="pad post" id="posture"></div>
    </div>
    <div class="panel">
      <h2>Device <span class="meta" id="devMeta"></span></h2>
      <div class="pad kv" id="devKv"></div>
    </div>
    <div class="panel">
      <h2>Where <span class="meta" id="locMeta"></span></h2>
      <div id="locBox"><div class="empty">location not shared</div></div>
    </div>
  </div>

  <div class="panel" id="trustPanel" style="display:none">
    <h2>Trust <span class="meta" id="trustMeta"></span></h2>
    <div class="pad" id="trustBox"></div>
  </div>

  <div class="panel" id="policyPanel" style="display:none">
    <h2>Policy <span class="meta" id="policyMeta"></span></h2>
    <div class="pad" id="modeBox" style="border-bottom:1px solid var(--line)"></div>
    <div class="pad hint" style="padding-bottom:0">What the PW Sentinel agent keeps true on this machine. It re-applies on every check-in and reports back: <b>ok</b> already so · <b>applied</b> it fixed it · <b>failed</b> it couldn't · <b>off</b> not enforced. A setting marked <i>default</i> follows the site-wide policy.</div>
    <table><thead><tr><th>policy</th><th>enforce</th><th>on the machine</th><th></th></tr></thead><tbody id="policy"></tbody></table>
  </div>

  <div class="panel">
    <h2>Rules pushed to the device <span class="meta" id="ruleMeta"></span></h2>
    <div class="rulebar">
      <select id="rKind"><option value="domain">domain (and subdomains)</option><option value="app">app package</option></select>
      <input class="t" id="rValue" placeholder="tracker.example.com  or  com.example.app" style="min-width:280px">
      <input class="t" id="rWhy" placeholder="why (optional)" style="min-width:160px">
      <label class="ctl"<?= $BOOT['crew'] ? ' style="display:none"' : '' ?>><input type="checkbox" id="rAll"> every device</label>
      <button class="t sm ok" id="rAdd">add rule</button>
      <span class="hint">The phone picks new rules up on its next check-in (≤15 min) and refuses matching lookups with NXDOMAIN; on a VPN device PW Guard applies domain rules within a minute (app rules need the phone app). Rules from the app's own screen stay on the phone.</span>
    </div>
    <table><thead><tr><th>scope</th><th>kind</th><th>value</th><th>why</th><th>added</th><th></th></tr></thead><tbody id="rules"></tbody></table>
  </div>

  <div class="panel">
    <div class="tabs">
      <button class="on" data-tab="ai">Intel</button>
      <button data-tab="domains">Domains</button>
      <button data-tab="apps">Apps on the wire</button>
      <button data-tab="blocked">Refused</button>
      <button data-tab="inv">Installed apps</button>
      <button data-tab="rf">RF recon</button>
      <button data-tab="log">Log</button>
      <input class="t sm search" id="q" placeholder="filter…">
    </div>
    <div class="tab on" id="tab-ai">
      <div class="rulebar">
        <label class="ctl" style="text-transform:none;letter-spacing:0"><input type="checkbox" id="aiAuto"> Auto-apply safe recommendations</label>
        <span class="hint">Auto-apply adds reversible domain blocks to this phone only; app blocks always need a tap.</span>
        <a class="back" id="fullIntel" href="#" style="margin-left:auto">Full network intel ↗</a>
      </div>
      <div class="pad" id="aiAnalysis" style="border-bottom:1px solid var(--line)"></div>
      <table><thead><tr><th>severity</th><th>block</th><th>why</th><th>status</th><th></th></tr></thead><tbody id="aiRecs"></tbody></table>
    </div>
    <div class="tab" id="tab-domains"><table><thead><tr><th>domain</th><th>lookups</th><th>refused</th><th>apps</th><th>last answer</th><th>last</th><th></th></tr></thead><tbody id="domains"></tbody></table></div>
    <div class="tab" id="tab-apps"><table><thead><tr><th>app</th><th>source</th><th>lookups</th><th>refused</th><th>domains</th><th>last</th><th></th></tr></thead><tbody id="apps"></tbody></table></div>
    <div class="tab" id="tab-blocked"><table><thead><tr><th>when</th><th>app</th><th>domain</th><th>by</th><th>why</th><th>n</th></tr></thead><tbody id="blocked"></tbody></table></div>
    <div class="tab" id="tab-inv"><table><thead><tr><th>app</th><th>package</th><th>version</th><th>source</th><th>installed</th><th>updated</th><th>lookups</th><th>refused</th><th></th></tr></thead><tbody id="inv"></tbody></table></div>
    <div class="tab" id="tab-rf">
      <div class="rulebar">
        <span class="seg" id="rfSeg"><button data-rf="" class="on">All</button><button data-rf="wifi">WiFi</button><button data-rf="bt">Bluetooth</button><button data-rf="nfc">NFC</button></span>
        <span class="hint" id="rfMeta"></span>
      </div>
      <div id="rfMap" style="height:320px;width:100%;background:var(--panel2);border-bottom:1px solid var(--line)"></div>
      <table><thead><tr><th>kind</th><th>identifier</th><th>name</th><th>signal</th><th>detail</th><th>where</th><th>hits</th><th>last</th></tr></thead><tbody id="rf"></tbody></table>
    </div>
    <div class="tab" id="tab-log"><table><thead><tr><th>when</th><th>kind</th><th>what</th><th>detail</th></tr></thead><tbody id="log"></tbody></table></div>
  </div>
</div>
</main>
<div class="toast" id="toast"></div>

<script>
const KEY = <?= json_encode($BOOT['key']) ?>;
const $ = s => document.querySelector(s);
const esc = s => (s==null?'':String(s)).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const CREW = <?= $BOOT['crew'] ? 'true' : 'false' ?>;   // 065: crew key — the admin pages are not ours to link to
if ($('#dashLink')) $('#dashLink').href = 'index.php?key=' + encodeURIComponent(KEY);
if ($('#sitesLink')) $('#sitesLink').href = 'sites.php?key=' + encodeURIComponent(KEY);
if ($('#intelLink')) $('#intelLink').href = 'intel.php?key=' + encodeURIComponent(KEY);
const ago = s => { if(!s) return '—'; const d=Date.now()/1000-(+s); if(d<0) return 'now'; if(d<90) return Math.round(d)+' s'; if(d<5400) return Math.round(d/60)+' min'; if(d<172800) return Math.round(d/3600)+' h'; return Math.round(d/86400)+' d'; };
const when = s => s ? new Date(s*1000).toLocaleString([], {month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'}) : '—';
const num = n => (n|0).toLocaleString();
let toastT; function toast(m){ const t=$('#toast'); t.textContent=m; t.style.display='block'; clearTimeout(toastT); toastT=setTimeout(()=>t.style.display='none',6000); }
async function act(body){ const fd=new URLSearchParams({key:KEY,fmt:'action',...body}); const r=await fetch(location.pathname,{method:'POST',body:fd}); return r.json(); }
const MINE = <?= (int)$BOOT['mine'] ?>;
const POLICY_ITEMS = <?= json_encode($BOOT['policy_items'] ?? [], JSON_UNESCAPED_SLASHES) ?>;
const ENFORCE_AFTER_H = <?= (int)($BOOT['enforce_after_h'] ?? 72) ?>;
let SEL = +(new URLSearchParams(location.search).get('id')||0) || MINE, FLEET=[], D=null, REL=null, MODE = MINE ? 'mine' : 'fleet', NET=[];
if ($('#sitesLink2')) $('#sitesLink2').href = 'sites.php?key=' + encodeURIComponent(KEY);
function setMode(m){
  if (m==='mine' && !MINE) m = 'fleet';            // without a phone of our own, the first segment is the phones list
  MODE = m;
  document.querySelectorAll('#modeSeg button').forEach(b=>b.classList.toggle('on', (b.dataset.mode==='network')===(m==='network')));
  $('#networkPanel').style.display = m==='network' ? 'block' : 'none';
  $('#fleetPanel').style.display = (m==='fleet') ? 'block' : 'none';
  $('#detail').style.display = (m==='network') ? 'none' : (SEL ? 'block' : 'none');
  if (m==='network') loadNetwork();
}
const nodeIcon = k => ({hub:'◉',site:'▣',honeypot:'⬢',phone:'▮'})[k]||'●';
function viaVpn(d){ return !!(d.vpn_node||(d.guard&&d.guard.via==='vpn')||(d.net&&d.net.type==='vpn')); }
function stateOfNode(n){ const age = n.last ? Date.now()/1000-n.last : 1e9; if(n.status&&n.status!=='active') return 'off'; if(n.kind==='hub') return 'on'; if(age>2700) return 'stale'; return (n.kind==='phone'&&!n.guard_on)?'off':'on'; }
// Net map layout: nodes spaced by arc length on an ellipse (tall on phones, round on desktop) sized to the
// node count; every label measured and pushed outward until it clears every ring and every other label;
// the viewBox is then fitted to what was drawn, so nothing is clipped and nothing overlaps.
const NM_FS1 = 12, NM_FS2 = 10;
let nmCtx = null;
function nmWidth(t, fs){ if(!nmCtx) nmCtx = document.createElement('canvas').getContext('2d');
  nmCtx.font = fs+'px '+(getComputedStyle(document.body).fontFamily||'sans-serif'); return nmCtx.measureText(t).width + 3; }
function nmFit(t, fs, max){ if(nmWidth(t,fs) <= max) return t; while(t.length>1 && nmWidth(t+'…',fs) > max) t=t.slice(0,-1); return t+'…'; }
const kNum = n => { n=+n||0; return n>=1e6 ? (n/1e6).toFixed(n>=1e7?0:1)+'M' : n>=1e4 ? Math.round(n/1e3)+'k' : n>=1e3 ? (n/1e3).toFixed(1)+'k' : String(n|0); };
const nmHit = (a,b) => a.x0 < b.x1 && b.x0 < a.x1 && a.y0 < b.y1 && b.y0 < a.y1;
function renderNetwork(){
  const hub = NET.find(n=>n.kind==='hub')||{name:'hub',stats:{}}, others = NET.filter(n=>n.kind!=='hub');
  const hubStats = CREW ? 'your VPN devices' : num(hub.stats.hits)+' hits 24h · '+num(hub.stats.hostile)+' hostile · '+num(hub.stats.refused)+' refused';
  const svgEl = $('#netmap'), cw = svgEl.clientWidth || svgEl.parentNode.clientWidth || window.innerWidth, narrow = cw < 560;
  const N = others.length, live = others.filter(n=>stateOfNode(n)==='on').length;
  // on phones the hub's stats live in the panel meta line; the ring is too tight to carry them
  $('#netMeta').textContent = N+' node'+(N===1?'':'s')+' · '+live+' live'+(narrow ? ' · hub: '+hubStats : '');
  const RING = 17, RING_ME = 22, GAP = 7, LH = NM_FS1 + NM_FS2 + 5, LABEL_MAX = narrow ? 108 : 170;
  // radii: keep ≥ 56 units of arc between node centres
  const need = Math.max(1,N) * 56 / (2*Math.PI);
  let Rx, Ry;
  if (narrow) { Rx = 80; Ry = Math.max(130, Math.sqrt(Math.max(0, 2*need*need - Rx*Rx))); }
  else { Rx = Ry = Math.max(150, need); }
  const cx = 0, cy = 0;
  // arc-length sampling of the ellipse, starting at the top, clockwise
  const S = 720, pts = [], cum = [0];
  for (let k=0;k<=S;k++){ const t=-Math.PI/2 + k*2*Math.PI/S; pts.push([cx+Rx*Math.cos(t), cy+Ry*Math.sin(t)]); if(k) cum.push(cum[k-1]+Math.hypot(pts[k][0]-pts[k-1][0], pts[k][1]-pts[k-1][1])); }
  const P = cum[S];
  const place = s => { let k=0; while(k<S && cum[k+1] < s) k++; const f=(s-cum[k])/((cum[k+1]-cum[k])||1); return [pts[k][0]+f*(pts[k+1][0]-pts[k][0]), pts[k][1]+f*(pts[k+1][1]-pts[k][1])]; };
  const nodes = others.map((n,i)=>{ const [x,y] = place(i*P/Math.max(1,N)); const mine = n.kind==='phone'&&n.id===MINE;
    let nx = (x-cx)/(Rx*Rx), ny = (y-cy)/(Ry*Ry); const l = Math.hypot(nx,ny)||1; nx/=l; ny/=l;
    return {n, x, y, r: mine?RING_ME:RING, mine, nx, ny, st: stateOfNode(n)}; });
  const rings = nodes.map(o=>({x0:o.x-o.r-2, x1:o.x+o.r+2, y0:o.y-o.r-2, y1:o.y+o.r+2}));
  rings.push({x0:cx-32, x1:cx+32, y0:cy-32, y1:cy+32});
  // hub label: name under the hub (plus stats on desktop)
  const hubName = nmFit(hub.name, NM_FS1, narrow ? 2*Rx-20 : 240);
  const hubW = Math.max(nmWidth(hubName,NM_FS1), narrow ? 0 : nmWidth(hubStats,NM_FS2));
  const hubBox = {x0:cx-hubW/2, x1:cx+hubW/2, y0:cy+34, y1:cy+34+(narrow?NM_FS1+3:LH)};
  const placed = [hubBox];
  // ring labels
  const labels = nodes.map((o,i)=>{
    const n=o.n, name = nmFit(n.name, NM_FS1, LABEL_MAX);
    const sub = nmFit(n.kind==='phone' ? kNum(n.stats.lookups)+(narrow?'':' lookups')+' · '+kNum(n.stats.blocked)+' refused'
                                       : kNum(n.stats.hits)+' hits · '+kNum(n.stats.hostile)+' hostile', NM_FS2, LABEL_MAX);
    const w = Math.max(nmWidth(name,NM_FS1), nmWidth(sub,NM_FS2));
    const anchor = o.nx > 0.3 ? 'start' : o.nx < -0.3 ? 'end' : 'middle';
    const boxAt = d => { const ax = o.x + o.nx*(o.r+d), ay = o.y + o.ny*(o.r+d);
      const x0 = anchor==='start' ? ax : anchor==='end' ? ax-w : ax-w/2;
      const y0 = o.ny < -0.3 ? ay-LH : o.ny > 0.3 ? ay : ay-LH/2;
      return {x0, x1:x0+w, y0, y1:y0+LH, ax, ay}; };
    let d = GAP, box = boxAt(d), tries = 0;
    while (tries++ < 60 && (rings.some((r,j)=>j!==i && nmHit(box,r)) || placed.some(p=>nmHit(box,p)))) { d += 4; box = boxAt(d); }
    placed.push(box);
    return {o, name, sub, anchor, box, d};
  });
  // draw
  let svg = `<ellipse cx="${cx}" cy="${cy}" rx="${Rx.toFixed(1)}" ry="${Ry.toFixed(1)}" fill="none" stroke="var(--line)" stroke-dasharray="3 5"/>`;
  nodes.forEach(o=>{ svg += `<line class="edge ${o.st==='on'?'live':''}" x1="${cx}" y1="${cy}" x2="${o.x.toFixed(1)}" y2="${o.y.toFixed(1)}"/>`; });
  labels.forEach(L=>{ const o=L.o, b=L.box, col = o.st==='on'?'var(--ok)':o.st==='stale'?'var(--warn)':'var(--bad)';
    const tx = L.anchor==='start' ? b.x0 : L.anchor==='end' ? b.x1 : (b.x0+b.x1)/2;
    const lead = L.d > GAP+10 ? `<line class="lead" x1="${(o.x+o.nx*o.r).toFixed(1)}" y1="${(o.y+o.ny*o.r).toFixed(1)}" x2="${b.ax.toFixed(1)}" y2="${b.ay.toFixed(1)}"/>` : '';
    svg += `<g class="n" data-kind="${o.n.kind}" data-id="${o.n.id}">${lead}<circle class="ring" cx="${o.x.toFixed(1)}" cy="${o.y.toFixed(1)}" r="${o.r}" fill="var(--panel)" stroke="${o.mine?'var(--accent)':'var(--line)'}" stroke-width="${o.mine?2:1.5}"/>
      <circle cx="${o.x.toFixed(1)}" cy="${o.y.toFixed(1)}" r="5" fill="${col}"/>
      <text x="${tx.toFixed(1)}" y="${(b.y0+NM_FS1).toFixed(1)}" text-anchor="${L.anchor}"><title>${esc(o.n.name)}</title>${esc(L.name)}</text>
      <text class="sub" x="${tx.toFixed(1)}" y="${(b.y0+NM_FS1+3+NM_FS2).toFixed(1)}" text-anchor="${L.anchor}">${esc(L.sub)}</text></g>`; });
  svg += `<circle cx="${cx}" cy="${cy}" r="30" fill="var(--panel)" stroke="var(--accent)" stroke-width="2"/><circle cx="${cx}" cy="${cy}" r="8" fill="var(--accent)"/>
    <text x="${cx}" y="${(hubBox.y0+NM_FS1).toFixed(1)}" text-anchor="middle">${esc(hubName)}</text>${narrow?'':`<text class="sub" x="${cx}" y="${(hubBox.y0+NM_FS1+3+NM_FS2).toFixed(1)}" text-anchor="middle">${esc(hubStats)}</text>`}`;
  // fit the viewBox to everything drawn; never upscale past 1:1
  const all = placed.concat(rings), pad = 8;
  const x0 = Math.min(...all.map(b=>b.x0))-pad, x1 = Math.max(...all.map(b=>b.x1))+pad, y0 = Math.min(...all.map(b=>b.y0))-pad, y1 = Math.max(...all.map(b=>b.y1))+pad;
  svgEl.setAttribute('viewBox', `${x0.toFixed(1)} ${y0.toFixed(1)} ${(x1-x0).toFixed(1)} ${(y1-y0).toFixed(1)}`);
  svgEl.style.maxWidth = Math.ceil(x1-x0)+'px';
  svgEl.innerHTML = svg;
  $('#nodes').innerHTML = NET.map(n=>{ const st=stateOfNode(n); const me = n.kind==='phone'&&n.id===MINE; const s=n.stats||{};
    const rows = n.kind==='phone' ? [['lookups',num(s.lookups)],['refused',num(s.blocked)],['feed hits',num(s.feed_hits)],['battery',n.battery!=null?n.battery+'%':'—']] : [['hits',num(s.hits)],['ips',num(s.ips)],['hostile',num(s.hostile)],['refused',num(s.refused)]];
    return `<div class="node ${me?'me':''}" data-kind="${n.kind}" data-id="${n.id}"><div class="nm"><span class="dot ${st}"></span>${nodeIcon(n.kind)} ${esc(n.name)} ${n.owner&&!CREW?'<span class="pill own">'+esc(n.owner)+'</span>':''} ${me?'<span class="pill acc">this phone</span>':'<span class="pill">'+esc(n.kind)+'</span>'}</div>
      <div class="st">${n.kind==='hub'?'this Sentinel':esc(n.hosts||n.model||'')} · ${n.last?ago(n.last)+' ago':'never seen'}${n.status&&n.status!=='active'?' · '+esc(n.status):''}</div>
      <div class="row">${rows.map(r=>'<div><div class="k">'+r[0]+'</div><div class="v">'+r[1]+'</div></div>').join('')}</div></div>`; }).join('');
}
let nmResizeT; window.addEventListener('resize', ()=>{ if(MODE!=='network'||!NET.length) return; clearTimeout(nmResizeT); nmResizeT=setTimeout(renderNetwork,150); });
async function loadNetwork(){ const r=await fetch(location.pathname+'?key='+encodeURIComponent(KEY)+'&fmt=json&view=network'); const d=await r.json(); if(d.error){toast(d.error);return;} NET=d.nodes||[]; renderNetwork(); }

const srcPill = s => ({play:'ok',galaxy:'ok',store:'ok',installer:'',system:'',sideload:'bad',amazon:'warn',other:'warn'})[s]??'';
function stateOf(d){ const age = d.last_seen_ts ? Date.now()/1000-d.last_seen_ts : 1e9; if(d.status!=='active') return ['off', d.status]; if(age>2700) return ['stale','silent '+ago(d.last_seen_ts)]; return [d.guard_on?'on':'off', d.guard_on?'guard on':'guard off']; }

function renderFleet(){
  $('#fleetBadge').textContent = FLEET.length+' device'+(FLEET.length===1?'':'s');
  const behind = REL ? FLEET.filter(d=>d.status==='active'&&appBehind(d)).length : 0;
  $('#fleetMeta').textContent = FLEET.filter(d=>d.status==='active'&&d.guard_on).length+' guarding'+(REL?' · app '+REL.name+' published'+(behind?' · '+behind+' to update':' · all current'):'');
  $('#releaseLine').innerHTML = REL ? `Latest app release <b>${esc(REL.name)}</b> (code ${REL.code}, ${(REL.size/1048576).toFixed(1)} MB, ${esc(REL.published.slice(0,10))}) — phones pull it on their next check-in and ask for one tap to install.${REL.notes?' <span class="hint">'+esc(REL.notes)+'</span>':''}` : 'No phone app release published. Only a phone app built on <span class="mono">hub/device.php</span> uses one (none ships here): its <span class="mono">release.json</span> and APK go in <span class="mono">device_apk_dir</span> (default: <span class="mono">apk/</span> beside the web root).';
  $('#fleet').innerHTML = FLEET.map(d=>{ const [st,lbl]=stateOf(d); const t=d.today||{}; const p=d.posture||{}; const bad=postureFlags(p);
    return `<div class="dev ${d.id===SEL?'sel':''}" data-id="${d.id}">
      <div class="nm"><span class="dot ${st}"></span><span class="t">${esc(d.name)}</span>${d.owner&&!CREW?'<span class="pill own" title="crew member\'s device (their own VPN user)">'+esc(d.owner)+'</span>':''}<span class="pill ${d.status==='active'?'':'bad'}">${esc(lbl)}</span>${bad?'<span class="pill warn">'+bad+' posture flag'+(bad>1?'s':'')+'</span>':''}${appBehind(d)?'<span class="pill acc" title="update to '+esc(REL.name)+' pending on the phone">update pending</span>':''}</div>
      <div class="md">${isAgent(d)?esc(d.os_ver||d.platform)+' · agent '+esc(d.app_ver||'?')+' · <span class="pill acc" title="PW Sentinel agent reports over the VPN; PW Guard on the server filters its DNS">VPN</span>':viaVpn(d)&&!d.android?esc(d.model||'phone')+' · <span class="pill acc" title="no app on the device: PW Guard on the server filters its DNS over the VPN and reports here">VPN guard</span>':esc(d.model||'')+' · Android '+esc(d.android||'?')+' · patch '+esc(d.patch||'?')+' · app '+esc(d.app_ver||'?')}</div>
      <div class="row"><div><div class="k">lookups 24h</div><div class="v">${num(t.lookups)}</div></div><div><div class="k">refused</div><div class="v" style="color:${t.blocked?'var(--bad)':'inherit'}">${num(t.blocked)}</div></div>
        <div><div class="k">feed hits</div><div class="v">${num(t.feed_hits)}</div></div><div><div class="k">battery</div><div class="v">${d.battery!=null?d.battery+'%'+(d.charging?' ⚡':''):'—'}</div></div>
        <div><div class="k">net</div><div class="v">${esc((d.net&&(d.net.type==='wifi'?(d.net.ssid||'wifi'):d.net.type==='vpn'?'VPN '+(d.net.online?'· online':'· away'):(d.net.carrier||d.net.type)))||'—')}</div></div><div><div class="k">seen</div><div class="v">${ago(d.last_seen_ts)}</div></div></div>
    </div>`; }).join('') || '<div class="empty">No phone has enrolled yet. Install the app, open Guard, switch it on.</div>';
}

// [label, good?] — good null = information only (not counted as a flag)
function postureMap(k,v){ return ({lock:['screen lock',v===true],dev_opts:['developer options',!v],adb:['USB debugging',!v],root:['root / test-keys',!v],unknown_sources:['install from unknown sources',!v],play_protect:['Play Protect',v!==false],vpn_always:['always-on VPN',!!v],encrypted:['storage encrypted',v!==false],biometrics:['biometrics',v!==false],patch_age_d:['security patch age',(v|0)<=60],
  // Windows (PW Sentinel agent)
  av:['antivirus',v?null:false],defender_rt:['Defender real-time',v!==false],av_sig_age_d:['virus definitions age',(v|0)<=3],tamper:['tamper protection',v!==false],firewall:['firewall (all profiles)',v===true],bitlocker:['BitLocker (system drive)',v===true],secure_boot:['Secure Boot',v!==false],tpm:['TPM ready',v!==false],
  uac:['UAC',v!==false],smb1:['SMBv1',!v],rdp:['Remote Desktop',null],last_update_d:['days since last update',(v|0)<=45],updates_pending:['updates pending',(v|0)===0],reboot_pending:['restart pending',!v],pw_dns:['PW Guard DNS',v===true],doh_policy:['browser secure DNS blocked',v===true],
  admins:['local administrators',(v|0)<=2],guest:['guest account',!v],autologon:['automatic sign-in',!v],listening:['ports open to the network',null],
  // Linux (pw-sentinel-agent.sh): servers, routers
  security_updates:['security updates pending',(v|0)===0],auto_upgrades:['unattended upgrades',v!==false],ssh_root:['SSH root login',v!=='yes'],ssh_password:['SSH password login',!v],
  fail2ban:['fail2ban',null],apparmor:['AppArmor',v!==false],password_users:['other accounts with a password',null],containers:['containers running',null]})[k]; }
function postureGood(k,v){ const m=postureMap(k,v); return m?m[1]:null; }
function postureFlags(p){ return Object.keys(p||{}).filter(k=>postureGood(k,p[k])===false).length; }
function postureRow(k,v){ const m=postureMap(k,v); if(!m) return `<div class="i"><span class="pill">${esc(k)}</span>${esc(typeof v==='object'?JSON.stringify(v):v)}</div>`;
  const good=m[1]; let val = /_d$/.test(k)? (v|0)+' d' : Array.isArray(v)? v.length+' — '+v.slice(0,6).join(', ') : (v===true?'on':v===false?'off':esc(v));
  return `<div class="i"><span class="dot ${good===null?'stale':good?'on':'off'}"></span>${m[0]} <span class="hint">· ${esc(val)}</span></div>`; }
const isAgent = d => !!d.platform && d.platform!=='android';
// The APK release only applies to phones running the Sentinel app. PCs run the agent (which self-updates from
// sentinel-agent-gw, not from here) and VPN-guard cards run nothing, so neither is "behind" the APK.
const appBehind = d => !!REL && !isAgent(d) && !!d.android && (d.app_code|0) > 0 && (d.app_code|0) < REL.code;

function renderDevice(){
  const d=D.device, s=D.stats||{};
  $('#detail').style.display='block';
  $('#dName').textContent=d.name; $('#pause').textContent = d.status==='active'?'pause':'resume';
  $('#dMeta').textContent=`#${d.id} · ${d.status} · enrolled ${when(d.created_ts)} · ${num(d.events_total)} events total · ip ${d.last_ip||'—'}`;
  $('#dStats').innerHTML=`<div class="s"><div class="n">${num(s.lookups)}</div><div class="l">lookups · ${D.days} d</div></div><div class="s"><div class="n ${s.blocked?'bad':''}">${num(s.blocked)}</div><div class="l">refused</div></div>
    <div class="s"><div class="n ${s.feed_hits?'bad':'ok'}">${num(s.feed_hits)}</div><div class="l">threat-feed hits</div></div><div class="s"><div class="n">${num(s.domains)}</div><div class="l">domains</div></div><div class="s"><div class="n">${num(s.apps)}</div><div class="l">apps talking</div></div>
    <div class="s"><div class="n">${d.apps_count}</div><div class="l">installed</div></div><div class="s"><div class="n ${d.guard_on?'ok':'bad'}">${d.guard_on?'on':'off'}</div><div class="l">guard</div></div>`;
  const sr=D.series||[], mx=Math.max(1,...sr.map(x=>+x.lookups+ +x.blocked));
  $('#spark').innerHTML=sr.map(x=>{const t=+x.lookups+ +x.blocked;return `<div class="b" style="height:${Math.max(3,Math.round(t/mx*100))}%" title="${when(x.h)} · ${x.lookups} lookups · ${x.blocked} refused"><div class="x" style="height:${t?Math.round(+x.blocked/t*100):0}%"></div></div>`}).join('')||'<span class="hint">no traffic in window</span>';
  const p=d.posture||{}; const keys=Object.keys(p);
  $('#posture').innerHTML=keys.length?keys.map(k=>postureRow(k,p[k])).join(''):'<span class="hint">no posture report yet</span>';
  $('#postMeta').textContent=keys.length?postureFlags(p)+' flags':'';
  const n=d.net||{}, g=d.guard||{};
  $('#devKv').innerHTML=[['model',d.model],['system',d.os_ver],['android',viaVpn(d)||isAgent(d)?null:d.android],['security patch',d.patch],[isAgent(d)?'agent':'app',d.app_ver?d.app_ver+(d.app_code?' (code '+d.app_code+')':''):null],['hostname',n.hostname],['local IPs',Array.isArray(n.ips)?n.ips.join(' · '):null],['Wi-Fi',isAgent(d)?n.ssid:null],['VPN',n.vpn_ip?n.vpn_ip+(n.tailnet?' · '+n.tailnet:''):null],['battery',d.battery!=null?d.battery+'%'+(d.charging?' charging':''):null],
    ['network',n.type?n.type+(n.carrier?' · '+n.carrier:'')+(n.ssid?' · '+n.ssid:'')+(n.roaming?' · roaming':'')+(n.metered?' · metered':''):null],['phone ip',n.ip],['seen from',d.last_ip],
    ['guard',g.on!=null?(g.on?'on':'off')+(g.via==='vpn'?' · PW Guard on '+(g.host||'sentinel-gw')+' (over the VPN)':'')+(g.uptime_s?' · up '+ago(Date.now()/1000-g.uptime_s):''):null],['blocklists',Array.isArray(g.lists)&&g.lists.length?g.lists.join(' · '):null],['threat feed',g.feed_count!=null?g.feed_count+' addresses · '+(g.feed_signed?'signature ok':'UNSIGNED')+' · '+ago(g.feed_at)+' ago':null],
    ['VPN node',d.vpn_node?d.vpn_node+' · DNS guarded by PW Guard on the server':null],['rules rev',d.rules_rev],['last seen',when(d.last_seen_ts)],['notes',d.notes]].filter(x=>x[1]!=null&&x[1]!=='').map(x=>`<div class="k">${x[0]}</div><div>${esc(x[1])}</div>`).join('');
  if(d.loc_lat!=null&&d.loc_lon!=null){ const la=+d.loc_lat, lo=+d.loc_lon, dd=0.01;
    $('#locMeta').textContent=`±${d.loc_acc||'?'} m · ${ago(d.loc_at_ts)} ago`;
    $('#locBox').innerHTML=`<iframe class="map" loading="lazy" referrerpolicy="no-referrer" src="https://www.openstreetmap.org/export/embed.html?bbox=${lo-dd},${la-dd},${lo+dd},${la+dd}&layer=mapnik&marker=${la},${lo}"></iframe>
      <div class="pad hint mono">${la.toFixed(5)}, ${lo.toFixed(5)} · <a href="https://www.google.com/maps?q=${la},${lo}" target="_blank" rel="noopener">google maps ↗</a></div>`; }
  else { $('#locMeta').textContent=''; $('#locBox').innerHTML='<div class="empty">location not shared — allow it on the phone\'s Guard tab</div>'; }
  const r=D.rules||{rows:[]};
  $('#ruleMeta').textContent=r.rows.length+' rules · rev '+r.rev+(d.rules_rev===r.rev?' · phone in sync':' · phone has '+(d.rules_rev||'none'));
  $('#rules').innerHTML=r.rows.map(x=>`<tr><td><span class="pill ${x.device_id?'':'acc'}">${x.device_id?'this phone':'every device'}</span></td><td>${esc(x.kind)}</td><td class="mono">${esc(x.value)}</td><td class="hint">${esc(x.why||'')}</td><td>${ago(x.added)} ago</td><td><button class="t sm" data-ruledel="${x.id}">remove</button></td></tr>`).join('')||'<tr><td colspan=6 class="hint">no rules pushed yet</td></tr>';
  renderPolicy(d); renderTrust(d);
  renderTabs(); renderAi();
}
function dur(s){ s=Math.max(0,s|0); const d=Math.floor(s/86400), h=Math.floor(s%86400/3600), m=Math.floor(s%3600/60); return d?d+'d '+h+'h':h?h+'h '+m+'m':(m||1)+'m'; }
function renderMode(d){
  const mode=d.mode||'enforce', auto=d.auto_enforce!==0;
  let sub;
  if(mode==='monitor') sub = !auto ? 'observing — held in monitor (auto-enforce off)' : (d.enforce_in_s>0 ? 'observing — auto-enforces in '+dur(d.enforce_in_s) : 'observing — enforces on the next check-in');
  else sub = 'enforcing the policy below'+(d.enforced_at_ts?' · since '+when(d.enforced_at_ts):'');
  $('#modeBox').innerHTML = `<div style="display:flex;gap:12px;align-items:center;flex-wrap:wrap">
    <span class="seg" id="devModeSeg"><button data-devmode="monitor" class="${mode==='monitor'?'on':''}">Monitor</button><button data-devmode="enforce" class="${mode==='enforce'?'on':''}">Enforce</button></span>
    <span class="badge ${mode==='monitor'?'observe':'enforce'}">${esc(mode)}</span>
    <label class="ctl" style="text-transform:none;letter-spacing:0"><input type="checkbox" id="autoEnforce" ${auto?'checked':''}> auto-enforce after ${ENFORCE_AFTER_H} h</label>
    <span class="hint">${sub}</span></div>`;
}
// 068: trust tier — tags this device's VPN node; access follows the tag (vpn/policy.example.hujson)
const TIERS={trusted:'everything the owner\'s own devices reach + admin',member:'PW Guard DNS, agent gateway, the intranet page',guest:'PW Guard DNS only (ephemeral)',quarantine:'nothing — cut off now'};
function renderTrust(d){
  const has = d.trust!==undefined;                       // column exists = the schema has trust tiers
  $('#trustPanel').style.display = (has && d.vpn_node && !CREW) ? 'block' : 'none'; if(!has||!d.vpn_node||CREW) return;
  const want=d.trust||'untiered', got=d.trust_applied||null;
  $('#trustMeta').textContent = got ? 'node carries tag:'+got : 'untiered — access by the VPN control server user';
  $('#trustBox').innerHTML = `<div style="display:flex;gap:12px;align-items:center;flex-wrap:wrap">
    <span class="seg" id="trustSeg">${['untiered','trusted','member','guest','quarantine'].map(t=>`<button data-tier="${t}" class="${want===t?'on':''}" title="${esc(TIERS[t]||'keeps its user/group access')}">${t}</button>`).join('')}</span>
    ${got&&got!==want?'<span class="pill warn">applied: '+esc(got)+'</span>':''}
    <span class="hint">${esc(d.trust_note|| (TIERS[want]||'keeps its VPN control server user/group access') )}${d.trust_applied_at_ts?' · since '+when(d.trust_applied_at_ts):''}</span>
    <button class="t sm" id="trustSync" title="re-apply the tag now">re-apply</button></div>`;
}
function renderPolicy(d){
  $('#pushKey').style.display = (isAgent(d) && /exe\//.test(d.app_ver||'')) ? '' : 'none';   // 066: Windows exe agents only
  const show = isAgent(d) || !!d.policy_state;
  $('#policyPanel').style.display = show ? 'block' : 'none'; if(!show) return;
  renderMode(d);
  const eff=d.policy||{}, over=d.policy_over||{}, st=d.policy_state||{};
  const stPill = s => !s?'<span class="hint">not reported yet</span>':'<span class="pill '+({ok:'ok',applied:'acc',failed:'bad',off:''})[s.split(':')[0]]+'">'+esc(s)+'</span>';
  const fails = Object.values(st).filter(s=>String(s).startsWith('failed')).length;
  $('#policyMeta').textContent = Object.keys(st).length ? (fails?fails+' failing':'all holding') : 'waiting for the agent';
  $('#policy').innerHTML = Object.entries(POLICY_ITEMS).map(([k,it])=>`<tr><td><b>${esc(it.label)}</b><br><span class="hint">${esc(it.hint)}</span></td>
    <td><label class="ctl"><input type="checkbox" data-pol="${k}" ${eff[k]?'checked':''}> ${eff[k]?'enforce':'leave alone'}</label> ${k in over?'<span class="pill">this device</span>':'<span class="hint">default</span>'}</td>
    <td>${stPill(st[k])}</td><td>${k in over?'<button class="t sm" data-poldef="'+k+'">use default</button>':''}</td></tr>`).join('')
    + `<tr><td><b>Check-in every</b><br><span class="hint">minutes between reports (5–60)</span></td><td><input class="t" id="polEvery" style="width:70px" value="${Math.round((eff.report_s||900)/60)}"> min ${'report_s' in over?'<span class="pill">this device</span>':'<span class="hint">default</span>'}</td><td>${stPill(st.report_s?'ok':'')}</td><td><button class="t sm" id="polEverySave">save</button></td></tr>`;
}
function match(q, ...f){ q=q.toLowerCase(); return !q || f.some(x=>(x||'').toString().toLowerCase().includes(q)); }
let RF_KIND='', rfMap=null, rfLayer=null;
function ensureRfMap(){
  if(rfMap || typeof L==='undefined') return;
  rfMap = L.map('rfMap', {attributionControl:false, zoomControl:true}).setView([39,-120], 4);
  L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {maxZoom:19}).addTo(rfMap);
  rfLayer = L.layerGroup().addTo(rfMap);
}
const rfColor = k => k==='wifi'?'#00e5ff':k==='bt'?'#b563d8':'#1affc6';
function renderRf(){
  const all = (D&&D.rf)||[], rows = RF_KIND? all.filter(r=>r.kind===RF_KIND) : all;
  const st = (D&&D.rf_stats)||{};
  $('#rfMeta').textContent = `${st.wifi||0} WiFi · ${st.bt||0} Bluetooth · ${st.nfc||0} NFC · ${st.located||0} located`;
  $('#rf').innerHTML = rows.map(r=>`<tr><td><span class="pill" style="border-color:${rfColor(r.kind)};color:${rfColor(r.kind)}">${esc(r.kind)}</span></td>
    <td class="mono">${esc(r.ident)}</td><td>${esc(r.label||'')}</td>
    <td>${r.rssi!=null?'<span class="sc '+(r.rssi>-60?'lo':'z')+'">'+r.rssi+' dBm</span>':'—'}${r.channel?' <span class="hint">ch '+r.channel+'</span>':''}</td>
    <td class="hint">${esc(r.extra||'')}${r.vendor?' · '+esc(r.vendor):''}${r.source==='auto'?' · auto':''}</td>
    <td>${r.lat!=null?'<a href="https://www.google.com/maps?q='+r.lat+','+r.lon+'" target="_blank" rel="noopener" class="mono">'+r.lat.toFixed(5)+','+r.lon.toFixed(5)+'</a>':'<span class="hint">—</span>'}</td>
    <td>${num(r.hits)}</td><td>${ago(r.last_seen)}</td></tr>`).join('')||'<tr><td colspan=8 class="hint">no RF captured yet — start a scan on the phone\'s Recon screen</td></tr>';
  if(rfMap){ rfLayer.clearLayers(); const pts=[];
    rows.filter(r=>r.lat!=null).forEach(r=>{ const m=L.circleMarker([r.lat,r.lon],{radius:6,color:rfColor(r.kind),weight:2,fillOpacity:.5});
      m.bindPopup(`<b>${esc(r.label||r.ident)}</b><br>${esc(r.kind)} ${r.rssi!=null?r.rssi+' dBm':''}<br><span style="font-family:monospace">${esc(r.ident)}</span>`); rfLayer.addLayer(m); pts.push([r.lat,r.lon]); });
    if(pts.length){ try{ rfMap.fitBounds(pts, {padding:[30,30], maxZoom:17}); }catch(e){} }
  }
}
function sevPill(n){ return n>=3?'<span class="pill bad">high</span>':n>=2?'<span class="pill warn">medium</span>':'<span class="pill">low</span>'; }
function renderAi(){
  const ai = (D&&D.ai)||{analysis:[],recs:[],auto:false};
  const auto = document.getElementById('aiAuto'); if(auto) auto.checked = !!ai.auto;
  $('#fullIntel').href = 'intel.php?key=' + encodeURIComponent(KEY);
  $('#aiAnalysis').innerHTML = (ai.analysis||[]).map(l=>`<div class="hint" style="color:var(--ink);margin:2px 0">${esc(l)}</div>`).join('') || '<div class="hint">No analysis yet — this phone has not reported enough.</div>';
  $('#aiRecs').innerHTML = (ai.recs||[]).map(r=>`<tr><td>${sevPill(r.severity)}</td>
    <td><span class="pill ${r.kind==='app'?'warn':'acc'}">${esc(r.kind)}</span> <span class="mono">${esc(r.target)}</span></td>
    <td class="hint">${esc(r.reason||'')}</td>
    <td>${r.status==='pending'?'<span class="hint">pending</span>':'<span class="pill '+(r.status==='applied'?'ok':'')+'">'+esc(r.status)+(r.decided_by==='auto'?' · auto':'')+'</span>'}</td>
    <td>${r.status==='pending'?'<button class="t sm ok" data-aiapply="'+r.id+'">apply</button> <button class="t sm" data-aidismiss="'+r.id+'">dismiss</button>':''}</td></tr>`).join('') || '<tr><td colspan=5 class="hint">no recommendations — nothing stands out</td></tr>';
}
function renderTabs(){
  const q=$('#q').value.trim();
  $('#domains').innerHTML=(D.top_domains||[]).filter(x=>match(q,x.domain,x.app_list)).map(x=>`<tr><td class="mono">${esc(x.domain)}</td><td>${num(x.lookups)}</td><td>${+x.blocked?'<span class="sc hi">'+num(x.blocked)+'</span>':'<span class="sc z">0</span>'}</td>
    <td><span class="u hint" title="${esc(x.app_list)}">${esc(x.app_list)}</span></td><td class="mono hint">${esc(x.dst||'')}</td><td>${ago(x.last)}</td><td><button class="t sm" data-block="${esc(x.domain)}">block</button></td></tr>`).join('')||'<tr><td colspan=7 class="hint">nothing in this window</td></tr>';
  $('#apps').innerHTML=(D.top_apps||[]).filter(x=>match(q,x.app,x.label)).map(x=>`<tr><td><b>${esc(x.label||x.app)}</b><br><span class="hint mono">${esc(x.app)}</span></td><td><span class="pill ${srcPill(x.source)}">${esc(x.source)}</span></td><td>${num(x.lookups)}</td><td>${+x.blocked?'<span class="sc hi">'+num(x.blocked)+'</span>':'<span class="sc z">0</span>'}</td><td>${num(x.domains)}</td><td>${ago(x.last)}</td><td><button class="t sm" data-blockapp="${esc(x.app)}">block app</button></td></tr>`).join('')||'<tr><td colspan=7 class="hint">nothing in this window</td></tr>';
  $('#blocked').innerHTML=(D.blocked||[]).filter(x=>match(q,x.domain,x.app,x.why)).map(x=>`<tr><td>${when(x.t)}</td><td class="mono hint">${esc(x.app||'')}</td><td class="mono">${esc(x.domain||x.dst||'')}</td><td><span class="chip ${x.action==='feed'?'b':'t'}">${esc(x.action||'')}</span></td><td class="hint">${esc(x.why||'')}</td><td>${num(x.n)}</td></tr>`).join('')||'<tr><td colspan=6 class="hint">nothing refused in this window</td></tr>';
  $('#inv').innerHTML=(D.apps||[]).filter(x=>match(q,x.pkg,x.label,x.source)).map(x=>`<tr class="${x.removed?'rm':''}"><td><b>${esc(x.label||'')}</b></td><td class="mono hint">${esc(x.pkg)}</td><td class="hint">${esc(x.ver||'')}</td><td><span class="pill ${srcPill(x.source)}">${esc(x.source)}</span></td><td class="hint">${x.first_install?when(x.first_install):''}</td><td class="hint">${x.last_update?when(x.last_update):''}</td><td>${num(x.lookups)}</td><td>${+x.blocked?'<span class="sc hi">'+num(x.blocked)+'</span>':'<span class="sc z">0</span>'}</td><td>${x.removed?'<span class="hint">removed '+ago(x.removed)+' ago</span>':'<button class="t sm" data-blockapp="'+esc(x.pkg)+'">block app</button>'}</td></tr>`).join('')||'<tr><td colspan=9 class="hint">no inventory yet — it arrives with the first full report</td></tr>';
  $('#log').innerHTML=(D.events||[]).filter(x=>match(q,x.kind,x.why,x.detail)).map(x=>`<tr><td>${when(x.t)}</td><td><span class="chip">${esc(x.kind)}</span></td><td>${esc(x.why||x.action||'')}</td><td class="hint"><span class="u" style="max-width:640px" title="${esc(x.detail||'')}">${esc(x.detail||'')}</span></td></tr>`).join('')||'<tr><td colspan=4 class="hint">no events</td></tr>';
}
async function loadFleet(){ const r=await fetch(location.pathname+'?key='+encodeURIComponent(KEY)+'&fmt=json&view=fleet'); const d=await r.json(); if(d.error){toast('load failed: '+d.error);return;} FLEET=d.devices||[]; REL=d.release||null; renderFleet(); if(!SEL&&FLEET.length) SEL=FLEET[0].id; if(SEL&&MODE!=='network') loadDevice(); if(MODE==='network') loadNetwork(); }
let FOCUS_TAB = new URLSearchParams(location.search).get('tab') || '';
function focusTab(name){ const btn=document.querySelector('.tabs button[data-tab="'+name+'"]'); if(btn) btn.click(); }
async function loadDevice(){ if(!SEL) return; const r=await fetch(location.pathname+'?key='+encodeURIComponent(KEY)+'&fmt=json&view=device&id='+SEL+'&days='+$('#days').value); const d=await r.json(); if(d.error){toast(d.error);return;} D=d; renderDevice(); if(!MINE) history.replaceState(null,'',location.pathname+'?key='+encodeURIComponent(KEY)+'&id='+SEL); }
$('#days').addEventListener('change',loadDevice);
document.getElementById('aiAuto').addEventListener('change',async e=>{ const r=await act({action:'ai_auto',device_id:SEL,on:e.target.checked?1:''}); toast(r.ok?(e.target.checked?'auto-apply on':'auto-apply off'):'failed'); loadDevice(); });
$('#q').addEventListener('input',()=>D&&renderTabs());
document.addEventListener('change',async e=>{
  if(e.target.id==='autoEnforce'){ const r=await act({action:'auto_enforce',id:SEL,on:e.target.checked?1:''}); toast(r.ok?(e.target.checked?'auto-enforce on':'held in monitor'):r.err); loadDevice(); return; }
  const c=e.target.closest('[data-pol]'); if(!c) return; const r=await act({action:'policy',id:SEL,item:c.dataset.pol,value:c.checked?'1':'0'}); toast(r.ok?'policy saved — the agent applies it on its next check-in':r.err); loadDevice(); });
async function mintQr(){
  const out=$('#qrOut'); out.innerHTML='<div class="empty">generating…</div>';
  const sel=$('#qrTrust');
  const r=await act({action:'enrol_qr', trust: sel?sel.value:'member'});
  if(!r.ok || !r.svg_join){ out.innerHTML='<div class="empty">'+esc(r.err||'could not make a code')+'</div>'; return; }
  $('#qrBox').dataset.minted='1';
  out.innerHTML='<div class="qrwrap">'
    + '<figure>'+r.svg_join+'<figcaption><b>Point the phone\'s camera at this.</b> Android offers '
    + '<b>PW Sentinel</b>, which takes the code off the link, enrols and appears in the fleet on its first '
    + 'report. Open the <b>Guard</b> tab afterwards and turn protection on.</figcaption></figure>'
    + '<figure>'+r.svg_code+'<figcaption><b>The code on its own.</b> For a phone with no Sentinel yet, or '
    + 'any reader that only copies text: scan, then paste it into the app\'s key field.</figcaption>'
    + '<div class="qrkey mono">'+esc(r.code)+'</div></figure></div>';
}

document.addEventListener('click',async e=>{
  const seg=e.target.closest('#modeSeg button'); if(seg){ setMode(seg.dataset.mode); return; }
  const trb=e.target.closest('#trustSeg button'); if(trb){ if(trb.dataset.tier==='quarantine' && !confirm('Quarantine cuts this device off the VPN now. Continue?')) return; const r=await act({action:'trust',id:SEL,tier:trb.dataset.tier}); toast(r.ok?('trust: '+(r.applied||'untiered')+(r.note?' — '+r.note:'')):r.err); loadDevice(); return; }
  if(e.target.id==='trustSync'){ const r=await act({action:'trust_sync',id:SEL}); toast(r.ok?('re-applied: '+(r.applied||'untiered')):r.err); loadDevice(); return; }
  const dm=e.target.closest('#devModeSeg button'); if(dm){ const r=await act({action:'mode',id:SEL,mode:dm.dataset.devmode}); toast(r.ok?('mode: '+r.mode+(r.mode==='monitor'?' — observing, changes nothing':' — enforces on next check-in')):r.err); loadDevice(); return; }
  const nd=e.target.closest('.node, .netmap .n'); if(nd){ if(nd.dataset.kind==='phone'){ SEL=+nd.dataset.id; setMode(MINE?'mine':'fleet'); renderFleet(); loadDevice(); } else if(CREW){ return; } else if(nd.dataset.kind==='site'||nd.dataset.kind==='honeypot'){ location.href='sites.php?key='+encodeURIComponent(KEY); } else { location.href='index.php?key='+encodeURIComponent(KEY); } return; }
  const aa=e.target.closest('[data-aiapply]'); if(aa){ const r=await act({action:'ai_apply',device_id:SEL,rec:aa.dataset.aiapply}); toast(r.ok?'applied — domain blocked on this phone':'failed'); loadDevice(); return; }
  const ad=e.target.closest('[data-aidismiss]'); if(ad){ const r=await act({action:'ai_dismiss',device_id:SEL,rec:ad.dataset.aidismiss}); toast(r.ok?'dismissed':'failed'); loadDevice(); return; }
  const card=e.target.closest('.dev'); if(card){ SEL=+card.dataset.id; renderFleet(); loadDevice(); return; }
  const tb=e.target.closest('.tabs button'); if(tb){ document.querySelectorAll('.tabs button').forEach(b=>b.classList.toggle('on',b===tb)); document.querySelectorAll('.tab').forEach(t=>t.classList.toggle('on',t.id==='tab-'+tb.dataset.tab)); if(tb.dataset.tab==='rf'){ ensureRfMap(); setTimeout(()=>{ if(rfMap) rfMap.invalidateSize(); renderRf(); }, 60); } return; }
  const rs=e.target.closest('#rfSeg button'); if(rs){ RF_KIND=rs.dataset.rf; document.querySelectorAll('#rfSeg button').forEach(b=>b.classList.toggle('on',b===rs)); renderRf(); return; }
  const b=e.target.closest('button'); if(!b) return;
  if(b.id==='enrolHelp'){ const x=$('#enrolBox'); x.style.display=x.style.display==='none'?'block':'none'; }
  else if(b.id==='enrolQr'){ const x=$('#qrBox'); const show=x.style.display==='none'; x.style.display=show?'block':'none'; if(show && !x.dataset.minted) mintQr(); }
  else if(b.id==='qrNew'){ mintQr(); }
  else if(b.id==='vpnAdd'){ const node=prompt('VPN node name (as in the VPN admin, e.g. office-tablet)'); if(!node) return; const name=prompt('Name for its card', node); if(name===null) return; const r=await act({action:'vpn_add',node:node.trim(),name:name.trim()}); toast(r.ok?'added — PW Guard reports its DNS into card #'+r.id+' within a minute':r.err); if(r.ok){ SEL=r.id; } loadFleet(); }
  else if(b.dataset.poldef){ const r=await act({action:'policy',id:SEL,item:b.dataset.poldef,value:'default'}); toast(r.ok?'back to the default — applies on the next check-in':r.err); loadDevice(); }
  else if(b.id==='polEverySave'){ const m=parseInt($('#polEvery').value,10); if(!(m>=5&&m<=60)){ toast('5 to 60 minutes'); return; } const r=await act({action:'policy',id:SEL,item:'report_s',value:m*60}); toast(r.ok?'saved — takes effect after the next check-in':r.err); loadDevice(); }
  else if(b.id==='vpnnode'){ const n=prompt('VPN node name for this phone (as in the VPN admin, e.g. a-phone). Empty unlinks.', D.device.vpn_node||''); if(n!==null){ const r=await act({action:'vpn_node',id:SEL,node:n.trim()}); toast(r.ok?(n.trim()?'linked to VPN node '+n.trim()+' — PW Guard reports its DNS here; turn the app\'s own Guard off':'unlinked'):r.err); loadFleet(); } }
  else if(b.id==='rename'){ const n=prompt('Name this device', D.device.name); if(n){ const r=await act({action:'rename',id:SEL,name:n}); toast(r.ok?'renamed':r.err); loadFleet(); } }
  else if(b.id==='pause'){ const s=D.device.status==='active'?'paused':'active'; const r=await act({action:'status',id:SEL,status:s}); toast(r.ok?s:r.err); loadFleet(); }
  else if(b.id==='pushKey'){ const v=prompt('Dashboard or crew key to hand this PC (stored service-side on its next check-in, within 15 min):'); if(!v) return; const r=await act({action:'push_key',id:SEL,value:v.trim()}); toast(r.ok?'queued — the agent picks it up on its next check-in':(r.err||'rejected')); }
  else if(b.id==='rotate'){ if(!confirm('Rotate this device\'s key? The phone will be signed out of reporting until it re-enrols with the dashboard key.')) return; const r=await act({action:'key',id:SEL}); toast(r.ok?'key rotated — the phone re-enrols on its own':r.err); loadFleet(); }
  else if(b.id==='purge'){ if(!confirm('Delete every event and the app inventory for this device?')) return; const r=await act({action:'purge',id:SEL}); toast(r.ok?'purged':r.err); loadFleet(); }
  else if(b.id==='forget'){ if(!confirm('Remove this device and all its data?')) return; const r=await act({action:'forget',id:SEL}); toast(r.ok?'forgotten':r.err); SEL=0; $('#detail').style.display='none'; loadFleet(); }
  else if(b.id==='rAdd'){ const r=await act({action:'rule_add',device_id:$('#rAll').checked?0:SEL,kind:$('#rKind').value,value:$('#rValue').value,why:$('#rWhy').value}); toast(r.ok?'rule added — pushed on next check-in':(r.err||'rejected')); if(r.ok){$('#rValue').value='';$('#rWhy').value='';} loadDevice(); }
  else if(b.dataset.ruledel){ const r=await act({action:'rule_del',id:b.dataset.ruledel}); toast(r.ok?'rule removed':r.err); loadDevice(); }
  else if(b.dataset.block){ const r=await act({action:'rule_add',device_id:SEL,kind:'domain',value:b.dataset.block,why:'from the Devices page'}); toast(r.ok?'blocking '+b.dataset.block+' on this phone':(r.err||'rejected')); loadDevice(); }
  else if(b.dataset.blockapp){ if(!confirm('Refuse every lookup from '+b.dataset.blockapp+' on this phone? Apps that only use hard-coded addresses will still get through.')) return; const r=await act({action:'rule_add',device_id:SEL,kind:'app',value:b.dataset.blockapp,why:'from the Devices page'}); toast(r.ok?'blocking app':(r.err||'rejected')); loadDevice(); }
});
const root=document.documentElement, tk='pw-sentinel-theme';
try{ const t=localStorage.getItem(tk); if(t) root.dataset.theme=t; }catch(e){}
$('#themeBtn').onclick=()=>{ root.dataset.theme=root.dataset.theme==='light'?'dark':'light'; try{localStorage.setItem(tk,root.dataset.theme);}catch(e){} };
$('#modeSeg').style.display='inline-flex';
if (MINE) setMode('mine'); else { $('#modeSeg').querySelector('[data-mode=mine]').textContent='Phones'; setMode('fleet'); }
loadFleet(); setInterval(()=>{ loadFleet(); }, 60000);
</script>
</body>
</html>

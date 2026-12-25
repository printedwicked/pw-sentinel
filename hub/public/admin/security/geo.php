<?php
/**
 * PW Sentinel — geographic rules admin (table sec_geo_rules).
 *
 * Token-gated and FAILS CLOSED exactly like index.php: blank token denies
 * everyone, a wrong key is a plain 404. This directory is the auto-prepend
 * skip_prefix, so the page is neither logged nor enforced against.
 *
 * Open:   /admin/security/geo.php?key=YOURTOKEN
 * List:   /admin/security/geo.php?key=...&fmt=json
 * Act:    POST key=...&fmt=action&action=add|toggle|delete&...
 *
 * Rules are geography -> action on INBOUND traffic to our own origin. They
 * never identify a person and are never joined to anyone's identity. Enforced
 * in sec/geo.php + seclog.php with every exemption a normal block has.
 */

if (!function_exists('sec_cfg')) {
    require_once __DIR__ . '/../../includes/sec/lib.php';
}
require_once __DIR__ . '/../../includes/sec/geo.php';
$cfg = sec_cfg();

/* ---- gate (fail closed) --------------------------------------------------- */
// 065: the dashboard token passes; a crew key (pwc_…) is sent to the Devices page; anyone else 404s.
if (!function_exists('sec_dash_gate')) { require_once __DIR__ . '/../../includes/sec/devices.php'; }
$ACTOR = sec_dash_gate($cfg);
$given = (string)($_REQUEST['key'] ?? '');
header('X-Robots-Tag: noindex, nofollow');
header('Referrer-Policy: no-referrer');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');

$db   = sec_db();
$mode = ($cfg['mode'] ?? 'observe') === 'enforce' ? 'enforce' : 'observe';
$h = static fn($s) => htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8');

/* ---- actions (POST fmt=action) ------------------------------------------- */
if (($_POST['fmt'] ?? '') === 'action') {
    header('Content-Type: application/json');
    if (!$db) { echo json_encode(['ok' => false, 'err' => 'no database connection']); exit; }
    $act = (string) ($_POST['action'] ?? '');
    try {
        if ($act === 'add') {
            $in = [
                'scope'    => (string) ($_POST['scope'] ?? ''),
                'action'   => (string) ($_POST['rule_action'] ?? ''),
                'code'     => (string) ($_POST['code'] ?? ''),
                'lat'      => $_POST['lat'] ?? null,
                'lon'      => $_POST['lon'] ?? null,
                'radius_m' => $_POST['radius_m'] ?? null,
                'label'    => (string) ($_POST['label'] ?? ''),
                'note'     => (string) ($_POST['note'] ?? ''),
                'enabled'  => isset($_POST['enabled']) ? (int) $_POST['enabled'] : 1,
            ];
            echo json_encode(sec_geo_add($db, $in, 'dashboard'));
            exit;
        }
        if ($act === 'toggle') {
            $id = (int) ($_POST['id'] ?? 0);
            $on = (int) ($_POST['enabled'] ?? 0) === 1;
            echo json_encode(['ok' => $id > 0 && sec_geo_set_enabled($db, $id, $on)]);
            exit;
        }
        if ($act === 'delete') {
            $id = (int) ($_POST['id'] ?? 0);
            echo json_encode(['ok' => $id > 0 && sec_geo_delete($db, $id)]);
            exit;
        }
    } catch (\Throwable $e) {
        echo json_encode(['ok' => false, 'err' => 'action failed']);
        exit;
    }
    echo json_encode(['ok' => false, 'err' => 'bad action']);
    exit;
}

/* ---- list (GET fmt=json) -------------------------------------------------- */
if (($_GET['fmt'] ?? '') === 'json') {
    header('Content-Type: application/json');
    header('Cache-Control: no-store');
    echo json_encode([
        'ok'    => true,
        'mode'  => $mode,
        'rules' => $db ? sec_geo_list($db) : [],
    ], JSON_UNESCAPED_SLASHES);
    exit;
}

$__sv = (int) @filemtime(__DIR__ . '/sentinel.css');
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Geo rules — PW Sentinel</title>
<meta name="robots" content="noindex, nofollow">
<link rel="stylesheet" href="/admin/security/sentinel.css?v=<?= $__sv ?>">
<style>
  :root{ --accent:#b563d8; --glow:181,99,216; }
  body{margin:0;background:#0a0b12;color:#d7d7e0;font:14px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
  .wrap{max-width:1040px;margin:0 auto;padding:22px 18px 70px}
  a{color:var(--accent)}
  h1{font-size:20px;margin:0 0 2px} .sub{color:#8a8aa0;font-size:12.5px;margin:0 0 16px}
  .bar{display:flex;gap:14px;align-items:center;flex-wrap:wrap;margin-bottom:14px;font-size:13px}
  .mode{font-family:ui-monospace,monospace;font-size:11px;letter-spacing:.1em;text-transform:uppercase;padding:3px 8px;border-radius:4px}
  .mode.observe{background:rgba(231,181,73,.14);color:#e7b549;border:1px solid rgba(231,181,73,.35)}
  .mode.enforce{background:rgba(229,99,95,.14);color:#ff8a86;border:1px solid rgba(229,99,95,.4)}
  .card{background:#11131d;border:1px solid #212433;border-radius:10px;padding:16px;margin:0 0 16px}
  .card h2{font-size:14px;margin:0 0 12px;color:#cfcfe0}
  label.f{display:block;font-size:12px;color:#9a9ab0;margin:0 0 3px}
  .row{display:flex;gap:12px;flex-wrap:wrap;align-items:flex-end}
  .row > div{flex:1 1 150px;min-width:130px}
  select,input[type=text],input[type=number]{width:100%;box-sizing:border-box;background:#0b0c15;border:1px solid #2a2e40;color:#e3e3ee;border-radius:6px;padding:7px 8px;font:13px/1.3 inherit}
  .hide{display:none}
  button{background:#1c2030;border:1px solid #333a52;color:#d7d7e0;border-radius:6px;padding:7px 12px;font:13px inherit;cursor:pointer}
  button:hover{border-color:var(--accent)}
  button.primary{background:color-mix(in srgb,var(--accent) 22%,#141626);border-color:var(--accent);color:#fff}
  button.danger{border-color:#5b2a2a;color:#ff8a86}
  button.lockdown{border-color:#6a2626;color:#ff8a86;background:rgba(229,99,95,.08)}
  table{width:100%;border-collapse:collapse;font-size:13px;margin-top:4px}
  th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #1d2030;vertical-align:top}
  th{color:#8a8aa0;font-weight:600;font-size:11.5px;text-transform:uppercase;letter-spacing:.06em}
  td.mono,.mono{font-family:ui-monospace,monospace}
  .badge{display:inline-block;padding:2px 7px;border-radius:4px;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.04em}
  .badge.block{background:rgba(229,99,95,.16);color:#ff8a86}
  .badge.tarpit{background:rgba(46,196,182,.16);color:#2ec4b6}
  .badge.watch{background:rgba(231,181,73,.16);color:#e7b549}
  .badge.allow{background:rgba(57,135,229,.16);color:#7fb2f0}
  .off{opacity:.45}
  .note{color:#8a8aa0;font-size:12px}
  .caveat{background:rgba(231,181,73,.07);border:1px solid rgba(231,181,73,.25);border-radius:8px;padding:12px 14px;font-size:12.5px;color:#cfc9b0}
  .caveat b{color:#e7b549}
  .msg{min-height:18px;font-size:12.5px;margin:8px 0 0}
  .msg.ok{color:#2ec4b6} .msg.err{color:#ff8a86}
</style>
</head>
<body>
<div class="wrap">
  <h1>Geographic rules</h1>
  <p class="sub">Regulate inbound traffic to the origin by territory — continent down to a radius on the map. Rules are <b>geography&nbsp;&rarr;&nbsp;action</b>; they are never tied to a person's identity.</p>

  <div class="bar">
    <a id="backLink" href="#">&larr; dashboard</a>
    <span>Sentinel mode:</span>
    <span class="mode <?= $mode ?>"><?= $mode ?></span>
    <span class="note"><?= $mode === 'enforce'
        ? 'rules refuse traffic now.'
        : 'observe mode — matches are logged as “would block”, nothing is refused yet. Flip <span class="mono">mode</span> to <span class="mono">enforce</span> in <span class="mono">config.php</span> to make rules bite.' ?></span>
  </div>

  <div class="card">
    <h2>Add a rule</h2>
    <div class="row">
      <div>
        <label class="f" for="scope">Scope</label>
        <select id="scope">
          <option value="country">Country</option>
          <option value="continent">Continent</option>
          <option value="region">Region / state</option>
          <option value="city">City</option>
          <option value="area">Area (lat/lon + radius)</option>
          <option value="global">Everything (all traffic)</option>
        </select>
      </div>

      <div data-for="continent" class="hide">
        <label class="f" for="f_continent">Continent</label>
        <select id="f_continent">
          <option value="AF">Africa (AF)</option>
          <option value="AN">Antarctica (AN)</option>
          <option value="AS">Asia (AS)</option>
          <option value="EU">Europe (EU)</option>
          <option value="NA">North America (NA)</option>
          <option value="OC">Oceania (OC)</option>
          <option value="SA">South America (SA)</option>
        </select>
      </div>
      <div data-for="country" class="hide">
        <label class="f" for="f_country">Country (ISO-2)</label>
        <input type="text" id="f_country" maxlength="2" placeholder="e.g. RU, CN, BR" style="text-transform:uppercase">
      </div>
      <div data-for="region" class="hide">
        <label class="f" for="f_region">Region / state name</label>
        <input type="text" id="f_region" maxlength="64" placeholder="Cloudflare spelling, e.g. Ontario">
      </div>
      <div data-for="city" class="hide">
        <label class="f" for="f_city">City name</label>
        <input type="text" id="f_city" maxlength="64" placeholder="Cloudflare spelling, e.g. Toronto">
      </div>
      <div data-for="area" class="hide"><label class="f" for="f_lat">Centre latitude</label><input type="number" id="f_lat" step="0.00001" placeholder="51.5074"></div>
      <div data-for="area" class="hide"><label class="f" for="f_lon">Centre longitude</label><input type="number" id="f_lon" step="0.00001" placeholder="-0.1278"></div>
      <div data-for="area" class="hide"><label class="f" for="f_radius">Radius (metres)</label><input type="number" id="f_radius" min="1" max="5000000" placeholder="2000"></div>

      <div>
        <label class="f" for="rule_action">Action</label>
        <select id="rule_action">
          <option value="watch">Watch (log only, trial)</option>
          <option value="block">Block (429)</option>
          <option value="tarpit">Tarpit (hold &amp; drip)</option>
          <option value="allow">Allow (carve-out)</option>
        </select>
      </div>
    </div>
    <div class="row" style="margin-top:12px">
      <div style="flex:2 1 260px"><label class="f" for="f_label">Label (optional)</label><input type="text" id="f_label" maxlength="120" placeholder="e.g. Continental Europe"></div>
      <div style="flex:2 1 260px"><label class="f" for="f_note">Note (optional)</label><input type="text" id="f_note" maxlength="190" placeholder="why this rule exists"></div>
      <div style="flex:0 0 auto"><button class="primary" id="addBtn">Add rule</button></div>
    </div>
    <p class="msg" id="addMsg"></p>
  </div>

  <div class="card">
    <h2>Current rules</h2>
    <table>
      <thead><tr><th>Territory</th><th>Action</th><th>Hits</th><th>Last hit</th><th>Note</th><th></th><th></th></tr></thead>
      <tbody id="rules"><tr><td colspan="7" class="note">loading…</td></tr></tbody>
    </table>
  </div>

  <div class="card" style="display:flex;gap:14px;align-items:center;flex-wrap:wrap">
    <div style="flex:1 1 320px">
      <h2 style="margin:0 0 4px">“Everything” lockdown</h2>
      <p class="note" style="margin:0">One global rule that applies your chosen action to <b>all</b> inbound traffic at once — your own trusted networks, the VPN and the dashboard stay exempt. Use for a maintenance wall or an active incident.</p>
    </div>
    <div style="flex:0 0 auto;display:flex;gap:8px">
      <button class="lockdown" data-lock="tarpit">Tarpit everything</button>
      <button class="lockdown" data-lock="block">Block everything</button>
    </div>
  </div>

  <div class="caveat">
    <b>Accuracy, honestly:</b> continent and country come from Cloudflare on every request. <b>Region, city and area</b> only resolve when Cloudflare's “Add visitor location headers” transform is on, and even then the fix is a coarse IP-level estimate — so an <span class="mono">area</span> radius is best-effort <b>region</b>, not a specific household. Keep radii wide, and trial a rule as <b>Watch</b> first to see what it would catch before you switch it to Block or Tarpit.
  </div>
</div>

<script>
const KEY = <?= json_encode($given) ?>;
const $ = s => document.querySelector(s);
$('#backLink').href = './?key=' + encodeURIComponent(KEY);
const esc = s => String(s==null?'':s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));

function syncScope(){
  const v = $('#scope').value;
  document.querySelectorAll('[data-for]').forEach(el => el.classList.toggle('hide', el.dataset.for !== v));
}
$('#scope').onchange = syncScope; syncScope();

async function post(fields){
  const b = new URLSearchParams(Object.assign({key:KEY, fmt:'action'}, fields));
  const r = await fetch('geo.php', {method:'POST', headers:{'Content-Type':'application/x-www-form-urlencoded'}, body:b});
  try { return await r.json(); } catch(e){ return {ok:false, err:'bad response'}; }
}

function territory(r){
  switch(r.scope){
    case 'global':    return '<b>Everything</b> <span class="note">(all traffic)</span>';
    case 'continent': return 'Continent <span class="mono">'+esc(r.code)+'</span>';
    case 'country':   return 'Country <span class="mono">'+esc(r.code)+'</span>';
    case 'region':    return 'Region <b>'+esc(r.code)+'</b>';
    case 'city':      return 'City <b>'+esc(r.code)+'</b>';
    case 'area':      return 'Area <span class="mono">'+(+r.lat).toFixed(4)+', '+(+r.lon).toFixed(4)+'</span> r='+esc(r.radius_m)+'m';
  }
  return esc(r.scope);
}

async function load(){
  const r = await fetch('geo.php?fmt=json&key=' + encodeURIComponent(KEY));
  let d; try { d = await r.json(); } catch(e){ d = {ok:false}; }
  const tb = $('#rules');
  if(!d.ok || !d.rules){ tb.innerHTML = '<tr><td colspan="7" class="err">couldn’t load</td></tr>'; return; }
  if(!d.rules.length){ tb.innerHTML = '<tr><td colspan="7" class="note">no rules yet</td></tr>'; return; }
  tb.innerHTML = d.rules.map(r => {
    const on = +r.enabled === 1;
    const label = r.label ? '<div class="note">'+esc(r.label)+'</div>' : '';
    return '<tr class="'+(on?'':'off')+'">'
      + '<td>'+territory(r)+label+'</td>'
      + '<td><span class="badge '+esc(r.action)+'">'+esc(r.action)+'</span></td>'
      + '<td class="mono">'+esc(r.hits||0)+'</td>'
      + '<td class="note">'+(r.last_hit?esc(r.last_hit).replace('T',' ').replace('Z',''):'—')+'</td>'
      + '<td class="note">'+esc(r.note||'')+'</td>'
      + '<td><button data-toggle="'+r.id+'" data-on="'+(on?0:1)+'">'+(on?'disable':'enable')+'</button></td>'
      + '<td><button class="danger" data-del="'+r.id+'">delete</button></td>'
      + '</tr>';
  }).join('');
  tb.querySelectorAll('[data-toggle]').forEach(b => b.onclick = async () => {
    await post({action:'toggle', id:b.dataset.toggle, enabled:b.dataset.on}); load();
  });
  tb.querySelectorAll('[data-del]').forEach(b => b.onclick = async () => {
    if(!confirm('Delete this rule?')) return;
    await post({action:'delete', id:b.dataset.del}); load();
  });
}

$('#addBtn').onclick = async () => {
  const scope = $('#scope').value, action = $('#rule_action').value;
  const f = {action:'add', scope, rule_action:action, label:$('#f_label').value, note:$('#f_note').value};
  if(scope==='continent') f.code = $('#f_continent').value;
  else if(scope==='country') f.code = $('#f_country').value.trim().toUpperCase();
  else if(scope==='region') f.code = $('#f_region').value.trim();
  else if(scope==='city') f.code = $('#f_city').value.trim();
  else if(scope==='area'){ f.lat=$('#f_lat').value; f.lon=$('#f_lon').value; f.radius_m=$('#f_radius').value; }
  const m = $('#addMsg');
  const d = await post(f);
  if(d.ok){ m.className='msg ok'; m.textContent='rule added.'; ['f_country','f_region','f_city','f_lat','f_lon','f_radius','f_label','f_note'].forEach(id=>{const e=$('#'+id); if(e) e.value='';}); load(); }
  else { m.className='msg err'; m.textContent = d.err || 'could not add'; }
};

document.querySelectorAll('[data-lock]').forEach(b => b.onclick = async () => {
  const act = b.dataset.lock;
  if(!confirm('Apply "'+act+'" to ALL inbound traffic (your trusted networks, VPN and this dashboard stay exempt)?\n\nThis is a site-wide lockdown.')) return;
  const d = await post({action:'add', scope:'global', rule_action:act, label:(act==='block'?'Block':'Tarpit')+' everything (lockdown)'});
  const m = $('#addMsg');
  if(d.ok){ m.className='msg ok'; m.textContent='lockdown rule added — review it in the table.'; load(); }
  else { m.className='msg err'; m.textContent = d.err || 'could not add'; }
});

load();
</script>
</body>
</html>

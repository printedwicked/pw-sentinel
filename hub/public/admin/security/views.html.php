<?php if (!defined('SV_PAGE')) { http_response_code(404); exit; } ?>
<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>PW Sentinel — Views</title>
<style>
  /* ===== TRON cyber theme — cyan "programs", orange "hostile" ===== */
  :root{
    --bg:#04070d; --panel:#0a131c; --panel2:#0d1a26; --line:#123a4e;
    --ink:#d6f6ff; --dim:#5f8698; --accent:#00e5ff; --ok:#1affc6;
    --warn:#ffcc33; --bad:#ff7a2c; --chip:#0a1b27;
    /* cyan heat ramp */
    --h0:#061820; --h1:#0a3545; --h2:#0d566b; --h3:#0f8197; --h4:#1dc0d6; --h5:#5fe9f6; --h6:#c0fbff;
    --cleanc:#00e5ff; --badc:#ff7a2c; --glow:0,229,255;
  }
  :root[data-theme="light"]{
    --bg:#eef4f7; --panel:#ffffff; --panel2:#e7f2f6; --line:#bfe3ee;
    --ink:#06303a; --dim:#4a7585; --accent:#0091b0; --ok:#009a76;
    --warn:#b5851c; --bad:#d1521a; --chip:#e2f2f6;
    --h0:#e6f6fb; --h1:#bdeef7; --h2:#8fe0ef; --h3:#1dc0d6; --h4:#0f8197; --h5:#0d566b; --h6:#063a48;
    --cleanc:#0091b0; --badc:#d1521a; --glow:0,145,176;
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--ink);
    font:14px/1.45 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;-webkit-font-smoothing:antialiased}
  /* Tron grid floor that slowly drifts, fading toward the top */
  body::before{content:"";position:fixed;inset:0;z-index:0;pointer-events:none;
    background:
      linear-gradient(rgba(var(--glow),.055) 1px,transparent 1px) 0 0/46px 46px,
      linear-gradient(90deg,rgba(var(--glow),.055) 1px,transparent 1px) 0 0/46px 46px,
      radial-gradient(ellipse at 50% -8%, rgba(var(--glow),.14), transparent 62%);
    -webkit-mask-image:linear-gradient(#000,transparent 86%);mask-image:linear-gradient(#000,transparent 86%);
    animation:griddrift 26s linear infinite}
  @keyframes griddrift{to{background-position:0 46px,46px 0,0 0}}
  header,main{position:relative;z-index:1}
  header{display:flex;align-items:center;gap:12px;flex-wrap:wrap;padding:12px 20px;
    border-bottom:1px solid var(--line);position:sticky;top:0;z-index:9;
    background:color-mix(in srgb,var(--bg) 85%,transparent);backdrop-filter:blur(9px);
    box-shadow:0 1px 0 rgba(var(--glow),.3),0 10px 30px -20px rgba(var(--glow),.7)}
  header h1{font-size:16px;margin:0;letter-spacing:2.5px;white-space:nowrap;text-transform:uppercase;font-weight:700;
    text-shadow:0 0 12px rgba(var(--glow),.45)}
  header h1 b{color:var(--accent);text-shadow:0 0 16px rgba(var(--glow),.95)}
  .badge{font-size:11px;padding:3px 10px;border-radius:4px;border:1px solid var(--line);
    text-transform:uppercase;letter-spacing:.9px;white-space:nowrap}
  .badge.observe{color:var(--warn);border-color:var(--warn);box-shadow:0 0 10px -2px var(--warn)}
  .badge.enforce{color:var(--ok);border-color:var(--ok);box-shadow:0 0 12px -2px var(--ok);animation:pulseok 2.8s ease-in-out infinite}
  @keyframes pulseok{50%{box-shadow:0 0 20px 0 var(--ok)}}
  .grow{flex:1 1 auto}
  a.back{color:var(--dim);text-decoration:none;font-size:12px;letter-spacing:.5px;border:1px solid var(--line);border-radius:6px;padding:5px 11px;white-space:nowrap;transition:.2s}
  a.back:hover{color:var(--accent);border-color:var(--accent);box-shadow:0 0 14px -4px var(--accent)}
  .ctl{display:flex;align-items:center;gap:6px;font-size:12px;color:var(--dim);text-transform:uppercase;letter-spacing:.5px}
  select,button.t{background:var(--chip);color:var(--ink);border:1px solid var(--line);border-radius:6px;padding:5px 9px;font-size:13px;cursor:pointer;transition:.2s}
  select:hover,button.t:hover{border-color:var(--accent);color:var(--accent);box-shadow:0 0 12px -4px var(--accent)}
  main{padding:16px 20px 60px;max-width:1500px;margin:0 auto}
  .tabs{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px}
  .tab{padding:7px 15px;border:1px solid var(--line);border-radius:4px;background:var(--panel);
    color:var(--dim);cursor:pointer;font-size:12px;letter-spacing:.7px;text-transform:uppercase;user-select:none;transition:.2s}
  .tab:hover{color:var(--ink);border-color:color-mix(in srgb,var(--accent) 55%,var(--line))}
  .tab.on{color:var(--accent);border-color:var(--accent);background:color-mix(in srgb,var(--accent) 12%,transparent);
    box-shadow:0 0 16px -5px var(--accent),inset 0 0 16px -10px var(--accent)}
  .tab .c{font-size:11px;color:var(--dim);margin-left:5px}
  .panel{background:linear-gradient(180deg,color-mix(in srgb,var(--accent) 4%,var(--panel)),var(--panel));
    border:1px solid var(--line);border-radius:8px;margin-bottom:16px;overflow:hidden;position:relative;
    box-shadow:0 0 0 1px rgba(var(--glow),.05),0 12px 34px -24px rgba(var(--glow),.85)}
  /* a light pulse travels along the panel's top edge */
  .panel::before{content:"";position:absolute;top:0;left:-40%;height:1px;width:40%;
    background:linear-gradient(90deg,transparent,var(--accent),transparent);opacity:.85;animation:sweep 6s linear infinite}
  @keyframes sweep{to{left:100%}}
  @media(prefers-reduced-motion:reduce){body::before,.panel::before,.badge.enforce{animation:none}}
  .panel h2{font-size:12px;text-transform:uppercase;letter-spacing:1px;color:var(--accent);
    margin:0;padding:12px 16px;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:10px;
    text-shadow:0 0 10px rgba(var(--glow),.35)}
  .panel h2 .meta{text-transform:none;letter-spacing:0;color:var(--dim);font-weight:400}
  .pad{padding:14px 16px}
  .view{display:none} .view.on{display:block}
  .hint{color:var(--dim);font-size:12px}
  .mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
  /* ---- heat map grid ---- */
  .heatwrap{overflow-x:auto;padding:14px 16px}
  .heat{border-collapse:separate;border-spacing:3px}
  .heat th{font-size:10px;color:var(--dim);font-weight:500;padding:0 2px;text-align:center}
  .heat th.row{text-align:right;padding-right:8px;white-space:nowrap}
  .heat td{width:26px;height:22px;border-radius:5px;background:var(--h0);position:relative;cursor:default}
  .heat td.out{background:transparent}
  .heat td.hot{outline:1.5px solid var(--bad);outline-offset:-1.5px}
  .legend{display:flex;align-items:center;gap:7px;font-size:11px;color:var(--dim);padding:0 16px 14px}
  .legend .sw{width:16px;height:12px;border-radius:3px;display:inline-block}
  /* ---- clean vs hostile stacked columns ---- */
  .cvh{display:flex;align-items:flex-end;gap:3px;height:200px;padding:16px;overflow-x:auto}
  .cvh .col{flex:1 0 14px;min-width:10px;display:flex;flex-direction:column;justify-content:flex-end;height:100%;position:relative}
  .cvh .seg{width:100%;border-radius:3px 3px 0 0}
  .cvh .seg.clean{background:var(--cleanc)} .cvh .seg.bad{background:var(--badc)} .cvh .seg.noise{background:var(--chip)}
  .cvh .seg+.seg{border-radius:0} .cvh .seg:first-child{border-radius:0 0 3px 3px}
  /* ---- attack matrix ---- */
  .mtx{overflow-x:auto}
  .mtx table{border-collapse:separate;border-spacing:3px;padding:12px 16px}
  .mtx th{font-size:11px;color:var(--dim);font-weight:500;padding:3px 6px;text-align:center}
  .mtx th.row{text-align:right;white-space:nowrap}
  .mtx td{min-width:46px;height:26px;border-radius:5px;text-align:center;font-size:11px;background:var(--h0);color:var(--ink)}
  .mtx td.z{color:var(--dim)}
  /* ---- geo ---- */
  /* ---- attack globe ---- */
  #globeWrap{position:relative;height:clamp(360px,52vh,620px);background:radial-gradient(ellipse at 50% 38%, #141829 0%, #0a0b12 70%, #070810 100%);overflow:hidden}
  #globe{width:100%;height:100%}
  #globe canvas{display:block;cursor:grab}
  #globe canvas:active{cursor:grabbing}
  #globeLegend{position:absolute;left:14px;bottom:12px;display:flex;gap:14px;font-size:11px;color:var(--dim);
    background:color-mix(in srgb,var(--panel) 72%,transparent);padding:6px 10px;border-radius:8px;border:1px solid var(--line);backdrop-filter:blur(4px)}
  #globeLegend i{display:inline-block;width:11px;height:11px;border-radius:3px;margin-right:5px;vertical-align:-1px}
  .gl-clean{background:#00e5ff;box-shadow:0 0 7px #00e5ff} .gl-mix{background:#7a5cff} .gl-bad{background:#ff7a2c;box-shadow:0 0 7px #ff7a2c} .gl-home{background:#ffffff;box-shadow:0 0 8px #00e5ff}
  #globeFallback{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;text-align:center}
  .geo{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:10px;padding:14px 16px}
  .cc{background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:10px 12px}
  .cc .top{display:flex;align-items:center;gap:8px;margin-bottom:7px}
  .cc .flag{font-size:20px;line-height:1} .cc .name{font-weight:600;font-size:13px}
  .cc .n{margin-left:auto;font-size:12px;color:var(--dim)}
  .cc .track{height:8px;border-radius:5px;background:var(--bg);overflow:hidden;display:flex}
  .cc .track .b{height:100%} .cc .track .b.clean{background:var(--cleanc)} .cc .track .b.bad{background:var(--badc)}
  .cc .sub{font-size:11px;color:var(--dim);margin-top:6px;display:flex;gap:12px}
  /* ---- live pulse ---- */
  .pulse{height:360px;overflow:hidden;position:relative;padding:4px 0}
  .pulse .row{display:flex;gap:10px;align-items:center;padding:4px 16px;font-size:12px;border-left:3px solid transparent;animation:fade .5s ease}
  .pulse .row.bad{border-left-color:var(--bad);background:color-mix(in srgb,var(--bad) 7%,transparent)}
  .pulse .row.clean{border-left-color:var(--ok)}
  @keyframes fade{from{opacity:0;transform:translateY(-4px)}to{opacity:1;transform:none}}
  .pulse .t{color:var(--dim);width:62px;flex:none} .pulse .ip{width:140px;flex:none;overflow:hidden;text-overflow:ellipsis}
  .pulse .u{flex:1;color:var(--dim);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .sc{display:inline-block;min-width:24px;text-align:center;border-radius:6px;padding:1px 6px;font-weight:700;font-size:11px}
  .sc.z{color:var(--dim)} .sc.lo{color:var(--warn);background:color-mix(in srgb,var(--warn) 16%,transparent)}
  .sc.hi{color:var(--bad);background:color-mix(in srgb,var(--bad) 18%,transparent)}
  .st4{color:var(--warn)} .st5{color:var(--bad)} .st2{color:var(--ok)}
  /* ---- wall ---- */
  .wall{display:grid;grid-template-columns:repeat(auto-fill,minmax(310px,1fr));gap:12px;padding:14px 16px}
  .bw{background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:12px 13px;position:relative;overflow:hidden}
  .bw.tarpit{border-color:var(--accent)}
  .bw .amp{position:absolute;top:8px;right:10px;font-size:40px;font-weight:800;color:var(--bad);opacity:.14;line-height:1;letter-spacing:-2px}
  .bw.tarpit .amp{color:var(--accent)}
  .bw .ip{font-family:ui-monospace,Menlo,monospace;font-size:15px;font-weight:700}
  .bw .sub{font-size:11px;color:var(--dim);margin:3px 0 9px;display:flex;flex-wrap:wrap;gap:8px}
  .bw .rap{display:flex;flex-wrap:wrap;gap:4px;margin-bottom:9px}
  .pill{font-size:10px;padding:2px 7px;border-radius:999px;background:var(--chip);color:var(--dim)}
  .pill.f{color:var(--bad);background:color-mix(in srgb,var(--bad) 15%,transparent)}
  .pill.ok{color:var(--ok);background:color-mix(in srgb,var(--ok) 14%,transparent)}
  .pill.src{color:var(--accent);background:color-mix(in srgb,var(--accent) 14%,transparent)}
  .pill.fp{color:var(--accent);border:1px solid color-mix(in srgb,var(--accent) 40%,transparent);background:transparent;font-family:ui-monospace,Menlo,monospace;letter-spacing:.3px}
  .pill.vel{color:var(--warn);background:color-mix(in srgb,var(--warn) 14%,transparent)}
  .pill.vel.hot{color:var(--bad);background:color-mix(in srgb,var(--bad) 18%,transparent);box-shadow:0 0 10px -3px var(--bad);font-weight:700}
  .bw .uri{font-family:ui-monospace,Menlo,monospace;font-size:11px;color:var(--dim);word-break:break-all;margin-bottom:4px}
  .bw .ua{font-size:10px;color:var(--dim);opacity:.8;word-break:break-all;max-height:28px;overflow:hidden}
  .bw .foot{display:flex;gap:8px;margin-top:10px;align-items:center}
  button.t.small{padding:3px 9px;font-size:12px} button.t.danger{border-color:var(--bad);color:var(--bad)}
  /* ---- campaigns + hoods ---- */
  .cmp,.hood{border:1px solid var(--line);border-radius:12px;margin:0 16px 12px;overflow:hidden;background:var(--panel2)}
  .cmp .hd,.hood .hd{display:flex;align-items:center;gap:10px;padding:11px 13px;cursor:pointer}
  .cmp .hd:hover,.hood .hd:hover{background:var(--panel)}
  .cmp .big,.hood .big{font-size:22px;font-weight:800;color:var(--accent);min-width:34px;text-align:center}
  .cmp .ua{flex:1;font-family:ui-monospace,Menlo,monospace;font-size:12px;word-break:break-all}
  .hood .cidr{flex:1;font-family:ui-monospace,Menlo,monospace;font-size:14px;font-weight:700}
  .cmp .body,.hood .body{display:none;padding:0 13px 12px;border-top:1px solid var(--line)}
  .cmp.open .body,.hood.open .body{display:block}
  .iprow{display:flex;align-items:center;gap:10px;padding:5px 0;font-size:12px;border-bottom:1px solid var(--line)}
  .iprow:last-child{border-bottom:none}
  .iprow .ip{font-family:ui-monospace,Menlo,monospace;min-width:150px}
  table.mini{width:100%;border-collapse:collapse;font-size:12px;margin-top:4px}
  .toast{position:fixed;left:50%;bottom:26px;transform:translateX(-50%);background:var(--panel);
    border:1px solid var(--accent);border-radius:10px;padding:10px 16px;font-size:13px;z-index:50;
    box-shadow:0 8px 30px rgba(0,0,0,.4);opacity:0;transition:opacity .2s;pointer-events:none}
  .toast.show{opacity:1}
  .tip{position:fixed;z-index:60;pointer-events:none;background:var(--panel);border:1px solid var(--line);
    border-radius:8px;padding:7px 10px;font-size:12px;box-shadow:0 6px 24px rgba(0,0,0,.35);display:none;max-width:280px}
  .tip b{color:var(--ink)} .tip .k{color:var(--dim)}
  .empty{color:var(--dim);padding:26px 16px;text-align:center}
  .warnline{background:color-mix(in srgb,var(--warn) 12%,transparent);color:var(--warn);
    padding:8px 16px;font-size:12px;border-bottom:1px solid var(--line)}

  /* ===== Tron accents: glow on the data ===== */
  .sc{border:1px solid transparent}
  .sc.lo{border-color:color-mix(in srgb,var(--warn) 45%,transparent);box-shadow:0 0 8px -3px var(--warn)}
  .sc.hi{color:var(--bad);border-color:var(--bad);box-shadow:0 0 12px -2px var(--bad);text-shadow:0 0 8px rgba(255,122,44,.6)}
  tr:hover td{background:color-mix(in srgb,var(--accent) 7%,transparent)}
  .pill.f{border:1px solid color-mix(in srgb,var(--bad) 55%,transparent);box-shadow:0 0 9px -4px var(--bad)}
  .pill.ok{border:1px solid color-mix(in srgb,var(--ok) 45%,transparent);box-shadow:0 0 9px -4px var(--ok)}
  .pill.src{border:1px solid color-mix(in srgb,var(--accent) 45%,transparent)}
  .tag.new{color:var(--bad);box-shadow:0 0 8px -3px var(--bad)}
  .tag.ai{color:var(--accent);box-shadow:0 0 8px -3px var(--accent)}
  /* B& wall cards glow by posture; hostile stamp pulses */
  .bw{box-shadow:inset 0 0 22px -16px var(--bad),0 0 0 1px rgba(255,122,44,.08)}
  .bw.tarpit{box-shadow:inset 0 0 22px -16px var(--accent),0 0 0 1px rgba(var(--glow),.12)}
  .bw .amp{color:var(--bad);opacity:.16;text-shadow:0 0 18px rgba(255,122,44,.5);animation:ampflick 5s steps(1) infinite}
  .bw.tarpit .amp{color:var(--accent);text-shadow:0 0 18px rgba(var(--glow),.6)}
  @keyframes ampflick{0%,97%{opacity:.16}98%{opacity:.34}99%{opacity:.1}}
  .bw .ip{text-shadow:0 0 10px rgba(var(--glow),.35)}
  .edge{box-shadow:0 0 8px -3px var(--ok)}
  /* GreyNoise/ASN verdict pills */
  .pill.intel{text-transform:uppercase;letter-spacing:.4px;font-weight:700}
  .pill.intel.targeted{color:var(--bad);border:1px solid var(--bad);box-shadow:0 0 10px -2px var(--bad)}
  .pill.intel.malicious{color:var(--bad);background:color-mix(in srgb,var(--bad) 16%,transparent)}
  .pill.intel.noise{color:var(--dim);border:1px solid var(--line)}
  .pill.intel.datacenter{color:var(--warn);border:1px solid color-mix(in srgb,var(--warn) 55%,transparent)}
  .pill.intel.benign{color:var(--ok);border:1px solid color-mix(in srgb,var(--ok) 45%,transparent)}
  .bw.targeted{box-shadow:inset 0 0 26px -14px var(--bad),0 0 0 1px rgba(255,122,44,.18)}
  /* big campaign/hood counters: neon */
  .cmp .big,.hood .big{text-shadow:0 0 16px rgba(var(--glow),.8)}
  .cmp.open,.hood.open{box-shadow:0 0 0 1px rgba(var(--glow),.18),0 0 22px -14px var(--accent)}
  /* live pulse: a cyan/orange leading edge that glows */
  .pulse .row{border-left-width:2px}
  .pulse .row.clean{border-left-color:var(--accent);box-shadow:inset 2px 0 14px -10px var(--accent)}
  .pulse .row.bad{border-left-color:var(--bad);box-shadow:inset 2px 0 16px -8px var(--bad)}
  .pulse .row .sc{transition:none}
  /* heat cells: hostile hours get an orange ring + faint glow instead of red outline */
  .heat td.hot{outline-color:var(--bad);box-shadow:0 0 10px -3px var(--bad)}
  /* status pills on AI actions */
  .stt.applied{text-shadow:0 0 8px rgba(26,255,198,.5)}
  /* toast + tooltip get the neon border */
  .toast{border-color:var(--accent);box-shadow:0 0 30px -10px var(--accent)}
  .tip{box-shadow:0 0 24px -12px var(--accent)}
  /* scanning line that sweeps the whole viewport once on load */
  #scanline{position:fixed;left:0;right:0;height:140px;z-index:50;pointer-events:none;
    background:linear-gradient(to bottom,transparent,rgba(var(--glow),.10),transparent);
    animation:scan 2.2s ease-out 1 forwards}
  @keyframes scan{0%{top:-160px;opacity:1}100%{top:100vh;opacity:0}}
  @media(prefers-reduced-motion:reduce){.bw .amp,#scanline{animation:none}#scanline{display:none}}
</style>
<?php /* Shared Sentinel layout + contrast layer, after the page's own styles. */ $__sv = (int) @filemtime(__DIR__ . '/sentinel.css') + (int) @filemtime(__DIR__ . '/sentinel.js'); ?>
<link rel="stylesheet" href="/admin/security/sentinel.css?v=<?= $__sv ?>">
<script src="/admin/security/sentinel.js?v=<?= $__sv ?>" defer></script>
</head>
<body>
<div id="scanline"></div>
<header>
  <h1>PW&nbsp;<b>Sentinel</b> · Views</h1>
  <span id="modeBadge" class="badge <?=htmlspecialchars($BOOT['mode'])?>"><?=htmlspecialchars($BOOT['mode'])?></span>
  <span class="grow"></span>
  <div class="ctl">window
    <select id="days">
      <option value="1">24h</option><option value="3">3d</option>
      <option value="7" selected>7d</option><option value="14">14d</option>
      <option value="30">30d</option><option value="45">45d</option>
    </select>
  </div>
  <div class="ctl">hostile ≥
    <select id="thr">
      <?php /* preselect the configured hostile line */ $hm = sec_hostile_min(); $thrOpts = [10, 20, 30, 50, 70]; if (!in_array($hm, $thrOpts, true)) { $thrOpts[] = $hm; sort($thrOpts); } foreach ($thrOpts as $v): ?><option value="<?= $v ?>"<?= $v === $hm ? ' selected' : '' ?>><?= $v ?></option><?php endforeach; ?>
    </select>
  </div>
  <button class="t" id="themeBtn">theme</button>
  <a class="back" id="dashLink">← dashboard</a>
</header>

<main>
  <div class="tabs" id="tabs">
    <div class="tab on" data-v="heat">Heat map</div>
    <div class="tab" data-v="cvh">Clean vs hostile</div>
    <div class="tab" data-v="matrix">Attack matrix</div>
    <div class="tab" data-v="geo">Geography</div>
    <div class="tab" data-v="pulse">Live pulse</div>
    <div class="tab" data-v="wall">B&amp; wall <span class="c" id="wallCount"></span></div>
    <div class="tab" data-v="campaigns">Campaigns <span class="c" id="cmpCount"></span></div>
    <div class="tab" data-v="hoods">Neighbourhoods <span class="c" id="hoodCount"></span></div>
  </div>

  <!-- HEAT -->
  <section class="view on" data-v="heat">
    <div class="panel">
      <h2>Traffic heat map <span class="meta" id="heatMeta"></span></h2>
      <div id="heatMetric" class="warnline" style="background:transparent;color:var(--dim);border-bottom:1px solid var(--line)">
        colour by
        <select id="heatSel" style="margin-left:6px">
          <option value="n">all requests</option>
          <option value="bad">hostile requests</option>
          <option value="ips">unique IPs</option>
          <option value="errs">errors (4xx/5xx)</option>
        </select>
        <span class="hint" style="margin-left:10px">day × hour, your timezone (<?=htmlspecialchars($BOOT['tz'])?>). Red outline = an hour with hostile traffic.</span>
      </div>
      <div class="heatwrap"><div id="heat"></div></div>
      <div class="legend"><span>less</span>
        <span class="sw" style="background:var(--h0)"></span><span class="sw" style="background:var(--h1)"></span>
        <span class="sw" style="background:var(--h2)"></span><span class="sw" style="background:var(--h3)"></span>
        <span class="sw" style="background:var(--h4)"></span><span class="sw" style="background:var(--h5)"></span>
        <span class="sw" style="background:var(--h6)"></span><span>more</span>
      </div>
    </div>
  </section>

  <!-- CLEAN VS HOSTILE -->
  <section class="view" data-v="cvh">
    <div class="panel">
      <h2>Clean vs hostile <span class="meta" id="cvhMeta"></span></h2>
      <div class="legend" style="padding:12px 16px 0">
        <span class="sw" style="background:var(--cleanc)"></span>clean
        <span class="sw" style="background:var(--chip)"></span>noise (404s, no flag)
        <span class="sw" style="background:var(--badc)"></span>hostile
      </div>
      <div class="cvh" id="cvh"></div>
      <div class="pad hint" id="cvhNote"></div>
    </div>
  </section>

  <!-- ATTACK MATRIX -->
  <section class="view" data-v="matrix">
    <div class="panel">
      <h2>Attack matrix <span class="meta">signature × day — where each kind of probe is coming from over time</span></h2>
      <div class="mtx" id="matrix"></div>
    </div>
  </section>

  <!-- GEO -->
  <section class="view" data-v="geo">
    <div class="panel">
      <h2>Attack globe <span class="meta" id="globeMeta">countries glowing by traffic · hostile sources burn red · every arc is a request landing at home · drag to spin · click a country to add a geo watch rule</span>
        <span class="grow"></span>
        <button class="t small" id="globeMetric" style="display:none" title="Toggle between machine attack traffic and GA human sessions">show humans</button>
        <button class="t small" id="globeSpin">pause spin</button></h2>
      <div id="globeWrap"><div id="globe"></div>
        <div id="globeLegend"><span><i class="gl gl-clean"></i>clean</span><span><i class="gl gl-mix"></i>mixed</span><span><i class="gl gl-bad"></i>hostile</span><span><i class="gl gl-home"></i><span id="globeHome">home</span></span><span id="globeArcN"></span></div>
        <div id="globeFallback" class="empty" style="display:none">3D globe needs WebGL — showing the country list below instead.</div>
      </div>
    </div>
    <div class="panel">
      <h2>Traffic by country <span class="meta" id="geoMeta"></span></h2>
      <div class="geo" id="geo"></div>
    </div>
  </section>

  <!-- PULSE -->
  <section class="view" data-v="pulse">
    <div class="panel">
      <h2>Live pulse <span class="meta">every request as it lands · newest on top</span>
        <span class="grow"></span><button class="t small" id="pauseBtn">pause</button></h2>
      <div class="pulse" id="pulse"></div>
    </div>
  </section>

  <!-- WALL -->
  <section class="view" data-v="wall">
    <div class="panel">
      <h2>The B&amp; wall <span class="meta" id="wallMeta"></span></h2>
      <?php if (($BOOT['mode'] ?? '') !== 'enforce'): ?>
        <div class="warnline">Observe mode — these IPs are on the list but <b>nothing is actually refused yet</b>. Flip <span class="mono">mode</span> to <span class="mono">enforce</span> in <span class="mono">includes/sec/config.php</span> to make the wall bite.</div>
      <?php endif; ?>
      <div class="wall" id="wall"></div>
    </div>
  </section>

  <!-- CAMPAIGNS -->
  <section class="view" data-v="campaigns">
    <div class="panel">
      <h2>Campaigns <span class="meta">one user-agent, many IPs — a distributed scan behind one tool. Block the whole set at once.</span></h2>
      <div id="campaigns" class="pad"></div>
    </div>
  </section>

  <!-- NEIGHBOURHOODS -->
  <section class="view" data-v="hoods">
    <div class="panel">
      <h2>Bad neighbourhoods <span class="meta">hostile IPs clustered by /24 (v4) or /48 (v6) — a noisy subnet you can wall off as a range</span></h2>
      <div id="hoods" class="pad"></div>
    </div>
  </section>
</main>

<div class="toast" id="toast"></div>
<div class="tip" id="tip"></div>

<script src="vendor/globe.gl.min.js"></script>
<script src="vendor/topojson-client.min.js"></script>
<script>
const BOOT = <?=json_encode($BOOT, JSON_UNESCAPED_SLASHES)?>;
const KEY = BOOT.key, TTL = BOOT.ttl|0;
const $ = s=>document.querySelector(s), $$ = s=>[...document.querySelectorAll(s)];
const esc = s=>(s==null?'':String(s)).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const scCls = n=>n>=30?'hi':(n>0?'lo':'z');
const stCls = s=>s>=500?'st5':(s>=400?'st4':(s?'st2':''));
let DAYS = 7, THR = <?= sec_hostile_min() ?>, cur = 'heat';

$('#dashLink').href = './?key='+encodeURIComponent(KEY);

/* theme */
const root=document.documentElement;
try{const sv=localStorage.getItem('sentinel-theme'); if(sv)root.dataset.theme=sv;}catch(e){}
$('#themeBtn').onclick=()=>{const n=root.dataset.theme==='dark'?'light':'dark';root.dataset.theme=n;
  try{localStorage.setItem('sentinel-theme',n)}catch(e){} if(cur)load(cur,true);};

/* tooltip */
const tip=$('#tip');
function showTip(html,x,y){tip.innerHTML=html;tip.style.display='block';
  const r=tip.getBoundingClientRect();let nx=x+14,ny=y+14;
  if(nx+r.width>innerWidth-8)nx=x-r.width-14; if(ny+r.height>innerHeight-8)ny=y-r.height-14;
  tip.style.left=nx+'px';tip.style.top=ny+'px';}
function hideTip(){tip.style.display='none';}

let toastT;
function toast(msg){const t=$('#toast');t.textContent=msg;t.classList.add('show');
  clearTimeout(toastT);toastT=setTimeout(()=>t.classList.remove('show'),2600);}

const flag = cc => (cc && /^[A-Za-z]{2}$/.test(cc) && cc!=='??')
  ? String.fromCodePoint(...[...cc.toUpperCase()].map(c=>127397+c.charCodeAt(0))) : '🏳️';
const tf = iso => { if(!iso) return ''; try{return new Date(iso).toLocaleString([],{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'});}catch(e){return iso;} };
const th = iso => { if(!iso) return ''; try{return new Date(iso).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit',second:'2-digit'});}catch(e){return iso;} };

async function getJSON(view, extra){
  const u = new URL(location.pathname, location.href);
  u.searchParams.set('key',KEY); u.searchParams.set('fmt','json'); u.searchParams.set('view',view);
  u.searchParams.set('days',DAYS); u.searchParams.set('thr',THR);
  if(extra) for(const k in extra) u.searchParams.set(k,extra[k]);
  const r = await fetch(u,{headers:{'Accept':'application/json'}});
  return r.json();
}
async function post(fields){
  const b=new URLSearchParams(Object.assign({key:KEY,fmt:'action'},fields));
  const r=await fetch(location.pathname,{method:'POST',body:b});
  return r.json();
}
// Geo rules are added through geo.php (not this page's fmt=action).
async function postGeo(fields){
  const b=new URLSearchParams(Object.assign({key:KEY,fmt:'action'},fields));
  try{ const r=await fetch('geo.php',{method:'POST',body:b}); return await r.json(); }
  catch(e){ return {ok:false,err:'geo.php unreachable (merge the geo-rules PR first)'}; }
}
// Click a country on the globe -> add a WATCH geo rule for it (safe default;
// logs "would" matches, refuses nothing — escalate to block/tarpit on the Geo
// page). Needs sec/geo.php + admin/security/geo.php.
async function onGeoPolygonClick(feat){
  if(!feat||feat.id==null) return;
  const name=(feat.properties&&feat.properties.name)||('country '+feat.id);
  const cc=(window.N2CC||{})[+feat.id];
  if(!cc){ toast('no ISO code for '+name); return; }
  if(!confirm('Add a geo rule for '+name+' ('+cc+')?\n\nIt starts as WATCH — logs matches as “would”, refuses nothing. Change it to block or tarpit on the Geo page.')) return;
  const d=await postGeo({action:'add',scope:'country',code:cc,rule_action:'watch',label:name+' (from globe)'});
  toast(d&&d.ok ? ('watch rule added for '+name+' — refine on Geo ↗') : ('could not add: '+((d&&d.err)||'?')));
}

/* ============================ HEAT ============================ */
let heatData=null, heatMetric='n';
$('#heatSel').onchange = e=>{heatMetric=e.target.value; drawHeat();};
function colFor(v,max){ if(v<=0||max<=0) return 'var(--h0)';
  const t=Math.log1p(v)/Math.log1p(max), i=Math.min(6,Math.max(1,Math.round(t*6)));
  return `var(--h${i})`;}
async function loadHeat(){
  const d = await getJSON('hours'); if(!d.ok){heatErr(d.err);return;}
  heatData = d; drawHeat();
  $('#heatMeta').textContent = `${d.dates.length} days · ${BOOT.tz}`;
}
function heatErr(e){$('#heat').innerHTML=`<div class="empty">couldn’t load — ${esc(e||'')}</div>`;}
function drawHeat(){
  if(!heatData) return;
  const by={}; heatData.buckets.forEach(b=>by[b.t]=b);
  const dates=heatData.dates, hours=[...Array(24).keys()];
  let max=0; dates.forEach(dt=>hours.forEach(h=>{const b=by[dt+' '+String(h).padStart(2,'0')];
    if(b)max=Math.max(max,b[heatMetric]||0);}));
  let html='<table class="heat"><thead><tr><th class="row"></th>'+
    hours.map(h=>`<th>${h%3===0?h:''}</th>`).join('')+'</tr></thead><tbody>';
  dates.forEach(dt=>{
    const lbl=new Date(dt+'T12:00:00').toLocaleDateString([],{weekday:'short',month:'short',day:'numeric'});
    html+=`<tr><th class="row">${lbl}</th>`;
    hours.forEach(h=>{
      const key=dt+' '+String(h).padStart(2,'0'), b=by[key];
      if(!b){html+=`<td class="out"></td>`;return;}
      const v=b[heatMetric]||0, hot=b.bad>0;
      html+=`<td class="${hot?'hot':''}" style="background:${colFor(v,max)}" data-k="${key}"></td>`;
    });
    html+='</tr>';
  });
  html+='</tbody></table>';
  $('#heat').innerHTML=html;
  $$('#heat td[data-k]').forEach(td=>{
    td.onmousemove=e=>{const b=by[td.dataset.k];
      showTip(`<b>${esc(td.dataset.k)}:00</b><br>`+
        `<span class="k">all</span> ${b.n} · <span class="k">clean</span> ${b.clean} · <span class="k">hostile</span> ${b.bad}<br>`+
        `<span class="k">IPs</span> ${b.ips} · <span class="k">errors</span> ${b.errs}`, e.clientX,e.clientY);};
    td.onmouseleave=hideTip;
  });
}

/* ======================= CLEAN VS HOSTILE ======================= */
async function loadCvh(){
  const d = heatData || await getJSON('hours'); if(!d.ok){$('#cvh').innerHTML=`<div class="empty">${esc(d.err||'')}</div>`;return;}
  heatData=d;
  // roll hour buckets into days
  const byDay={};
  d.buckets.forEach(b=>{const day=b.t.slice(0,10);const o=byDay[day]||{clean:0,bad:0,n:0};
    o.clean+=b.clean;o.bad+=b.bad;o.n+=b.n;byDay[day]=o;});
  const days=d.dates, vals=days.map(dt=>byDay[dt]||{clean:0,bad:0,n:0});
  const max=Math.max(1,...vals.map(v=>v.n));
  let tc=0,tb=0,tn=0;
  $('#cvh').innerHTML=days.map((dt,i)=>{
    const v=vals[i], noise=Math.max(0,v.n-v.clean-v.bad); tc+=v.clean;tb+=v.bad;tn+=v.n;
    const H=p=>(p/max*180).toFixed(1);
    const lbl=new Date(dt+'T12:00:00').toLocaleDateString([],{month:'numeric',day:'numeric'});
    return `<div class="col" data-dt="${dt}" data-c="${v.clean}" data-b="${v.bad}" data-x="${noise}" data-n="${v.n}">
      <div class="seg bad" style="height:${H(v.bad)}px"></div>
      <div class="seg noise" style="height:${H(noise)}px"></div>
      <div class="seg clean" style="height:${H(v.clean)}px"></div>
      <div style="font-size:9px;color:var(--dim);text-align:center;margin-top:3px">${i%Math.ceil(days.length/14+0.001)===0?lbl:''}</div>
    </div>`;
  }).join('');
  const pct = tn? (100*tb/tn).toFixed(1):'0';
  $('#cvhMeta').textContent = `${tn.toLocaleString()} requests · ${tb.toLocaleString()} hostile (${pct}%)`;
  $('#cvhNote').textContent = `Over the window, ${pct}% of all traffic scored hostile at the ≥${THR} threshold. The noise band is everything in between — 404s and oddities with no attack signature.`;
  $$('#cvh .col').forEach(c=>{
    c.onmousemove=e=>showTip(`<b>${esc(c.dataset.dt)}</b><br><span class="k">clean</span> ${c.dataset.c} · `+
      `<span class="k">noise</span> ${c.dataset.x} · <span class="k">hostile</span> ${c.dataset.b}`,e.clientX,e.clientY);
    c.onmouseleave=hideTip;
  });
}

/* ========================= ATTACK MATRIX ========================= */
async function loadMatrix(){
  const d = heatData || await getJSON('hours'); if(!d.ok){$('#matrix').innerHTML=`<div class="empty">${esc(d.err||'')}</div>`;return;}
  heatData=d;
  const show=['sqli','xss','traversal','cmdi','scanner','probe','noua','decoy'];
  const byDay={}; d.dates.forEach(dt=>byDay[dt]=Object.fromEntries(show.map(f=>[f,0])));
  d.buckets.forEach(b=>{const day=b.t.slice(0,10); if(!byDay[day])return;
    show.forEach(f=>byDay[day][f]+=(b.f&&b.f[f])||0);});
  let max=0; d.dates.forEach(dt=>show.forEach(f=>max=Math.max(max,byDay[dt][f])));
  let html='<table><thead><tr><th class="row">signature</th>'+
    d.dates.map(dt=>`<th>${new Date(dt+'T12:00:00').toLocaleDateString([],{month:'numeric',day:'numeric'})}</th>`).join('')+'</tr></thead><tbody>';
  const names={sqli:'SQL injection',xss:'XSS',traversal:'path traversal',cmdi:'command inj.',scanner:'scanner UA',probe:'probing',noua:'no user-agent',decoy:'decoy trip'};
  const darkTheme = root.dataset.theme!=='light';
  show.forEach(f=>{
    html+=`<tr><th class="row">${names[f]}</th>`;
    d.dates.forEach(dt=>{const v=byDay[dt][f];
      // the ramp's extreme step is light in dark-mode but dark in light-mode,
      // so flip the number's ink only on those extreme cells.
      const t=max?Math.log1p(v)/Math.log1p(max):0;
      const col=(v&&t>0.55)?(darkTheme?'#0e1118':'#eef2fb'):'inherit';
      html+=`<td class="${v?'':'z'}" style="background:${colFor(v,max)};color:${col}">${v||'·'}</td>`;});
    html+='</tr>';
  });
  html+='</tbody></table>';
  $('#matrix').innerHTML=html;
}

/* ============================= GEO ============================= */
const CCN=new Intl.DisplayNames(['en'],{type:'region'});
const ccName=cc=>{try{return cc==='??'?'unknown':CCN.of(cc)||cc;}catch(e){return cc;}};

/* ---- the attack globe (globe.gl choropleth) ------------------------------ */
function webglOK(){ try{const c=document.createElement('canvas');
  return !!(window.WebGLRenderingContext && (c.getContext('webgl')||c.getContext('experimental-webgl')));}catch(e){return false;} }
const hx=h=>[parseInt(h.slice(1,3),16),parseInt(h.slice(3,5),16),parseInt(h.slice(5,7),16)];
const mix=(a,b,t)=>{const A=hx(a),B=hx(b);return A.map((v,i)=>Math.round(v+(B[i]-v)*t));};
const CLEAN='#00e5ff', MIDC='#7a5cff', BAD='#ff7a2c';
let globe=null, geoByNum={}, geoMax=1, globeReady=false, globeFailed=false;
let geoMetric='attacks', humanByNum={}, humanMax=1;   // 'attacks' = Sentinel; 'humans' = GA sessions
/* arcs: every request becomes a dash flying from where it came from to home.
   City fix when Cloudflare's location headers gave one, else the country's centroid. */
let ORIGIN={lat:51.5074,lng:-0.1278,label:'home'}, centroidByNum={}, liveArcs=[], arcSince=0, arcTimer=null, arcCount=0;
/* Arc styling. Standing arcs (the seed + anything that has landed) are a long slow
   dash so most of each arc is on screen at any instant; a request that lands live
   gets a short bright dash racing home for ARC_LIVE_MS, then settles. The old tuning
   (dash .45 / gap 1.2, hairline stroke, tail alpha .12) left ~1/4 of a 1px line
   visible and the arcs read as missing on the extruded globe. */
const ARC_BAD=['rgba(255,122,44,.95)','rgba(255,122,44,.45)'], ARC_OK=['rgba(0,229,255,.9)','rgba(0,229,255,.4)'], ARC_DECOY=['rgba(255,214,70,.95)','rgba(255,214,70,.45)'];
const ARC_LIVE_MS=8000; let arcSettleTimer=null;
const arcIsLive=a=>!!a.live;
function arcRestyle(){ if(!globe||!globeReady) return;                 // re-run the accessors so settled arcs pick up the standing style
  globe.arcStroke(globe.arcStroke()).arcDashLength(globe.arcDashLength()).arcDashGap(globe.arcDashGap()).arcDashAnimateTime(globe.arcDashAnimateTime()); }
function arcSettleLater(){ clearTimeout(arcSettleTimer);
  arcSettleTimer=setTimeout(()=>{ const now=Date.now(); let changed=false;
    liveArcs.forEach(a=>{ if(a.live&&now-a.t>=ARC_LIVE_MS){ a.live=false; changed=true; } });
    if(changed) arcRestyle(); if(liveArcs.some(a=>a.live)) arcSettleLater(); }, ARC_LIVE_MS+250); }
function ringCentroid(ring){ // area-weighted centroid of one polygon ring [[lng,lat],...]
  let a=0,cx=0,cy=0; for(let i=0,j=ring.length-1;i<ring.length;j=i++){const [x0,y0]=ring[j],[x1,y1]=ring[i]; const f=x0*y1-x1*y0; a+=f; cx+=(x0+x1)*f; cy+=(y0+y1)*f;}
  if(!a) return ring[0]; return [cx/(3*a), cy/(3*a)]; }
function featCentroid(f){ // the biggest ring of the biggest polygon wins (France → France, not Guiana)
  const g=f.geometry; if(!g) return null; const polys=g.type==='Polygon'?[g.coordinates]:(g.type==='MultiPolygon'?g.coordinates:[]);
  let best=null,bestA=-1; polys.forEach(p=>{const r=p[0]; let a=0; for(let i=0,j=r.length-1;i<r.length;j=i++){a+=r[j][0]*r[i][1]-r[i][0]*r[j][1];} a=Math.abs(a); if(a>bestA){bestA=a;best=r;}});
  if(!best) return null; const [lng,lat]=ringCentroid(best); return {lat,lng}; }
function arcStart(ev){ if(ev.lat!=null&&ev.lon!=null) return {lat:+ev.lat,lng:+ev.lon,exact:true};
  const n=(window.CC2N||{})[ev.country]; const c=n!=null?centroidByNum[+n]:null; return c?{lat:c.lat,lng:c.lng,exact:false}:null; }
function addArc(ev, live){
  const st=arcStart(ev); if(!st) return;
  const f=(ev.flags||'').split(',').filter(Boolean);
  liveArcs.push({startLat:st.lat,startLng:st.lng,endLat:ORIGIN.lat,endLng:ORIGIN.lng,bad:!!ev.bad,decoy:f.includes('decoy'),
                 ip:ev.ip_str,cc:ev.country,city:ev.city,uri:ev.uri,score:ev.score,exact:st.exact,t:Date.now(),live:!!live,ig:Math.random()});
  while(liveArcs.length>70) liveArcs.shift();
  if(live) arcSettleLater();
  if(globe&&globeReady){ globe.arcsData([...liveArcs]);
    if(live){ const rings=globe.ringsData().filter(r=>!r.hit||Date.now()-r.t<2500); globe.ringsData([...rings,{lat:st.lat,lng:st.lng,hit:true,bad:!!ev.bad,t:Date.now()}]); } }
  if(live){ arcCount++; $('#globeArcN').textContent=`${arcCount} landed since open`; }
}
async function arcTick(){
  if(!globeReady||document.hidden) return;
  const d=await getJSON('pulse',{since:arcSince}); if(!d.ok) return;
  if(arcSince===0){ arcSince=d.max_id||0; return; }       // first call only syncs the cursor; the seed already drew the past
  arcSince=d.max_id||arcSince; (d.events||[]).forEach(r=>addArc(r,true));
}
function startArcs(){ if(arcTimer) return; arcTick(); arcTimer=setInterval(arcTick,3000); }
function stopArcs(){ clearInterval(arcTimer); arcTimer=null; }

async function initGlobe(){
  if(globeReady||globeFailed) return globeReady;
  if(typeof Globe==='undefined' || typeof topojson==='undefined' || !webglOK()){
    globeFailed=true; $('#globe').style.display='none'; $('#globeFallback').style.display='flex';
    $('#globeSpin').style.display='none'; return false;
  }
  let feats;
  try{
    if(!window.CC2N){ window.CC2N=await (await fetch('vendor/country-a2n.json')).json(); }
    if(!window.N2CC){ window.N2CC={}; for(const k in window.CC2N){ window.N2CC[+window.CC2N[k]]=k; } }   // numeric ISO -> alpha-2, for globe click-to-rule
    const topo=await (await fetch('vendor/countries-110m.json')).json();
    feats=topojson.feature(topo, topo.objects.countries).features;
    centroidByNum={}; feats.forEach(f=>{ const c=featCentroid(f); if(c) centroidByNum[+f.id]=c; });
  }catch(e){ globeFailed=true; $('#globe').style.display='none'; $('#globeFallback').style.display='flex'; return false; }

  const el=$('#globe');
  const HUM='#1affc6';
  const capColor=f=>{
    if(geoMetric==='humans'){
      const s=humanByNum[+f.id]; if(!s) return 'rgba(90,100,135,0.08)';
      const t=Math.log1p(s)/Math.log1p(humanMax);
      const [R,G,B]=mix(CLEAN,HUM,t);
      return `rgba(${R},${G},${B},${(0.30+0.55*t).toFixed(3)})`;
    }
    const g=geoByNum[+f.id];
    if(!g||!g.n) return 'rgba(90,100,135,0.10)';
    const t=Math.log1p(g.n)/Math.log1p(geoMax);          // volume → intensity
    const r=g.n?g.bad/g.n:0;                               // hostile ratio → hue
    const [R,G,B]=r<0.5?mix(CLEAN,MIDC,r/0.5):mix(MIDC,BAD,(r-0.5)/0.5);
    return `rgba(${R},${G},${B},${(0.32+0.55*t).toFixed(3)})`;
  };
  const strokeColor=f=>{
    if(geoMetric==='humans'){ return humanByNum[+f.id] ? 'rgba(26,255,198,0.6)' : 'rgba(0,160,200,0.14)'; }
    const g=geoByNum[+f.id];
    if(!g||!g.n) return 'rgba(0,160,200,0.18)';
    return (g.bad/g.n)>0.4 ? 'rgba(255,122,44,0.95)' : 'rgba(0,229,255,0.55)'; };
  const alt=f=>{
    if(geoMetric==='humans'){ const s=humanByNum[+f.id]; if(!s) return 0.004;
      return 0.01+0.17*(Math.log1p(s)/Math.log1p(humanMax)); }
    const g=geoByNum[+f.id]; if(!g||!g.n) return 0.004;
    const t=Math.log1p(g.n)/Math.log1p(geoMax); return 0.01+0.16*t+0.05*(g.bad/g.n); };
  const label=f=>{ const nm=(f.properties&&f.properties.name)||'';
    if(geoMetric==='humans'){ const s=humanByNum[+f.id]||0;
      return `<div style="font:12px system-ui;color:#fff;background:rgba(14,15,19,.9);padding:6px 9px;border-radius:7px;border:1px solid #2a2e3e">
        <b>${esc(nm)}</b><br><span style="color:#9aa0b4">human sessions</span> <b style="color:#1affc6">${s.toLocaleString()}</b></div>`; }
    const g=geoByNum[+f.id];
    if(!g||!g.n) return `<div style="font:12px system-ui;color:#fff">${esc(nm)}<br><span style="color:#9aa0b4">no traffic</span></div>`;
    return `<div style="font:12px system-ui;color:#fff;background:rgba(14,15,19,.9);padding:6px 9px;border-radius:7px;border:1px solid #2a2e3e">
      <b>${esc(nm)}</b><br><span style="color:#9aa0b4">hits</span> ${g.n} · <span style="color:#9aa0b4">hostile</span> <b style="color:#e5635f">${g.bad}</b> · <span style="color:#9aa0b4">IPs</span> ${g.ips||0}</div>`; };

  globe=Globe()(el)
    .backgroundColor('rgba(0,0,0,0)')
    .globeImageUrl('vendor/earth-dark.jpg')
    .showAtmosphere(true).atmosphereColor('#00e5ff').atmosphereAltitude(0.18)
    .polygonsData(feats)
    .polygonCapColor(capColor).polygonSideColor(()=>'rgba(0,160,200,0.14)')
    .polygonStrokeColor(strokeColor).polygonAltitude(alt).polygonLabel(label)
    .onPolygonClick(onGeoPolygonClick)
    .polygonsTransitionDuration(600)
    // home: a white point with a slow cyan pulse; every arc lands here
    .pointsData([{lat:ORIGIN.lat,lng:ORIGIN.lng,home:true}]).pointLat('lat').pointLng('lng')
    .pointColor(()=>'#ffffff').pointAltitude(0.05).pointRadius(0.45)
    .pointLabel(()=>`<div style="font:12px system-ui;color:#fff;background:rgba(14,15,19,.9);padding:6px 9px;border-radius:7px;border:1px solid #2a2e3e"><b>${esc(ORIGIN.label)}</b><br><span style="color:#9aa0b4">every arc lands here</span></div>`)
    .ringsData([{lat:ORIGIN.lat,lng:ORIGIN.lng}]).ringLat('lat').ringLng('lng')
    .ringColor(r=>r.hit?(t=>`rgba(${r.bad?'255,122,44':'0,229,255'},${1-t})`):(t=>`rgba(0,229,255,${0.8*(1-t)})`))
    .ringMaxRadius(r=>r.hit?2.5:4).ringPropagationSpeed(r=>r.hit?3:1.6).ringRepeatPeriod(r=>r.hit?0:1400)
    .arcsData([]).arcStartLat('startLat').arcStartLng('startLng').arcEndLat('endLat').arcEndLng('endLng')
    .arcColor(a=>a.decoy?ARC_DECOY:(a.bad?ARC_BAD:ARC_OK))
    // standing: one long soft dash (60% of the arc lit) drifting home over ~14 s; live: a short bright dash home in ~6 s
    .arcDashLength(a=>arcIsLive(a)?0.35:0.6).arcDashGap(a=>arcIsLive(a)?2:0.4)
    .arcDashInitialGap(a=>a.ig??(a.ig=Math.random())).arcDashAnimateTime(a=>arcIsLive(a)?6000:14000)
    .arcStroke(a=>arcIsLive(a)?0.8:(a.bad?0.7:0.5)).arcAltitudeAutoScale(0.42)
    .arcLabel(a=>`<div style="font:12px system-ui;color:#fff;background:rgba(14,15,19,.9);padding:6px 9px;border-radius:7px;border:1px solid #2a2e3e">
      <b>${esc(a.ip||'')}</b> ${flag(a.cc)} ${esc(a.city||ccName(a.cc||'??'))}${a.exact?'':' <span style="color:#9aa0b4">(country centroid)</span>'}<br>
      <span class="mono" style="color:#9aa0b4">${esc(a.uri||'')}</span><br>score <b style="color:${a.bad?'#ff7a2c':'#00e5ff'}">${a.score}</b></div>`);
  const size=()=>{const r=$('#globeWrap').getBoundingClientRect(); globe.width(r.width).height(r.height);};
  size(); addEventListener('resize', size);
  const c=globe.controls(); c.autoRotate=true; c.autoRotateSpeed=0.45; c.enableZoom=true;
  globe.pointOfView({lat:25,lng:-30,altitude:2.2});
  globeReady=true;
  return true;
}
function paintGlobe(cs, humans){
  geoByNum={}; geoMax=1;
  (cs||[]).forEach(c=>{ const n=(window.CC2N||{})[c.cc]; if(n==null) return;
    geoByNum[+n]={n:c.n,bad:c.bad,clean:c.clean,ips:c.ips}; geoMax=Math.max(geoMax,c.n); });
  humanByNum={}; humanMax=1;
  Object.entries(humans||{}).forEach(([cc,s])=>{ const n=(window.CC2N||{})[cc]; if(n==null) return;
    humanByNum[+n]=+s||0; humanMax=Math.max(humanMax,+s||0); });
  repaintGlobe();
}
function repaintGlobe(){
  if(globe&&globeReady){ globe.polygonCapColor(globe.polygonCapColor())
    .polygonStrokeColor(globe.polygonStrokeColor()).polygonAltitude(globe.polygonAltitude())
    .polygonLabel(globe.polygonLabel()); }
}

async function loadGeo(){
  const d=await getJSON('geo'); if(!d.ok){$('#geo').innerHTML=`<div class="empty">${esc(d.err||'')}</div>`;return;}
  const cs=d.countries||[]; const max=Math.max(1,...cs.map(c=>c.n));
  $('#geoMeta').textContent=`${cs.length} countries · last ${DAYS===1?'24h':DAYS+'d'}`;
  $('#globeMetric').style.display = d.ga_on ? '' : 'none';
  if(!d.ga_on && geoMetric==='humans') geoMetric='attacks';   // GA went away → fall back
  if(d.origin){ ORIGIN=d.origin; $('#globeHome').textContent=(d.origin.label||'home').replace(/^origin\s*·\s*/,''); }
  await initGlobe(); paintGlobe(cs, d.humans||{});
  if(globeReady){
    globe.pointsData([{lat:ORIGIN.lat,lng:ORIGIN.lng,home:true}]).ringsData([{lat:ORIGIN.lat,lng:ORIGIN.lng}]);
    liveArcs=[]; (d.arcs||[]).slice(-40).forEach(a=>addArc(a,false)); arcSince=d.max_id||0; startArcs();
    if(!d.geo) $('#globeMeta').textContent+=' · city-level arcs need the full schema (hub/schema/schema.sql)';
  }
  $('#geo').innerHTML = cs.length? cs.map(c=>{
    const cw=c.n?100*c.clean/c.n:0, bw=c.n?100*c.bad/c.n:0;
    return `<div class="cc"><div class="top"><span class="flag">${flag(c.cc)}</span>
      <span class="name">${esc(ccName(c.cc))}</span><span class="n">${c.n.toLocaleString()}</span></div>
      <div class="track"><span class="b clean" style="width:${cw}%"></span><span class="b bad" style="width:${bw}%"></span></div>
      <div class="sub"><span>${c.ips} IPs</span><span style="color:var(--bad)">${c.bad} hostile</span></div></div>`;
  }).join('') : '<div class="empty">no traffic in this window</div>';
}
$('#globeSpin').onclick=()=>{ if(!globe)return; const c=globe.controls();
  c.autoRotate=!c.autoRotate; $('#globeSpin').textContent=c.autoRotate?'pause spin':'spin'; };
$('#globeMetric').onclick=()=>{
  geoMetric = geoMetric==='humans' ? 'attacks' : 'humans';
  const human = geoMetric==='humans';
  $('#globeMetric').textContent = human ? 'show attacks' : 'show humans';
  $('#globeMeta').textContent = human
    ? 'countries glowing by GA human sessions · drag to spin'
    : 'countries glowing by traffic · hostile sources burn red · drag to spin';
  $('#globeLegend').style.display = human ? 'none' : '';
  repaintGlobe();
};

/* =========================== LIVE PULSE =========================== */
let pulseSince=0, pulseTimer=null, paused=false;
$('#pauseBtn').onclick=()=>{paused=!paused;$('#pauseBtn').textContent=paused?'resume':'pause';};
async function pulseTick(){
  if(paused) return;
  const d=await getJSON('pulse',{since:pulseSince}); if(!d.ok)return;
  pulseSince=d.max_id||pulseSince;
  const box=$('#pulse'); const rows=(d.events||[]);
  if(!rows.length && box.children.length) return;
  rows.forEach(r=>{
    const div=document.createElement('div');
    div.className='row '+(r.bad?'bad':(r.clean?'clean':''));
    div.innerHTML=`<span class="t">${th(r.ts)}</span>
      <span class="ip mono">${esc(r.ip_str||'')} ${flag(r.country)}</span>
      <span class="u mono">${esc(r.method||'')} ${esc(r.uri||'')}</span>
      <span class="${stCls(r.status)}">${r.status??''}</span>
      <span class="sc ${scCls(r.score)}">${r.score}</span>`;
    box.prepend(div);
  });
  while(box.children.length>120) box.lastChild.remove();
}
function startPulse(){ if(pulseTimer)return; pulseSince=0; $('#pulse').innerHTML=''; pulseTick(); pulseTimer=setInterval(pulseTick,2500);}
function stopPulse(){ clearInterval(pulseTimer); pulseTimer=null;}

/* ============================= WALL ============================= */
const srcLabel={ai:'AI analyst',manual:'manual',decoy:'decoy',auto:'autoblock',bulk:'bulk',other:'block'};
async function loadWall(){
  const d=await getJSON('wall'); if(!d.ok){$('#wall').innerHTML=`<div class="empty">${esc(d.err||'')}</div>`;return;}
  const cards=d.cards||[];
  $('#wallCount').textContent=cards.length?`· ${cards.length}`:''; $('#wallMeta').textContent=`${cards.length} active`;
  if(!cards.length){$('#wall').innerHTML='<div class="empty">nobody is on the wall — the blocklist is empty</div>';return;}
  $('#wall').innerHTML=cards.map(c=>{
    const rap=Object.entries(c.rap||{}).map(([f,n])=>`<span class="pill f">${esc(f)} ${n}</span>`).join('');
    const ai=c.ai?`<span class="pill src">AI ${esc(c.ai.action)} ${c.ai.conf}%</span>`:'';
    const edge=c.edge?'<span class="pill ok">CF edge</span>':'<span class="pill">origin</span>';
    const intel=c.verdict?`<span class="pill intel ${esc(c.verdict)}" title="${esc(c.as_org||(c.asn?'ASN '+c.asn:''))}">${esc(c.verdict)}</span>`:'';
    const exp=c.expires?`expires ${tf(c.expires)}`:'permanent';
    return `<div class="bw ${c.mode==='tarpit'?'tarpit':''} ${c.verdict==='targeted'?'targeted':''}">
      <div class="amp">B&amp;</div>
      <div class="ip">${esc(c.ip)} ${flag(c.cc)}</div>
      <div class="sub"><span>${c.n} hits · peak <span class="sc ${scCls(c.peak)}">${c.peak}</span></span>
        <span>${esc(c.first?('seen '+tf(c.first)):'')}</span><span>${c.stops} stops</span></div>
      <div class="rap"><span class="pill src">${srcLabel[c.src]||'block'}</span>
        <span class="pill ${c.mode==='tarpit'?'':'f'}">${esc(c.mode)}</span>${edge}${intel}${ai}${rap}</div>
      ${c.as_org?`<div class="sub" style="margin-top:0"><span>${esc(c.as_org)}${c.asn?' · AS'+c.asn:''}</span></div>`:''}
      ${c.worst_uri?`<div class="uri" title="worst-scoring path">${esc(c.worst_uri).slice(0,120)}</div>`:''}
      ${c.ua?`<div class="ua">${esc(c.ua).slice(0,140)}</div>`:''}
      <div class="sub" style="margin-top:6px">${esc(c.reason||'')}${c.expires?` · ${exp}`:' · permanent'}</div>
      <div class="foot"><button class="t small" onclick="unblock('${esc(c.ip)}')">unblock</button>
        ${d.gn_on && !c.verdict?`<button class="t small" title="GreyNoise lookup (spends 1 of the quota: 10/day, or 50/week with a business-email key)" onclick="gnWall('${esc(c.ip)}')">GreyNoise?</button>`:''}</div>
    </div>`;
  }).join('');
}
async function gnWall(ip){ const j=await post({action:'gn_lookup',ip});
  if(j&&j.ok){toast('GreyNoise: '+(j.verdict||'checked'));loadWall();} else toast('GreyNoise: '+((j&&j.err)||'failed')); }
async function unblock(ip){ if(!confirm('Remove '+ip+' from the wall?'))return;
  const j=await post({action:'unblock',ip}); if(j.ok){toast(ip+' removed');loadWall();} else toast('failed: '+(j.err||'?'));}

/* =========================== CAMPAIGNS =========================== */
async function loadCampaigns(){
  const d=await getJSON('campaigns'); const box=$('#campaigns');
  if(!d.ok){box.innerHTML=`<div class="empty">${esc(d.err||'')}</div>`;return;}
  const cs=d.campaigns||[];
  const byFp=!!d.by_fp;
  $('#cmpCount').textContent=cs.length?`· ${cs.length}`:'';
  if(!cs.length){box.innerHTML=`<div class="empty">no multi-IP campaigns in this window — no single ${byFp?'client fingerprint':'user-agent'} is driving hostile traffic from 2+ addresses</div>`;return;}
  box.innerHTML=cs.map((c,i)=>{
    const fl=Object.entries(c.flags||{}).map(([f,n])=>`<span class="pill f">${esc(f)} ${n}</span>`).join('');
    const unblocked=c.ips-c.blocked;
    const fast=(+c.rpm||0)>=30;
    const vel=`<span class="pill vel${fast?' hot':''}" title="requests per minute over the campaign's active span — velocity">${(+c.rpm||0).toLocaleString()} rpm</span>`;
    const fp=c.fp?`<span class="pill fp" title="client fingerprint — same tooling signature across every IP below">fp ${esc(c.fp)}</span>`:'';
    return `<div class="cmp" data-i="${i}">
      <div class="hd" onclick="this.parentNode.classList.toggle('open')">
        <span class="big">${c.ips}</span>
        <span class="ua">${esc(c.ua||'(no user-agent)')}</span>
        ${fp}${vel}
        <span class="pill">${c.n} hits</span><span class="pill">peak ${c.peak}</span>
        ${c.blocked?`<span class="pill ok">${c.blocked} blocked</span>`:''}
        ${unblocked>0?`<button class="t small danger" onclick="event.stopPropagation();bulkBlock(${i},'block')">block ${unblocked}</button>
          <button class="t small" onclick="event.stopPropagation();bulkBlock(${i},'tarpit')">tarpit ${unblocked}</button>`:''}
      </div>
      <div class="body">
        <div class="sub" style="display:flex;gap:10px;color:var(--dim);font-size:11px;margin:8px 0">
          <span>${esc(c.ccs.map(flag).join(' '))} ${esc(c.ccs.join(', '))}</span>
          <span>first ${tf(c.first)}</span><span>last ${tf(c.last)}</span></div>
        <div class="rap" style="margin-bottom:8px">${fl}</div>
        <div class="hint">paths hit: ${c.uris.map(u=>`<span class="mono">${esc(u).slice(0,60)}</span>`).join(' · ')||'—'}</div>
        <div style="margin-top:6px">${c.iplist.map(ip=>`<div class="iprow"><span class="ip">${esc(ip)}</span>
          <button class="t small" onclick="blockOne('${esc(ip)}')">block</button></div>`).join('')}</div>
      </div></div>`;
  }).join('');
  window._cmp=cs;
}
async function bulkBlock(i,mode){
  const c=window._cmp[i]; if(!c)return;
  if(!confirm(`${mode==='tarpit'?'Tarpit':'Block'} ${c.ips} IPs sharing this user-agent? (${TTL>0?TTL+'-day':'permanent'})`))return;
  const j=await post({action:'bulk_block',ips:c.iplist.join(','),mode,why:'campaign: '+(c.ua||'no-ua').slice(0,80)});
  if(j.ok){toast(`blocked ${j.blocked}, skipped ${j.skipped}`);loadCampaigns();} else toast('failed: '+(j.err||'?'));
}
async function blockOne(ip){const j=await post({action:'block',ip});
  if(j.ok){toast(ip+' blocked');} else toast('failed: '+(j.err||'?'));}

/* ========================= NEIGHBOURHOODS ========================= */
async function loadHoods(){
  const d=await getJSON('hoods'); const box=$('#hoods');
  if(!d.ok){box.innerHTML=`<div class="empty">${esc(d.err||'')}</div>`;return;}
  const hs=d.hoods||[];
  $('#hoodCount').textContent=hs.length?`· ${hs.length}`:'';
  if(!hs.length){box.innerHTML='<div class="empty">no clustered subnets — hostile IPs aren’t grouping into shared /24 or /48 ranges right now</div>';return;}
  box.innerHTML=hs.map((h,i)=>{
    const unblocked=h.count-h.blocked;
    return `<div class="hood" data-i="${i}">
      <div class="hd" onclick="this.parentNode.classList.toggle('open')">
        <span class="big">${h.count}</span>
        <span class="cidr">${esc(h.cidr)} ${esc(h.ccs.map(flag).join(''))}</span>
        <span class="pill">${h.n} hits</span><span class="pill">peak ${h.peak}</span>
        ${h.blocked?`<span class="pill ok">${h.blocked} blocked</span>`:''}
        ${unblocked>0?`<button class="t small danger" onclick="event.stopPropagation();bulkHood(${i})">block ${unblocked} IPs</button>`:''}
      </div>
      <div class="body"><div class="hint" style="margin:8px 0">${h.v6?'IPv6 /48':'IPv4 /24'} range · ${h.count} distinct IPs · last seen ${tf(h.last)}</div>
        ${h.ips.sort((a,b)=>b.n-a.n).map(x=>`<div class="iprow"><span class="ip">${esc(x.ip)}</span>
          <span class="pill">${x.n} hits</span><span class="sc ${scCls(x.peak)}">${x.peak}</span>
          ${x.blocked?'<span class="pill ok">blocked</span>':`<button class="t small" onclick="blockOne('${esc(x.ip)}')">block</button>`}</div>`).join('')}
      </div></div>`;
  }).join('');
  window._hoods=hs;
}
async function bulkHood(i){
  const h=window._hoods[i]; if(!h)return;
  const ips=h.ips.filter(x=>!x.blocked).map(x=>x.ip);
  if(!confirm(`Block ${ips.length} IPs in ${h.cidr}? (${TTL>0?TTL+'-day':'permanent'}). This blocks the addresses seen, not the whole range.`))return;
  const j=await post({action:'bulk_block',ips:ips.join(','),mode:'block',why:'neighbourhood '+h.cidr});
  if(j.ok){toast(`blocked ${j.blocked}, skipped ${j.skipped}`);loadHoods();} else toast('failed: '+(j.err||'?'));
}

/* ============================ ROUTER ============================ */
const loaders={heat:loadHeat,cvh:loadCvh,matrix:loadMatrix,geo:loadGeo,wall:loadWall,campaigns:loadCampaigns,hoods:loadHoods};
function load(v){ if(loaders[v]) loaders[v](); }
function show(v){
  cur=v;
  $$('.tab').forEach(t=>t.classList.toggle('on',t.dataset.v===v));
  $$('.view').forEach(s=>s.classList.toggle('on',s.dataset.v===v));
  if(v==='pulse') startPulse(); else stopPulse();
  if(v!=='geo') stopArcs();
  load(v);
  try{history.replaceState(null,'',`#${v}`);}catch(e){}
}
$$('.tab').forEach(t=>t.onclick=()=>show(t.dataset.v));
$('#days').onchange=e=>{DAYS=+e.target.value;heatData=null;refreshCounts();load(cur);};
$('#thr').onchange =e=>{THR=+e.target.value;heatData=null;refreshCounts();load(cur);};

// keep the three tab counters live even when their view isn't open
async function refreshCounts(){
  try{const[w,c,h]=await Promise.all([getJSON('wall'),getJSON('campaigns'),getJSON('hoods')]);
    if(w.ok)$('#wallCount').textContent=(w.cards||[]).length?`· ${(w.cards||[]).length}`:'';
    if(c.ok)$('#cmpCount').textContent=(c.campaigns||[]).length?`· ${(c.campaigns||[]).length}`:'';
    if(h.ok)$('#hoodCount').textContent=(h.hoods||[]).length?`· ${(h.hoods||[]).length}`:'';
  }catch(e){}
}

const initial=(location.hash||'').replace('#','');
show(loaders[initial]?initial:'heat');
refreshCounts();
</script>
</body>
</html>

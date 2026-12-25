<?php
/**
 * PW Sentinel — live dashboard.
 *
 * Token-gated and FAILS CLOSED, like every Sentinel admin page:
 * a blank token denies everybody, a wrong key gets a plain 404 (not a 403,
 * so the page never confirms it exists). This directory is the auto-prepend
 * skip_prefix, so the dashboard is neither logged nor enforced against.
 *
 * Open:   /admin/security/?key=YOURTOKEN
 * Poll:   /admin/security/?key=...&fmt=json           (the page calls this itself)
 * Act:    POST key=...&fmt=action&action=block|unblock&ip=...
 */

// lib.php is also loaded by the auto_prepend (seclog.php) on every request.
// Only load it if the prepend hasn't already, so we never double-declare.
if (!function_exists('sec_cfg')) {
    require_once __DIR__ . '/../../includes/sec/lib.php';
}
if (!function_exists('sec_intel_cached')) {
    @require_once __DIR__ . '/../../includes/sec/intel.php';   // IP intel (GreyNoise/ASN); optional
}
$cfg = sec_cfg();

/* ---- gate ---------------------------------------------------------------- */
// 065: the dashboard token passes; a crew key (pwc_…) is sent to the Devices page; anyone else 404s.
if (!function_exists('sec_dash_gate')) { require_once __DIR__ . '/../../includes/sec/devices.php'; }
$ACTOR = sec_dash_gate($cfg);
$given = (string)($_REQUEST['key'] ?? '');

// Token-gated debug: append &debug=1 to surface PHP errors on this page only.
// display_errors is forced off on the web host, so we also catch fatals at shutdown
// and print them — this is the reliable way to see the message on this host.
if (isset($_GET['debug'])) {
    @ini_set('display_errors', '1');
    @ini_set('display_startup_errors', '1');
    error_reporting(E_ALL);
    register_shutdown_function(function () {
        $e = error_get_last();
        if ($e && in_array($e['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_RECOVERABLE_ERROR], true)) {
            if (!headers_sent()) { http_response_code(200); header('Content-Type: text/plain; charset=utf-8'); }
            echo "\n[SENTINEL FATAL] {$e['message']}\n  in {$e['file']} line {$e['line']}\n";
        }
    });
}

$db = sec_db();
function q(?PDO $db, string $sql, array $a = []): array {
    if (!$db) return [];
    try { $s = $db->prepare($sql); $s->execute($a); return $s->fetchAll(); }
    catch (\Throwable $e) { return []; }
}
function q1(?PDO $db, string $sql, array $a = []): array {
    $r = q($db, $sql, $a); return $r[0] ?? [];
}

/* ---- v3 guard: the block helpers now live in sec/lib.php ------- */
if (!function_exists('sec_block_ip')) {
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    echo "PW Sentinel: includes/sec/lib.php is out of date — upload the v3 includes/sec/ files first.\n";
    exit;
}

/* ---- actions (block / unblock / AI recommendations) --------------------- */
if (($_POST['fmt'] ?? '') === 'action') {
    header('Content-Type: application/json');
    $ip  = (string)($_POST['ip'] ?? '');
    $act = (string)($_POST['action'] ?? '');
    $id  = (int)($_POST['id'] ?? 0);
    $ttl = max(0, (int)($cfg['ai_block_ttl_days'] ?? 3));
    try {
        if ($act === 'block' || $act === 'tarpit' || $act === 'unblock') {
            if (!filter_var($ip, FILTER_VALIDATE_IP)) { echo json_encode(['ok'=>false,'err'=>'bad ip']); exit; }
            if ($act === 'block' || $act === 'tarpit') {
                if (sec_is_trusted($ip)) { echo json_encode(['ok'=>false,'err'=>'trusted ip']); exit; }
                // An enrolled phone's network is never blocked; say whose.
                if (($dn = sec_dev_shield($db, $ip)) !== null) { echo json_encode(['ok'=>false,'err'=>'enrolled device network ('.$dn.')']); exit; }
                if (!sec_block_ip($db, $ip, 'manual from dashboard', 0, $act)) { echo json_encode(['ok'=>false,'err'=>'db']); exit; }
                // If the analyst had this one pending, record that you took it.
                try { $db->prepare('UPDATE sec_ai_action SET status="applied", decided=CURRENT_TIMESTAMP(3), decided_by="dashboard"
                                     WHERE ip_str = ? AND status = "pending"')->execute([$ip]); } catch (\Throwable $e) {}
            } else {
                sec_unblock_ip($db, $ip);
                try { $db->prepare('UPDATE sec_ai_action SET status="reverted", decided=CURRENT_TIMESTAMP(3), decided_by="dashboard"
                                     WHERE ip_str = ? AND status = "applied"')->execute([$ip]); } catch (\Throwable $e) {}
            }
            echo json_encode(['ok'=>true]); exit;
        }

        /* --- trust this network (your own address only) / untrust --- */
        if (($act === 'trust_me' || $act === 'untrust') && !$db) { echo json_encode(['ok'=>false,'err'=>'no database connection']); exit; }
        if ($act === 'trust_me') {
            $me = sec_client_ip($_SERVER);
            $cidr = sec_trust_cidr($me);
            if ($cidr === null) { echo json_encode(['ok'=>false,'err'=>'could not read your address']); exit; }
            if (!sec_trust_net($db, $cidr, 'trusted from the dashboard', 'dashboard')) { echo json_encode(['ok'=>false,'err'=>'db (is the database schema complete? reload hub/schema/schema.sql)']); exit; }
            sec_unblock_ip($db, $me);            // in case it was on the wall
            echo json_encode(['ok'=>true, 'cidr'=>$cidr]); exit;
        }
        if ($act === 'untrust') {
            $cidr = (string)($_POST['cidr'] ?? '');
            $known = array_column(sec_trusted_nets(true), 'cidr');
            if (!in_array($cidr, $known, true)) { echo json_encode(['ok'=>false,'err'=>'not a dashboard-trusted network (config.php entries are edited there)']); exit; }
            echo json_encode(['ok'=>sec_untrust_net($db, $cidr)]); exit;
        }

        /* --- AI recommendation decisions (rows of sec_ai_action) --- */
        if ($act === 'ai_apply' || $act === 'ai_dismiss' || $act === 'ai_reopen') {
            if ($id <= 0) { echo json_encode(['ok'=>false,'err'=>'bad id']); exit; }
            $s = $db->prepare('SELECT id, day, ip_str, reason, action FROM sec_ai_action WHERE id = ?');
            $s->execute([$id]);
            $row = $s->fetch();
            if (!$row) { echo json_encode(['ok'=>false,'err'=>'no such recommendation']); exit; }
            if ($act === 'ai_apply') {
                if (sec_is_trusted($row['ip_str'])) { echo json_encode(['ok'=>false,'err'=>'trusted ip']); exit; }
                // Not on an enrolled phone's network; the rec stays pending.
                if (($dn = sec_dev_shield($db, $row['ip_str'])) !== null) { echo json_encode(['ok'=>false,'err'=>'enrolled device network ('.$dn.')']); exit; }
                // ?mode=tarpit forces a tarpit; otherwise the recommendation's own action decides.
                $mode = (($_POST['mode'] ?? '') === 'tarpit' || $row['action'] === 'tarpit') ? 'tarpit' : 'block';
                sec_block_ip($db, $row['ip_str'],
                    'AI analyst ' . $row['day'] . ': ' . ($row['reason'] ?: 'recommended ' . $mode), $ttl, $mode);
                $db->prepare('UPDATE sec_ai_action SET status="applied", decided=CURRENT_TIMESTAMP(3), decided_by="dashboard" WHERE id = ?')
                   ->execute([$id]);
            } elseif ($act === 'ai_dismiss') {
                $db->prepare('UPDATE sec_ai_action SET status="dismissed", decided=CURRENT_TIMESTAMP(3), decided_by="dashboard" WHERE id = ?')
                   ->execute([$id]);
            } else { // ai_reopen: back to pending (does NOT touch the blocklist)
                $db->prepare('UPDATE sec_ai_action SET status="pending", decided=NULL, decided_by=NULL WHERE id = ?')
                   ->execute([$id]);
            }
            echo json_encode(['ok'=>true]); exit;
        }

        // Apply every pending BLOCK recommendation for one day in one go.
        if ($act === 'ai_apply_all') {
            $day = (string)($_POST['day'] ?? '');
            $d = DateTime::createFromFormat('Y-m-d', $day);
            if (!$d || $d->format('Y-m-d') !== $day) { echo json_encode(['ok'=>false,'err'=>'bad day']); exit; }
            $s = $db->prepare('SELECT id, ip_str, reason, action FROM sec_ai_action WHERE day = ? AND action IN ("block","tarpit") AND status = "pending"');
            $s->execute([$day]);
            $n = 0;
            foreach ($s->fetchAll() as $row) {
                if (sec_is_trusted($row['ip_str'])) continue;
                if (sec_dev_shield($db, $row['ip_str']) !== null) continue;   // an enrolled phone's network
                sec_block_ip($db, $row['ip_str'], 'AI analyst ' . $day . ': ' . ($row['reason'] ?: 'recommended ' . $row['action']), $ttl, $row['action']);
                $db->prepare('UPDATE sec_ai_action SET status="applied", decided=CURRENT_TIMESTAMP(3), decided_by="dashboard" WHERE id = ?')
                   ->execute([(int)$row['id']]);
                $n++;
            }
            echo json_encode(['ok'=>true,'applied'=>$n]); exit;
        }

        // Reconcile the blocklist with Cloudflare IP Access Rules.
        if ($act === 'cf_sync') {
            if (empty($cfg['cf_push'])) { echo json_encode(['ok'=>false,'err'=>'cf_push is off in config.php']); exit; }
            require_once __DIR__ . '/../../includes/sec/cloudflare.php';
            $r = sec_cf_sync($db);
            echo json_encode(['ok'=>true] + $r); exit;
        }

        // On-demand GreyNoise lookup (spends 1 of the daily/weekly quota; cache-first, 429-safe).
        if ($act === 'gn_lookup') {
            if (!function_exists('sec_gn_lookup') || !sec_gn_on()) { echo json_encode(['ok'=>false,'err'=>'greynoise_key not set in config.php']); exit; }
            if (!filter_var($ip, FILTER_VALIDATE_IP)) { echo json_encode(['ok'=>false,'err'=>'bad ip']); exit; }
            $row = sec_gn_lookup($db, $ip);
            if (!$row) { echo json_encode(['ok'=>false,'err'=>sec_gn_explain()]); exit; }
            echo json_encode(['ok'=>true,'verdict'=>$row['verdict'] ?? '','class'=>$row['gn_class'] ?? '',
                              'noise'=>(int)($row['gn_noise'] ?? 0),'riot'=>(int)($row['gn_riot'] ?? 0),'name'=>$row['gn_name'] ?? null]); exit;
        }

        echo json_encode(['ok'=>false,'err'=>'bad action']);
    } catch (\Throwable $e) { echo json_encode(['ok'=>false,'err'=>'db']); }
    exit;
}

/* ---- data ---------------------------------------------------------------- */
/** Last 3 days of analyst recommendations, pending first, each flagged with
 *  whether the IP is on the blocklist right now. Merged in PHP rather than a
 *  JOIN so a collation difference between the tables can never break it.
 *  Empty until hub/schema/schema.sql has been loaded (q fails soft). */
function sentinel_ai_actions(?PDO $db): array {
    $rows = q($db,
        'SELECT id, day, ip_str, country, action, confidence, score, hits,
                reason, status, decided, decided_by, report
           FROM sec_ai_action
          WHERE day >= (CURRENT_DATE() - INTERVAL 3 DAY)
          ORDER BY (status = "pending") DESC, day DESC,
                   (action = "block") DESC, confidence DESC
          LIMIT 60');
    if (!$rows) {   // pre-v4 schema has no report column: retry without it
        $rows = q($db,
            'SELECT id, day, ip_str, country, action, confidence, score, hits,
                    reason, status, decided, decided_by
               FROM sec_ai_action
              WHERE day >= (CURRENT_DATE() - INTERVAL 3 DAY)
              ORDER BY (status = "pending") DESC, day DESC, (action = "block") DESC, confidence DESC
              LIMIT 60');
    }
    if (!$rows) return [];
    $bl = [];
    foreach (q($db, 'SELECT ip_str, expires FROM sec_blocklist') as $b) $bl[$b['ip_str']] = $b['expires'];
    foreach ($rows as &$r) {
        $r['blocked']       = array_key_exists($r['ip_str'], $bl) ? 1 : 0;
        $r['block_expires'] = $bl[$r['ip_str']] ?? null;
        $r['report']        = $r['report'] ?? null;     // pre-v4 schema: column absent
    }
    unset($r);
    return $rows;
}

/** Blocklist with an 'edge' flag: is the IP mirrored to Cloudflare? */
function sentinel_blocklist(?PDO $db): array {
    $rows = q($db, 'SELECT ip_str, mode, reason, added, expires, hits FROM sec_blocklist ORDER BY added DESC LIMIT 100');
    $cf = [];
    foreach (q($db, 'SELECT ip_str FROM sec_cf_rule') as $r) $cf[$r['ip_str']] = true;
    foreach ($rows as &$r) $r['edge'] = isset($cf[$r['ip_str']]) ? 1 : 0;
    unset($r);
    return $rows;
}

/**
 * Humans vs machines. GA4 counts humans (browsers that ran gtag); Sentinel
 * logs every request server-side. Lay GA human sessions over the Sentinel
 * request volume and the gap is machine traffic. All fail-soft: no GA table /
 * no rows => on=false and the strip hides itself.
 */
function sentinel_ga(?PDO $db): array {
    // 14-day human series (GA day totals, country='').
    $human = [];
    foreach (q($db, "SELECT day, sessions, active_users FROM sec_ga_daily
                      WHERE country='' AND day >= (CURRENT_DATE() - INTERVAL 13 DAY)
                      ORDER BY day") as $r) {
        $human[$r['day']] = ['humans'=>(int)$r['sessions'], 'users'=>(int)$r['active_users']];
    }
    if (!$human) return ['on'=>false];

    // 14-day machine series from Sentinel: a datacenter IP's hits are all
    // machine; a residential IP contributes only its flagged (attack-shaped)
    // hits. LEFT JOIN so IPs with no intel yet still count their flagged hits.
    $machine = [];
    foreach (q($db, "SELECT d.day,
                            SUM(d.hits) AS all_hits,
                            SUM(CASE WHEN i.is_datacenter=1 THEN d.hits ELSE d.flagged END) AS machine_hits
                       FROM sec_ip_daily d
                       LEFT JOIN sec_ip_intel i ON i.ip_str = d.ip_str
                      WHERE d.day >= (CURRENT_DATE() - INTERVAL 13 DAY)
                      GROUP BY d.day") as $r) {
        $machine[$r['day']] = ['all'=>(int)$r['all_hits'], 'machines'=>(int)$r['machine_hits']];
    }

    // Merge into one ordered series over the union of days present.
    $days = array_unique(array_merge(array_keys($human), array_keys($machine)));
    sort($days);
    $series = [];
    foreach ($days as $d) {
        $series[] = [
            'day'      => $d,
            'humans'   => $human[$d]['humans']   ?? 0,
            'users'    => $human[$d]['users']    ?? 0,
            'all'      => $machine[$d]['all']      ?? 0,
            'machines' => $machine[$d]['machines'] ?? 0,
        ];
    }
    $latest = end($series) ?: ['day'=>null,'humans'=>0,'users'=>0,'all'=>0,'machines'=>0];
    $gaLast = array_key_last($human);

    // Per-country humans for the most recent GA day (globe human overlay).
    $geo = [];
    foreach (q($db, "SELECT country, sessions FROM sec_ga_daily
                      WHERE day = ? AND country <> ''", [$gaLast]) as $r) {
        $geo[$r['country']] = (int)$r['sessions'];
    }

    return [
        'on'      => true,
        'ga_day'  => $gaLast,              // GA data lags ~1 day; show which day it is
        'latest'  => $latest,
        'series'  => $series,
        'geo'     => $geo,
    ];
}

function sentinel_data(?PDO $db): array {
    $summary = q1($db, 'SELECT * FROM sec_v_summary_today');
    $topips  = q($db, 'SELECT * FROM sec_v_top_ips_today LIMIT 40');

    // "Smarter every day": pull each shown IP's prior-7-day history in one go
    // so a spike from a never-before-seen IP is obvious.
    $hist = [];
    $ips = array_values(array_filter(array_map(fn($r)=>$r['ip_str'] ?? '', $topips)));
    if ($db && $ips) {
        try {
            $in = implode(',', array_fill(0, count($ips), '?'));
            $s = $db->prepare(
              "SELECT ip_str, COALESCE(SUM(hits),0) h, COALESCE(MAX(max_score),0) ms, MIN(day) seen
                 FROM sec_ip_daily
                WHERE ip_str IN ($in) AND day >= (CURRENT_DATE() - INTERVAL 7 DAY)
                GROUP BY ip_str");
            $s->execute($ips);
            foreach ($s->fetchAll() as $r) $hist[$r['ip_str']] = $r;
        } catch (\Throwable $e) {}
    }
    // IP intel (GreyNoise verdict + ASN), read-only from the cache.
    $intel = function_exists('sec_intel_cached') ? sec_intel_cached($db, $ips) : [];
    $targeted = 0;
    foreach ($topips as &$r) {
        $h = $hist[$r['ip_str']] ?? null;
        $r['prior_hits'] = $h ? (int)$h['h'] : 0;
        $r['known']      = $h ? 1 : 0;
        $it = $intel[$r['ip_str']] ?? null;
        $r['verdict'] = $it['verdict'] ?? '';
        $r['as_org']  = $it['as_org'] ?? null;
        $r['asn']     = $it['asn'] ?? null;
        if ($r['verdict'] === 'targeted') $targeted++;
    }
    unset($r);

    $dist = q1($db,
      'SELECT SUM(score=0) b0, SUM(score BETWEEN 1 AND 14) b1,
              SUM(score BETWEEN 15 AND 29) b2, SUM(score BETWEEN 30 AND 49) b3,
              SUM(score>=50) b4
         FROM sec_events WHERE ts >= CURRENT_DATE()');

    return [
        'ts'        => date('c'),
        'mode'      => $GLOBALS['cfg']['mode'] ?? 'observe',
        'gn_on'     => function_exists('sec_gn_on') && sec_gn_on(),
        'targeted'  => $targeted,
        'ga'        => sentinel_ga($db),
        'summary'   => $summary,
        'top_ips'   => $topips,
        'countries' => q($db, 'SELECT * FROM sec_v_country_today LIMIT 15'),
        'hot_paths' => q($db, 'SELECT * FROM sec_v_hot_paths_today LIMIT 25'),
        'recent'    => q($db,
            'SELECT id, ts, ip_str, country, method, uri, qs, status, score, flags
               FROM sec_events ORDER BY id DESC LIMIT 80'),
        'dist'      => $dist,
        'blocklist' => sentinel_blocklist($db),
        // v3 posture + today's decoy trips / refused requests (flags set by
        // decoy.php and sec_refuse; zero until those are deployed).
        // The viewer's own IP as Sentinel sees it, and whether it is trusted —
        // check this before flipping to enforce.
        'you' => ['ip' => sec_client_ip($_SERVER), 'trusted' => sec_is_trusted(sec_client_ip($_SERVER)),
                  'net' => sec_trust_cidr(sec_client_ip($_SERVER)),
                  'nets' => array_map(fn($r) => ['cidr' => $r['cidr'], 'added' => $r['added']], sec_trusted_nets(true))],
        'posture'   => [
            'tarpit'  => !empty($GLOBALS['cfg']['tarpit']),
            'decoys'  => !empty($GLOBALS['cfg']['decoys']),
            'cf_push' => !empty($GLOBALS['cfg']['cf_push']),
        ],
        'v3' => q1($db,
            'SELECT SUM(FIND_IN_SET("decoy", flags) > 0)   AS decoy_hits,
                    COUNT(DISTINCT CASE WHEN FIND_IN_SET("decoy", flags) > 0 THEN ip_str END) AS decoy_ips,
                    SUM(FIND_IN_SET("blocked", flags) > 0) AS refused,
                    SUM(FIND_IN_SET("tarpit", flags) > 0)  AS tarpitted
               FROM sec_events WHERE ts >= CURRENT_DATE() AND flags IS NOT NULL'),
        // Latest local-LLM analyst brief (empty until the sec_ai_brief table
        // exists and the analyst has posted at least once; q1 fails soft).
        'ai_brief'  => q1($db,
            'SELECT day, created, model, brief
               FROM sec_ai_brief ORDER BY day DESC LIMIT 1'),
        // The analyst's recommended actions from the last 3 days, pending
        // first. Each carries whether the IP is on the blocklist right now.
        // Empty until hub/schema/schema.sql has been loaded (q fails soft).
        'ai_actions' => sentinel_ai_actions($db),
        'ai_cfg' => [
            'auto_apply' => !empty($GLOBALS['cfg']['ai_auto_apply']),
            'min_conf'   => (int)($GLOBALS['cfg']['ai_auto_apply_min_conf']  ?? 90),
            'min_score'  => (int)($GLOBALS['cfg']['ai_auto_apply_min_score'] ?? 50),
            'ttl_days'   => (int)($GLOBALS['cfg']['ai_block_ttl_days'] ?? 3),
        ],
    ];
}

if (($_GET['fmt'] ?? '') === 'json') {
    header('Content-Type: application/json');
    try {
        echo json_encode(sentinel_data($db));
    } catch (\Throwable $e) {
        if (isset($_GET['debug'])) {
            header('Content-Type: text/plain; charset=utf-8');
            echo "[SENTINEL CAUGHT] ".$e->getMessage()."\n  in ".$e->getFile()." line ".$e->getLine()."\n";
        }
    }
    exit;
}

$boot = sentinel_data($db);
$K = htmlspecialchars($given, ENT_QUOTES);
?><!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>PW Sentinel</title>
<style>
  /* ===== TRON cyber theme — cyan "programs", orange "hostile" ===== */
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
  body{margin:0;background:var(--bg);color:var(--ink);
    font:14px/1.45 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;-webkit-font-smoothing:antialiased}
  body::before{content:"";position:fixed;inset:0;z-index:0;pointer-events:none;
    background:
      linear-gradient(rgba(var(--glow),.055) 1px,transparent 1px) 0 0/46px 46px,
      linear-gradient(90deg,rgba(var(--glow),.055) 1px,transparent 1px) 0 0/46px 46px,
      radial-gradient(ellipse at 50% -8%, rgba(var(--glow),.14), transparent 62%);
    -webkit-mask-image:linear-gradient(#000,transparent 86%);mask-image:linear-gradient(#000,transparent 86%);
    animation:griddrift 26s linear infinite}
  @keyframes griddrift{to{background-position:0 46px,46px 0,0 0}}
  #scanline{position:fixed;left:0;right:0;height:140px;z-index:50;pointer-events:none;
    background:linear-gradient(to bottom,transparent,rgba(var(--glow),.10),transparent);animation:scan 2.2s ease-out 1 forwards}
  @keyframes scan{0%{top:-160px;opacity:1}100%{top:100vh;opacity:0}}
  header,main{position:relative;z-index:1}
  header{display:flex;align-items:center;gap:14px;padding:14px 20px;
    border-bottom:1px solid var(--line);position:sticky;top:0;z-index:9;
    background:color-mix(in srgb,var(--bg) 85%,transparent);backdrop-filter:blur(9px);
    box-shadow:0 1px 0 rgba(var(--glow),.3),0 10px 30px -20px rgba(var(--glow),.7)}
  header h1{font-size:16px;margin:0;letter-spacing:2.5px;text-transform:uppercase;font-weight:700;text-shadow:0 0 12px rgba(var(--glow),.45)}
  header h1 b{color:var(--accent);text-shadow:0 0 16px rgba(var(--glow),.95)}
  .badge{font-size:11px;padding:3px 10px;border-radius:4px;border:1px solid var(--line);
    text-transform:uppercase;letter-spacing:.9px}
  .badge.observe{color:var(--warn);border-color:var(--warn);box-shadow:0 0 10px -2px var(--warn)}
  .badge.enforce{color:var(--ok);border-color:var(--ok);box-shadow:0 0 12px -2px var(--ok);animation:pulseok 2.8s ease-in-out infinite}
  @keyframes pulseok{50%{box-shadow:0 0 20px 0 var(--ok)}}
  .grow{flex:1}
  .live{font-size:12px;color:var(--dim);text-transform:uppercase;letter-spacing:.5px}
  .live b{color:var(--ok);text-shadow:0 0 8px rgba(26,255,198,.5)}
  button.t,select{background:var(--chip);color:var(--ink);border:1px solid var(--line);
    border-radius:6px;padding:6px 10px;cursor:pointer;font-size:13px;transition:.2s}
  button.t:hover,select:hover{border-color:var(--accent);color:var(--accent);box-shadow:0 0 12px -4px var(--accent)}
  main{padding:18px 20px;max-width:1400px;margin:0 auto}
  .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:18px}
  .kpi{background:linear-gradient(180deg,color-mix(in srgb,var(--accent) 5%,var(--panel)),var(--panel));
    border:1px solid var(--line);border-radius:8px;padding:14px 16px;position:relative;overflow:hidden;
    box-shadow:0 0 0 1px rgba(var(--glow),.05),0 10px 26px -22px rgba(var(--glow),.85)}
  .kpi::before{content:"";position:absolute;top:0;left:-40%;height:1px;width:40%;
    background:linear-gradient(90deg,transparent,var(--accent),transparent);opacity:.8;animation:sweep 6s linear infinite}
  .kpi .n{font-size:28px;font-weight:700;color:var(--accent);text-shadow:0 0 14px rgba(var(--glow),.55);font-variant-numeric:tabular-nums}
  .kpi .l{font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:.7px;margin-top:2px}
  .kpi.alert{border-color:color-mix(in srgb,var(--bad) 55%,var(--line));box-shadow:0 0 0 1px rgba(255,122,44,.12),0 0 24px -16px var(--bad)}
  .kpi.alert .n{color:var(--bad);text-shadow:0 0 14px rgba(255,122,44,.6)}
  .kpi.alert::before{background:linear-gradient(90deg,transparent,var(--bad),transparent)}
  .cols{display:grid;grid-template-columns:1.4fr 1fr;gap:16px}
  @media(max-width:960px){.cols{grid-template-columns:1fr}}
  .panel{background:linear-gradient(180deg,color-mix(in srgb,var(--accent) 4%,var(--panel)),var(--panel));
    border:1px solid var(--line);border-radius:8px;margin-bottom:16px;overflow:hidden;position:relative;
    box-shadow:0 0 0 1px rgba(var(--glow),.05),0 12px 34px -24px rgba(var(--glow),.85)}
  .panel::before{content:"";position:absolute;top:0;left:-40%;height:1px;width:40%;
    background:linear-gradient(90deg,transparent,var(--accent),transparent);opacity:.85;animation:sweep 6s linear infinite}
  @keyframes sweep{to{left:100%}}
  @media(prefers-reduced-motion:reduce){body::before,.panel::before,.kpi::before,.badge.enforce,#scanline{animation:none}#scanline{display:none}}
  .panel h2{font-size:12px;text-transform:uppercase;letter-spacing:1px;color:var(--accent);
    margin:0;padding:11px 14px;border-bottom:1px solid var(--line);text-shadow:0 0 10px rgba(var(--glow),.35)}
  table{width:100%;border-collapse:collapse;font-size:13px}
  th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);white-space:nowrap}
  th{font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:.4px}
  td.wrap{white-space:normal;word-break:break-all;max-width:360px;color:var(--dim)}
  tr:hover td{background:var(--panel2)}
  .mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
  .sc{display:inline-block;min-width:26px;text-align:center;border-radius:6px;padding:1px 6px;font-weight:700;font-size:12px}
  .sc.z{color:var(--dim);background:transparent}
  .sc.lo{color:var(--warn);background:color-mix(in srgb,var(--warn) 16%,transparent)}
  .sc.hi{color:var(--bad);background:color-mix(in srgb,var(--bad) 18%,transparent)}
  .fl{font-size:11px;color:var(--bad)}
  .st4{color:var(--warn)} .st5{color:var(--bad)} .st2{color:var(--ok)}
  .tag{font-size:10px;padding:1px 6px;border-radius:999px;background:var(--chip);color:var(--dim);margin-left:6px}
  .tag.new{color:var(--bad);background:color-mix(in srgb,var(--bad) 15%,transparent)}
  /* GreyNoise / ASN intel verdict tags */
  .tag.intel{text-transform:uppercase;letter-spacing:.4px;font-weight:700}
  .tag.intel.targeted{color:var(--bad);border:1px solid var(--bad);box-shadow:0 0 9px -3px var(--bad)}
  .tag.intel.malicious{color:var(--bad);background:color-mix(in srgb,var(--bad) 16%,transparent)}
  .tag.intel.noise{color:var(--dim);border:1px solid var(--line)}
  .tag.intel.datacenter{color:var(--warn);border:1px solid color-mix(in srgb,var(--warn) 55%,transparent)}
  .tag.intel.benign{color:var(--ok);border:1px solid color-mix(in srgb,var(--ok) 45%,transparent)}
  .act{cursor:pointer;color:var(--accent);font-size:12px;border:none;background:none;padding:0}
  .bar{height:9px;border-radius:5px;background:var(--accent);opacity:.85}
  .barrow{display:flex;align-items:center;gap:8px;padding:5px 14px}
  .barrow .lbl{width:92px;font-size:12px;color:var(--dim)} .barrow .v{width:46px;text-align:right;font-size:12px}
  .barrow .track{flex:1;background:var(--panel2);border-radius:5px}
  footer{color:var(--dim);font-size:12px;padding:10px 20px 30px;max-width:1400px;margin:0 auto}
  .panel h2 .meta{text-transform:none;letter-spacing:0;color:var(--dim);font-weight:400;margin-left:8px}
  .aibrief{padding:14px 16px;white-space:pre-wrap;word-break:break-word;line-height:1.55;
    font:13px/1.55 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:var(--ink)}
  .panel.ai{border-color:var(--accent)}
  .panel.ai h2{color:var(--accent)}
  /* Humans vs machines */
  .panel.ga .gawrap{padding:4px 14px 14px;display:grid;grid-template-columns:1.1fr 1fr;gap:18px;align-items:center}
  @media(max-width:720px){.panel.ga .gawrap{grid-template-columns:1fr}}
  .gabar{display:flex;height:34px;border-radius:8px;overflow:hidden;border:1px solid var(--line);background:var(--panel2)}
  .gabar .seg{display:flex;align-items:center;justify-content:center;min-width:0;transition:width .6s cubic-bezier(.2,.7,.2,1);overflow:hidden}
  .gabar .seg span{font-size:11px;font-weight:700;letter-spacing:.3px;white-space:nowrap;padding:0 8px}
  .gabar .seg.hum{background:linear-gradient(90deg,color-mix(in srgb,var(--accent) 30%,transparent),color-mix(in srgb,var(--accent) 16%,transparent));color:var(--accent)}
  .gabar .seg.mac{background:linear-gradient(90deg,color-mix(in srgb,var(--bad) 16%,transparent),color-mix(in srgb,var(--bad) 30%,transparent));color:var(--bad)}
  .gaspark{position:relative}
  .gaspark .spark{width:100%;height:56px;display:block}
  .gaspark .ln{fill:none;stroke-width:1.4;vector-effect:non-scaling-stroke;filter:drop-shadow(0 0 3px currentColor)}
  .gaspark .ln.hum{stroke:var(--accent);color:var(--accent)}
  .gaspark .ln.mac{stroke:var(--bad);color:var(--bad);opacity:.85}
  .gaspark .pt.hum circle{fill:var(--accent)} .gaspark .pt.mac circle{fill:var(--bad)}
  .gaspark .legend{display:flex;gap:12px;align-items:center;font-size:10px;color:var(--dim);margin-top:2px}
  .gaspark .legend .k{text-transform:uppercase;letter-spacing:.5px}
  .gaspark .legend .k.hum{color:var(--accent)} .gaspark .legend .k.mac{color:var(--bad)}
  .gaspark .legend .k::before{content:"";display:inline-block;width:8px;height:2px;margin-right:4px;vertical-align:middle;background:currentColor}
  .gaspark .legend .rng{margin-left:auto}
  /* AI recommended actions */
  .aiacts{border-top:1px solid var(--line)}
  .aiacts h3{font-size:11px;text-transform:uppercase;letter-spacing:.7px;color:var(--dim);
    margin:0;padding:10px 14px;display:flex;align-items:center;gap:10px}
  .aiacts h3 .grow{flex:1}
  .aiacts h3 .meta{text-transform:none;letter-spacing:0;font-weight:400}
  .aiacts table td{white-space:normal}
  .aiacts td.rsn{color:var(--dim);max-width:520px}
  .rec{font-size:10px;font-weight:700;padding:2px 7px;border-radius:999px;letter-spacing:.5px}
  .rec.block{color:var(--bad);background:color-mix(in srgb,var(--bad) 16%,transparent)}
  .rec.watch{color:var(--warn);background:color-mix(in srgb,var(--warn) 16%,transparent)}
  .rec.tarpit{color:var(--accent);background:color-mix(in srgb,var(--accent) 16%,transparent)}
  .rec.clear{color:var(--ok);background:color-mix(in srgb,var(--ok) 14%,transparent)}
  details.rep{margin-top:4px} details.rep summary{cursor:pointer;color:var(--accent);font-size:11px}
  details.rep pre{white-space:pre-wrap;word-break:break-word;font:12px/1.5 ui-sans-serif,system-ui,sans-serif;color:var(--ink);
    background:var(--panel2);border-radius:8px;padding:10px 12px;margin:6px 0 0;max-height:320px;overflow:auto}
  .mode{font-size:10px;padding:1px 6px;border-radius:999px;background:var(--chip);color:var(--dim)}
  .mode.tarpit{color:var(--accent)}
  .stt{font-size:11px;color:var(--dim)} .stt.applied{color:var(--ok)} .stt.dismissed{opacity:.7}
  tr.done td{opacity:.55}
  .btns{display:flex;gap:10px;white-space:nowrap}
  button.t.danger{border-color:var(--bad);color:var(--bad)}
  button.t.small{padding:3px 8px;font-size:12px}
  .tag.ai{color:var(--accent);background:color-mix(in srgb,var(--accent) 15%,transparent)}
  .badge.on{color:var(--accent);border-color:var(--accent)} .badge.off{opacity:.45}
  #posture .badge{margin-left:4px}
  .edge{font-size:10px;padding:1px 6px;border-radius:999px;background:color-mix(in srgb,var(--ok) 15%,transparent);color:var(--ok)}
  .edge.no{background:var(--chip);color:var(--dim)}
  .panel h2 button.t.small{float:right;margin:-3px 0 -3px 8px}
</style>
<?php /* Shared Sentinel layout + contrast layer, after the page's own styles. */ $__sv = (int) @filemtime(__DIR__ . '/sentinel.css') + (int) @filemtime(__DIR__ . '/sentinel.js'); ?>
<link rel="stylesheet" href="/admin/security/sentinel.css?v=<?= $__sv ?>">
<script src="/admin/security/sentinel.js?v=<?= $__sv ?>" defer></script>
</head>
<body>
<div id="scanline"></div>
<header>
  <h1>PW&nbsp;<b>Sentinel</b></h1>
  <span id="modeBadge" class="badge <?=htmlspecialchars($boot['mode'])?>"><?=htmlspecialchars($boot['mode'])?></span>
  <span id="posture"></span>
  <span id="you" class="live"></span>
  <span class="grow"></span>
  <span class="live">updated <b id="clock">—</b> · auto every 5s</span>
  <a class="t" id="viewsLink" style="text-decoration:none" title="Heat maps, the B&amp; wall, campaigns and more">Views ↗</a>
  <a class="t" id="sitesLink" style="text-decoration:none" title="Hub: other servers reporting to this Sentinel, their keys, stats and scoped blocks">Sites ↗</a>
  <a class="t" id="intelLink" style="text-decoration:none" title="Threat feeds: the public lists Sentinel reads (Spamhaus DROP, Tor, AbuseIPDB), the signed feed it publishes, AbuseIPDB reporting">Intel ↗</a>
  <a class="t" id="devicesLink" style="text-decoration:none" title="Phones running the PW Sentinel app: what every app looks up, what was refused, posture, inventory, location">Devices ↗</a>
  <a class="t" id="gateLink" style="text-decoration:none" title="Sentinel Challenge: the proof-of-work gate — who is challenged, who solves it, the shadow list">Gate ↗</a>
  <a class="t" id="honeyLink" style="text-decoration:none" title="Honey domains: what the bait-only sites caught — attackers, credentials tried, bodies posted, blocks made">Honey ↗</a>
  <a class="t" id="geoLink" style="text-decoration:none" title="Geographic rules: block, tarpit or watch inbound traffic by continent, country, region, city or a map radius">Geo ↗</a>
  <button class="t" id="themeBtn">theme</button>
</header>
<main>
  <div class="kpis" id="kpis"></div>
  <div class="panel ga" id="gaPanel" style="display:none">
    <h2>Humans vs machines<span class="meta" id="gaMeta"></span></h2>
    <div class="gawrap">
      <div class="gabar" id="gaBar" title="Human sessions (GA) vs machine requests Sentinel logged"></div>
      <div class="gaspark" id="gaSpark"></div>
    </div>
  </div>
  <div class="panel ai" id="aiPanel" style="display:none">
    <h2>Latest AI analysis<span class="meta" id="aiMeta"></span></h2>
    <div class="aibrief" id="aiBrief"></div>
    <div class="aiacts" id="aiActs" style="display:none">
      <h3>Recommended actions
        <span class="meta" id="aiActsMeta"></span>
        <span class="grow"></span>
        <button class="t small danger" id="applyAllBtn" style="display:none">Apply all pending blocks</button>
      </h3>
      <table><thead><tr>
        <th>rec</th><th>ip</th><th></th><th>conf</th><th>peak</th><th>hits</th><th>why</th><th>status</th><th></th>
      </tr></thead><tbody id="aiActions"></tbody></table>
    </div>
  </div>
  <div class="cols">
    <div>
      <div class="panel">
        <h2>Live requests</h2>
        <div style="max-height:420px;overflow:auto">
          <table><thead><tr>
            <th>time</th><th>ip</th><th></th><th>method</th><th>path</th><th>stat</th><th>score</th>
          </tr></thead><tbody id="recent"></tbody></table>
        </div>
      </div>
      <div class="panel">
        <h2>Busiest &amp; riskiest IPs today</h2>
        <div style="max-height:380px;overflow:auto">
          <table><thead><tr>
            <th>ip</th><th></th><th>hits</th><th>errs</th><th>flag</th><th>max</th><th>history</th><th></th>
          </tr></thead><tbody id="topips"></tbody></table>
        </div>
      </div>
      <div class="panel">
        <h2>Paths drawing flags or errors</h2>
        <table><thead><tr><th>path</th><th>hits</th><th>errs</th><th>flag</th><th>max</th></tr></thead>
          <tbody id="paths"></tbody></table>
      </div>
    </div>
    <div>
      <div class="panel">
        <h2>Hostility score — today</h2>
        <div id="dist" style="padding:8px 0 12px"></div>
      </div>
      <div class="panel">
        <h2>Traffic by country</h2>
        <table><thead><tr><th>cc</th><th>hits</th><th>ips</th><th>flag</th></tr></thead>
          <tbody id="countries"></tbody></table>
      </div>
      <div class="panel">
        <h2>Blocklist <button class="t small" id="cfSyncBtn" style="display:none" title="Push every active block to Cloudflare IP Access Rules and remove stale ones">sync edge</button></h2>
        <table><thead><tr><th>ip</th><th>stops</th><th>edge</th><th>reason</th><th></th></tr></thead>
          <tbody id="blocklist"></tbody></table>
      </div>
    </div>
  </div>
</main>
<footer>
  Observe mode logs only — nothing is blocked until you switch <span class="mono">mode</span>
  to <span class="mono">enforce</span> in <span class="mono">includes/sec/config.php</span>.
  Block adds an IP to your own blocklist; it takes effect only in enforce mode.
  AI recommendations are advisory until you press Block (or turn on <span class="mono">ai_auto_apply</span>).
</footer>

<script>
const KEY = <?=json_encode($given)?>;
const boot = <?=json_encode($boot)?>;

const $ = s => document.querySelector(s);
$('#viewsLink').href = 'views.php?key=' + encodeURIComponent(KEY);
$('#sitesLink').href = 'sites.php?key=' + encodeURIComponent(KEY);
$('#intelLink').href = 'intel.php?key=' + encodeURIComponent(KEY);
$('#devicesLink').href = 'devices.php?key=' + encodeURIComponent(KEY);
$('#gateLink').href = 'gate.php?key=' + encodeURIComponent(KEY);
$('#honeyLink').href = 'honey.php?key=' + encodeURIComponent(KEY);
$('#geoLink').href = 'geo.php?key=' + encodeURIComponent(KEY);
const esc = s => (s==null?'':String(s)).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const scoreClass = n => n>=30?'hi':(n>0?'lo':'z');
const stClass = s => s>=500?'st5':(s>=400?'st4':(s?'st2':''));

function kpi(n,l,alert){return `<div class="kpi${alert?' alert':''}"><div class="n">${n}</div><div class="l">${l}</div></div>`}

function render(d){
  const s = d.summary||{};
  $('#kpis').innerHTML =
    kpi(s.requests??0,'requests today') +
    kpi(s.unique_ips??0,'unique IPs') +
    kpi(s.flagged??0,'flagged', (s.flagged|0)>0) +
    kpi(s.errors??0,'errors (4xx/5xx)') +
    kpi(s.avg_hostile_score??0,'avg hostile') +
    kpi(s.max_score??0,'peak score', (s.max_score|0)>=30) +
    ((d.posture||{}).decoys ? kpi((d.v3||{}).decoy_hits??0,'decoy trips', ((d.v3||{}).decoy_hits|0)>0) : '') +
    (d.mode==='enforce' ? kpi((d.v3||{}).refused??0,'refused'+(((d.v3||{}).tarpitted|0)>0?' · '+(d.v3||{}).tarpitted+' tarpitted':''),false) : '') +
    ((d.targeted|0)>0 ? kpi(d.targeted,'targeting you',true) : '');

  $('#recent').innerHTML = (d.recent||[]).map(r=>{
    const t=(r.ts||'').slice(11,19);
    const sc=`<span class="sc ${scoreClass(r.score)}">${r.score}</span>`;
    const fl=r.flags?`<span class="fl"> ${esc(r.flags)}</span>`:'';
    const p=esc(r.uri)+(r.qs?('?'+esc(r.qs)).slice(0,60):'');
    return `<tr><td class="mono">${t}</td><td class="mono">${esc(r.ip_str)}</td>
      <td class="mono">${esc(r.country||'')}</td><td>${esc(r.method||'')}</td>
      <td class="wrap">${p}${fl}</td><td class="${stClass(r.status)}">${r.status??''}</td>
      <td>${sc}</td></tr>`;
  }).join('');

  // IPs the analyst has a PENDING recommendation for -> tag them in the table
  const aiRec = {};
  (d.ai_actions||[]).forEach(a=>{ if(a.status==='pending' && !aiRec[a.ip_str]) aiRec[a.ip_str]=a.action; });

  $('#topips').innerHTML = (d.top_ips||[]).map(r=>{
    const known = (r.known ? `<span class="tag">seen ${r.prior_hits}×/7d</span>`
                           : `<span class="tag new">new</span>`)
                + (aiRec[r.ip_str] ? `<span class="tag ai">AI: ${aiRec[r.ip_str]}</span>` : '')
                + (r.verdict ? `<span class="tag intel ${esc(r.verdict)}" title="${esc(r.as_org||r.asn||'')}">${esc(r.verdict)}</span>` : '');
    const btn = (r.blocked
      ? `<button class="act" onclick="act('unblock','${esc(r.ip_str)}')">unblock</button>`
      : `<button class="act" onclick="act('block','${esc(r.ip_str)}')">block</button>
         <button class="act" onclick="act('tarpit','${esc(r.ip_str)}')">tarpit</button>`)
      + (d.gn_on && !r.verdict ? ` <button class="act" title="GreyNoise lookup (spends 1 of the quota: 10/day, or 50/week with a business-email key)" onclick="gn('${esc(r.ip_str)}',this)">gn?</button>` : '');
    return `<tr><td class="mono">${esc(r.ip_str)}</td><td class="mono">${esc(r.country||'')}</td>
      <td>${r.hits}</td><td>${r.errs}</td><td>${r.flagged}</td>
      <td><span class="sc ${scoreClass(r.max_score)}">${r.max_score}</span></td>
      <td>${known}</td><td>${btn}</td></tr>`;
  }).join('');

  $('#paths').innerHTML = (d.hot_paths||[]).map(r=>
    `<tr><td class="wrap">${esc(r.uri)}</td><td>${r.hits}</td><td>${r.errs}</td>
     <td>${r.flagged}</td><td><span class="sc ${scoreClass(r.max_score)}">${r.max_score}</span></td></tr>`
  ).join('') || '<tr><td class="wrap" style="color:var(--dim)">nothing suspicious today</td></tr>';

  $('#countries').innerHTML = (d.countries||[]).map(r=>
    `<tr><td class="mono">${esc(r.country)}</td><td>${r.hits}</td><td>${r.ips}</td><td>${r.flagged}</td></tr>`
  ).join('');

  const dist=d.dist||{}, labels={b0:'clean',b1:'1–14',b2:'15–29',b3:'30–49',b4:'50+'};
  const vals=['b0','b1','b2','b3','b4'].map(k=>+dist[k]||0); const mx=Math.max(1,...vals);
  $('#dist').innerHTML = ['b0','b1','b2','b3','b4'].map((k,i)=>{
    const v=vals[i], w=Math.round(v/mx*100);
    const col=k==='b0'?'var(--dim)':(k==='b4'||k==='b3'?'var(--bad)':'var(--warn)');
    return `<div class="barrow"><span class="lbl">${labels[k]}</span>
      <span class="track"><span class="bar" style="width:${w}%;background:${col};display:block"></span></span>
      <span class="v">${v}</span></div>`;
  }).join('');

  renderGa(d.ga||{});

  const cfOn = !!(d.posture||{}).cf_push;
  $('#cfSyncBtn').style.display = cfOn ? '' : 'none';
  $('#blocklist').innerHTML = (d.blocklist||[]).map(r=>
    `<tr><td class="mono">${esc(r.ip_str)}</td><td>${r.hits}</td>
     <td>${cfOn ? (r.edge ? '<span class="edge">CF</span>' : '<span class="edge no">origin</span>') : ''}</td>
     <td class="wrap">${r.mode==='tarpit'?'<span class="mode tarpit">tarpit</span> ':''}${esc(r.reason||'')}${r.expires?`<span class="tag">until ${esc(String(r.expires).slice(0,10))}</span>`:''}</td>
     <td><button class="act" onclick="act('unblock','${esc(r.ip_str)}')">remove</button></td></tr>`
  ).join('') || '<tr><td style="color:var(--dim)">empty — nobody blocked</td></tr>';

  const ab=d.ai_brief;
  if(ab && ab.brief){
    $('#aiPanel').style.display='';
    $('#aiMeta').textContent='— '+(ab.day||'')+(ab.model?(' · '+ab.model):'');
    $('#aiBrief').textContent=ab.brief;           // textContent = no HTML injection
    renderActions(d);
  } else {
    $('#aiPanel').style.display='none';
  }

  const badge=$('#modeBadge'); badge.textContent=d.mode; badge.className='badge '+d.mode;
  const you=d.you||{};
  $('#you').innerHTML = you.ip ? `you: <span class="mono">${esc(you.ip)}</span> ${you.trusted?'<b>trusted</b>':'<span style="color:var(--bad)">NOT trusted</span>'}`
    + (!you.trusted && you.net ? ` <button class="t small" id="trustMe" title="adds ${esc(you.net)} to Sentinel's trusted networks: never scored, blocked or tarpitted">trust this network</button>` : '')
    + ((you.nets||[]).length ? ` <span class="hint">· dashboard-trusted: ${(you.nets||[]).map(n=>`<span class="mono">${esc(n.cidr)}</span> <a href="#" class="untrust" data-cidr="${esc(n.cidr)}" title="stop trusting this network">×</a>`).join(', ')}</span>` : '')
    : '';
  const tm=$('#trustMe'); if(tm) tm.onclick=async()=>{ if(!confirm(`Trust ${you.net}? Anything from it is never scored, blocked or tarpitted.`))return; tm.disabled=true; await post({action:'trust_me'}); };
  document.querySelectorAll('#you .untrust').forEach(a=>a.onclick=async e=>{ e.preventDefault(); if(!confirm(`Stop trusting ${a.dataset.cidr}?`))return; await post({action:'untrust', cidr:a.dataset.cidr}); });
  const po=d.posture||{};
  $('#posture').innerHTML = [['tarpit',po.tarpit],['decoys',po.decoys],['edge push',po.cf_push]]
    .map(([n,on])=>`<span class="badge ${on?'on':'off'}" title="${n} ${on?'on':'off'} (config.php)">${n}</span>`).join('');
  $('#clock').textContent=new Date().toLocaleTimeString();
}

/* ---- Humans vs machines (GA baseline over Sentinel request volume) ----- */
function renderGa(ga){
  const panel=$('#gaPanel');
  if(!ga||!ga.on){ panel.style.display='none'; return; }
  panel.style.display='';
  const L=ga.latest||{}, h=+L.humans||0, m=+L.machines||0, tot=Math.max(1,h+m);
  const hp=Math.round(h/tot*100), mp=100-hp;
  $('#gaMeta').textContent = '— GA humans for '+(ga.ga_day||'?')+' (lags ~1 day) · machine = datacenter + attack-shaped requests';
  $('#gaBar').innerHTML =
    `<div class="seg hum" style="width:${Math.max(hp,hp>0?6:0)}%"><span>${h.toLocaleString()} humans</span></div>`+
    `<div class="seg mac" style="width:${Math.max(mp,mp>0?6:0)}%"><span>${m.toLocaleString()} machine</span></div>`;

  // 14-day dual sparkline, humans (cyan) over machines (orange).
  const s=ga.series||[]; if(s.length<2){ $('#gaSpark').innerHTML=''; return; }
  const W=100, H=46, pad=3, n=s.length;
  const mx=Math.max(1,...s.map(r=>Math.max(+r.humans||0,+r.machines||0)));
  const X=i=>pad+(W-2*pad)*(i/(n-1));
  const Y=v=>H-pad-(H-2*pad)*((+v||0)/mx);
  const line=key=>s.map((r,i)=>`${i?'L':'M'}${X(i).toFixed(1)},${Y(r[key]).toFixed(1)}`).join(' ');
  const dots=key=>s.map((r,i)=>`<circle cx="${X(i).toFixed(1)}" cy="${Y(r[key]).toFixed(1)}" r="0.9"/>`).join('');
  $('#gaSpark').innerHTML =
    `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" class="spark">
       <path d="${line('machines')}" class="ln mac"/>
       <path d="${line('humans')}" class="ln hum"/>
       <g class="pt mac">${dots('machines')}</g>
       <g class="pt hum">${dots('humans')}</g>
     </svg>
     <div class="legend"><span class="k hum">humans</span><span class="k mac">machines</span>
       <span class="rng">${esc(s[0].day)} → ${esc(s[n-1].day)}</span></div>`;
}

/* ---- AI recommended actions ------------------------------------------- */
let pendingDay = null;
function renderActions(d){
  const acts = d.ai_actions||[], cfg = d.ai_cfg||{};
  const box = $('#aiActs');
  if(!acts.length){ box.style.display='none'; return; }
  box.style.display='';
  const pending = acts.filter(a=>a.status==='pending');
  const pendBlocks = pending.filter(a=>a.action==='block');
  pendingDay = pendBlocks.length ? pendBlocks[0].day : null;
  $('#aiActsMeta').textContent = `· ${pending.length} pending · ` +
    (cfg.auto_apply ? `auto-apply ON (conf ≥${cfg.min_conf}, score ≥${cfg.min_score})` : 'auto-apply off') +
    ` · AI blocks last ${cfg.ttl_days>0 ? cfg.ttl_days+' days' : 'forever'}`;
  const ab = $('#applyAllBtn');
  ab.style.display = pendBlocks.length>1 ? '' : 'none';
  ab.textContent = `Apply all ${pendBlocks.length} pending blocks`;

  $('#aiActions').innerHTML = acts.map(a=>{
    const ip = esc(a.ip_str), id = a.id|0;
    const blocked = +a.blocked === 1;
    let status, btns;
    if (a.status==='pending'){
      status = `<span class="stt">pending</span>`;
      if (a.action==='block')
        btns = `<button class="t small danger" onclick="aiAct('ai_apply',${id},'${ip}')">Block</button>
                <button class="t small" onclick="aiAct('ai_apply',${id},'${ip}','tarpit')">Tarpit</button>
                <button class="t small" onclick="aiAct('ai_dismiss',${id})">Dismiss</button>`;
      else if (a.action==='tarpit')
        btns = `<button class="t small danger" onclick="aiAct('ai_apply',${id},'${ip}','tarpit')">Tarpit</button>
                <button class="t small" onclick="aiAct('ai_apply',${id},'${ip}','block')">Block instead</button>
                <button class="t small" onclick="aiAct('ai_dismiss',${id})">Dismiss</button>`;
      else
        btns = `<button class="t small" onclick="aiAct('ai_dismiss',${id})">Noted</button>
                <button class="t small danger" onclick="aiAct('ai_apply',${id},'${ip}','block')">Block anyway</button>`;
    } else if (a.status==='applied'){
      const exp = a.block_expires ? ' · until '+esc(String(a.block_expires).slice(0,16)) : '';
      status = blocked
        ? `<span class="stt applied">blocked (${esc(a.decided_by||'')})${exp}</span>`
        : `<span class="stt">applied, no longer on blocklist</span>`;
      btns = blocked ? `<button class="t small" onclick="act('unblock','${ip}')">unblock</button>` : '';
    } else { // dismissed / reverted
      status = `<span class="stt dismissed">${esc(a.status)}</span>`;
      btns = `<button class="t small" onclick="aiAct('ai_reopen',${id})">reopen</button>`;
    }
    if (blocked && a.status==='pending') status = `<span class="stt applied">already blocked</span>`;
    return `<tr class="${a.status==='pending'?'':'done'}">
      <td><span class="rec ${esc(a.action)}">${esc(a.action).toUpperCase()}</span></td>
      <td class="mono">${ip}</td><td class="mono">${esc(a.country||'')}</td>
      <td>${a.confidence}%</td>
      <td><span class="sc ${scoreClass(a.score)}">${a.score}</span></td>
      <td>${a.hits}</td>
      <td class="rsn">${esc(a.reason||'')}<span class="tag">${esc(a.day)}</span>
        ${a.report?`<details class="rep"><summary>case report</summary><pre>${esc(a.report)}</pre></details>`:''}</td>
      <td>${status}</td><td><div class="btns">${btns}</div></td></tr>`;
  }).join('');
}

async function post(fields){
  const b=new URLSearchParams(Object.assign({key:KEY,fmt:'action'},fields));
  try{const r=await fetch(location.pathname,{method:'POST',body:b});
    const j=await r.json(); if(!j.ok)alert('Failed: '+(j.err||'?')); refresh(); return j;}
  catch(e){alert('Network error')}
}
async function act(action, ip){
  if((action==='block'||action==='tarpit') && !confirm((action==='tarpit'?'Tarpit ':'Block ')+ip+'? (effective only in enforce mode)'))return;
  return post({action, ip});
}
async function aiAct(action, id, ip, mode){
  if(action==='ai_apply' && !confirm((mode==='tarpit'?'Tarpit ':'Block ')+ip+'? (effective only in enforce mode)'))return;
  return post(mode ? {action, id, mode} : {action, id});
}
async function gn(ip, btn){ if(btn){btn.textContent='…';btn.disabled=true;} return post({action:'gn_lookup', ip}); }
$('#cfSyncBtn').onclick = async ()=>{
  const j = await post({action:'cf_sync'});
  if(j && j.ok) alert(`Cloudflare sync: pushed ${j.pushed}, removed ${j.removed}, failed ${j.failed}`);
};
$('#applyAllBtn').onclick = async ()=>{
  if(!pendingDay) return;
  if(!confirm('Apply every pending BLOCK recommendation for '+pendingDay+'?')) return;
  const j = await post({action:'ai_apply_all', day:pendingDay});
  if(j && j.ok) console.log('applied', j.applied);
};

async function refresh(){
  try{const r=await fetch(location.pathname+'?fmt=json&key='+encodeURIComponent(KEY));
    render(await r.json());}catch(e){}
}

// theme
const tb=$('#themeBtn'), root=document.documentElement;
try{const sv=localStorage.getItem('sentinel-theme'); if(sv)root.dataset.theme=sv;}catch(e){}
tb.onclick=()=>{const n=root.dataset.theme==='dark'?'light':'dark';root.dataset.theme=n;
  try{localStorage.setItem('sentinel-theme',n)}catch(e){}};

render(boot);
// one-time count-up on the KPI numbers for a bit of flow on load
(function countUpKpis(){
  document.querySelectorAll('.kpi .n').forEach(el=>{
    const raw=(el.textContent||'').trim(); if(!/^\d+$/.test(raw)) return;
    const target=+raw; if(target<=1) return;
    const dur=800, t0=performance.now();
    const step=now=>{ const p=Math.min(1,(now-t0)/dur);
      el.textContent=String(Math.round(target*(1-Math.pow(1-p,3))));
      if(p<1) requestAnimationFrame(step); else el.textContent=String(target); };
    requestAnimationFrame(step);
  });
})();
$('#clock').textContent=new Date().toLocaleTimeString();
setInterval(refresh,5000);
</script>
</body>
</html>

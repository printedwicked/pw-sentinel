<?php
/**
 * PW Sentinel — Gate (the Sentinel Challenge page).
 *
 * What the proof-of-work gate is doing: challenges issued / solved / failed /
 * expired, solve rate and median solve time by difficulty, who is being
 * challenged and why, the shadow list (who WOULD be, while 'challenge' is
 * 'shadow'), and per-IP actions: put an address on "challenge" (a blocklist
 * row in mode 'challenge' — served the puzzle on every visit until it
 * expires) or lift it.
 *
 * Same gate as the dashboard: dash_token, fails closed, wrong key = plain 404.
 *
 * Open:  /admin/security/gate.php?key=TOKEN
 * Data:  ?key=..&fmt=json&days=7
 * Act:   POST key=..&fmt=action&action=challenge&ip=   (ttl = ai_block_ttl_days)
 *                                 action=lift&ip=
 */

if (!function_exists('sec_cfg')) { require_once __DIR__ . '/../../includes/sec/lib.php'; }
require_once __DIR__ . '/../../includes/sec/challenge.php';
$cfg = sec_cfg();

// 065: the dashboard token passes; a crew key (pwc_…) is sent to the Devices page; anyone else 404s.
if (!function_exists('sec_dash_gate')) { require_once __DIR__ . '/../../includes/sec/devices.php'; }
$ACTOR = sec_dash_gate($cfg);
$given = (string)($_REQUEST['key'] ?? '');
header('X-Robots-Tag: noindex, nofollow');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store');
$db = sec_db();

function sg_q(?PDO $db, string $sql, array $a = []): array {
    if (!$db) return [];
    try { $st = $db->prepare($sql); $st->execute($a); return $st->fetchAll(); } catch (\Throwable $e) { return []; }
}
function sg_migrated(?PDO $db): bool {
    static $ok = null; if ($ok !== null) return $ok; $ok = false;
    try { $ok = $db && (bool)$db->query("SHOW TABLES LIKE 'sec_challenge'")->fetch(); } catch (\Throwable $e) {}
    return $ok;
}

if (($_POST['fmt'] ?? '') === 'action') {
    header('Content-Type: application/json');
    $act = (string)($_POST['action'] ?? ''); $ip = trim((string)($_POST['ip'] ?? ''));
    $out = ['ok' => false];
    require_once __DIR__ . '/../../includes/sec/autopilot.php';
    if (!$db) $out = ['ok' => false, 'err' => 'no-db'];
    // Mode switch + autopilot live in sec_settings (no config.php edit).
    elseif ($act === 'mode') {
        $m = (string)($_POST['mode'] ?? '');
        if (in_array($m, ['off', 'shadow', 'on'], true)) $out = ['ok' => sec_setting_set('challenge_mode', $m, 'gate'), 'mode' => $m];
        elseif ($m === 'config') $out = ['ok' => sec_setting_set('challenge_mode', null, 'gate'), 'mode' => 'config'];
        else $out = ['ok' => false, 'err' => 'bad mode'];
        if ($out['ok'] && ($st = sec_autopilot_state()) && ($st['status'] ?? '') === 'armed') sec_autopilot_run($st, 'gate');
    }
    elseif ($act === 'autopilot') {
        $what = (string)($_POST['what'] ?? '');
        if ($what === 'arm')         $out = ['ok' => true, 'state' => sec_autopilot_arm('gate')];
        elseif ($what === 'cancel')  $out = ['ok' => true, 'state' => sec_autopilot_cancel('gate')];
        elseif ($what === 'tick')    { $st = sec_autopilot_state(); $out = ['ok' => (bool)$st, 'state' => $st ? sec_autopilot_run($st, 'gate') : null]; }
        else $out = ['ok' => false, 'err' => 'bad autopilot action'];
    }
    elseif (!filter_var($ip, FILTER_VALIDATE_IP)) $out = ['ok' => false, 'err' => 'bad ip'];
    elseif ($act === 'challenge') $out = ['ok' => sec_block_ip($db, $ip, 'manual: challenge from Gate', (int)($cfg['ai_block_ttl_days'] ?? 3), 'challenge')];
    elseif ($act === 'lift')      $out = ['ok' => sec_unblock_ip($db, $ip)];
    else $out = ['ok' => false, 'err' => 'unknown action'];
    echo json_encode($out); exit;
}

function sg_data(?PDO $db, array $cfg, int $days): array {
    $c = sec_ch_cfg();
    $tot = sg_q($db, 'SELECT COUNT(*) n, SUM(result="solved") solved, SUM(result="failed") failed, SUM(result="expired") expired, SUM(result="issued") pending,
                             COUNT(DISTINCT ip_str) ips FROM sec_challenge WHERE ts >= (NOW() - INTERVAL ? DAY)', [$days])[0] ?? [];
    foreach (['n','solved','failed','expired','pending','ips'] as $k) $tot[$k] = (int)($tot[$k] ?? 0);
    // solve time percentiles per difficulty (small table: fetch and compute)
    $times = sg_q($db, 'SELECT difficulty, solve_ms FROM sec_challenge WHERE result = "solved" AND solve_ms IS NOT NULL AND ts >= (NOW() - INTERVAL ? DAY)', [$days]);
    $byD = [];
    foreach ($times as $t) $byD[(int)$t['difficulty']][] = (int)$t['solve_ms'];
    $diff = [];
    foreach ($byD as $d => $arr) { sort($arr); $n = count($arr);
        $diff[] = ['difficulty' => $d, 'n' => $n, 'p50' => $arr[intdiv($n, 2)], 'p90' => $arr[min($n - 1, (int)floor($n * 0.9))], 'max' => $arr[$n - 1]]; }
    usort($diff, fn($a, $b) => $a['difficulty'] <=> $b['difficulty']);
    $recent = sg_q($db, 'SELECT id, UNIX_TIMESTAMP(ts) ts, ip_str, country, fp, uri, ua, prior, why, difficulty, result, solve_ms FROM sec_challenge WHERE ts >= (NOW() - INTERVAL ? DAY) ORDER BY id DESC LIMIT 120', [$days]);
    $byIp = sg_q($db, 'SELECT ip_str, MIN(country) country, COUNT(*) n, SUM(result="solved") solved, SUM(result="failed") failed, MAX(prior) prior, UNIX_TIMESTAMP(MAX(ts)) last,
                              SUBSTRING_INDEX(GROUP_CONCAT(why ORDER BY ts DESC SEPARATOR "\n"), "\n", 1) why
                         FROM sec_challenge WHERE ts >= (NOW() - INTERVAL ? DAY) AND ip_str IS NOT NULL GROUP BY ip_str ORDER BY n DESC LIMIT 60', [$days]);
    // shadow: who would have been challenged (flag on the event row)
    $shadow = sg_q($db, 'SELECT ip_str, MIN(country) country, COUNT(*) n, MAX(score) max_score, UNIX_TIMESTAMP(MAX(ts)) last,
                                GROUP_CONCAT(DISTINCT flags ORDER BY flags SEPARATOR ",") flags,
                                SUBSTRING_INDEX(GROUP_CONCAT(uri ORDER BY ts DESC SEPARATOR "\n"), "\n", 1) top_uri,
                                SUBSTRING_INDEX(GROUP_CONCAT(ua ORDER BY ts DESC SEPARATOR "\n"), "\n", 1) ua
                           FROM sec_events WHERE ts >= (NOW() - INTERVAL ? DAY) AND FIND_IN_SET("would_challenge", COALESCE(flags,"")) > 0 AND ip_str IS NOT NULL
                          GROUP BY ip_str ORDER BY n DESC LIMIT 80', [$days]);
    foreach ($shadow as &$s) { $f = array_values(array_unique(array_filter(explode(',', (string)$s['flags'])))); sort($f); $s['flags'] = implode(',', $f); }
    unset($s);
    $served = (int)(sg_q($db, 'SELECT COUNT(*) n FROM sec_events WHERE ts >= (NOW() - INTERVAL ? DAY) AND FIND_IN_SET("challenged", COALESCE(flags,"")) > 0', [$days])[0]['n'] ?? 0);
    $listed = sg_q($db, 'SELECT ip_str, reason, UNIX_TIMESTAMP(added) added, UNIX_TIMESTAMP(expires) expires, hits FROM sec_blocklist WHERE mode = "challenge" AND (expires IS NULL OR expires > NOW(3)) ORDER BY added DESC LIMIT 100');
    $bl = [];
    foreach (sg_q($db, 'SELECT ip_str, mode FROM sec_blocklist WHERE expires IS NULL OR expires > NOW(3)') as $b) $bl[$b['ip_str']] = $b['mode'];
    foreach ($byIp as &$r)   $r['wall'] = $bl[$r['ip_str']] ?? null;
    foreach ($shadow as &$r) $r['wall'] = $bl[$r['ip_str']] ?? null;
    unset($r);
    require_once __DIR__ . '/../../includes/sec/autopilot.php';
    $ap = sec_autopilot_state();
    return ['days' => $days, 'migrated' => sg_migrated($db), 'config' => $c + ['secret' => null, 'mode_site' => (string)($cfg['mode'] ?? 'observe')],
            'autopilot' => $ap, 'mode_src' => (function_exists('sec_setting') && sec_setting('challenge_mode', null) !== null) ? 'setting' : 'config',
            'totals' => $tot, 'served' => $served, 'diff' => $diff, 'recent' => $recent, 'by_ip' => $byIp, 'shadow' => $shadow, 'listed' => $listed];
}

$days = max(1, min(30, (int)($_GET['days'] ?? 7)));
if (($_GET['fmt'] ?? '') === 'json') {
    header('Content-Type: application/json');
    try { echo json_encode(sg_data($db, $cfg, $days)); }
    catch (\Throwable $e) { echo json_encode(['error' => isset($_GET['debug']) ? $e->getMessage() : 'error']); }
    exit;
}
$BOOT = ['mode' => (string)($cfg['mode'] ?? 'observe'), 'challenge' => sec_ch_cfg()['mode'], 'migrated' => sg_migrated($db), 'key' => $given];
define('SG_PAGE', 1);
require __DIR__ . '/gate.html.php';

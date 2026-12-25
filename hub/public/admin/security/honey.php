<?php
/**
 * PW Sentinel — Honey (the honey-domain page).
 *
 * What the honeypot sites caught: who came, which bait they took, the
 * credentials they tried (their input, nobody's real secret), the bodies they
 * posted, and the blocks that followed. Everything here comes from the sec_honey
 * table, filled by hub/ingest.php for sites with kind = 'honeypot'.
 *
 * Same gate as the dashboard: dash_token, fails closed, wrong key = plain 404.
 *
 * Open:  /admin/security/honey.php?key=TOKEN
 * Data:  ?key=..&fmt=json&days=7
 * Act:   POST key=..&fmt=action&action=unblock&ip=
 */

if (!function_exists('sec_cfg')) { require_once __DIR__ . '/../../includes/sec/lib.php'; }
require_once __DIR__ . '/../../includes/sec/honey.php';
$cfg = sec_cfg();

// 065: the dashboard token passes; a crew key (pwc_…) is sent to the Devices page; anyone else 404s.
if (!function_exists('sec_dash_gate')) { require_once __DIR__ . '/../../includes/sec/devices.php'; }
$ACTOR = sec_dash_gate($cfg);
$given = (string)($_REQUEST['key'] ?? '');
header('X-Robots-Tag: noindex, nofollow');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store');
$db = sec_db();

function sy_migrated(?PDO $db): bool {
    static $ok = null; if ($ok !== null) return $ok; $ok = false;
    try { $ok = $db && (bool)$db->query("SHOW TABLES LIKE 'sec_honey'")->fetch(); } catch (\Throwable $e) {}
    return $ok;
}

if (($_POST['fmt'] ?? '') === 'action') {
    header('Content-Type: application/json');
    $act = (string)($_POST['action'] ?? ''); $ip = trim((string)($_POST['ip'] ?? ''));
    if (!$db) { echo json_encode(['ok' => false, 'err' => 'no-db']); exit; }
    if (!filter_var($ip, FILTER_VALIDATE_IP)) { echo json_encode(['ok' => false, 'err' => 'bad ip']); exit; }
    if ($act === 'unblock') { echo json_encode(['ok' => sec_unblock_ip($db, $ip)]); exit; }
    if ($act === 'block') {
        require_once __DIR__ . '/../../includes/sec/hub.php';
        echo json_encode(['ok' => sec_hub_block_ip($db, $ip, 'honey: manual from Honey page', max(1, (int)($cfg['honey_block_days'] ?? 14)), 'block', 1, 'all')]); exit;
    }
    echo json_encode(['ok' => false, 'err' => 'unknown action']); exit;
}

$days = max(1, min(30, (int)($_GET['days'] ?? 7)));
if (($_GET['fmt'] ?? '') === 'json') {
    header('Content-Type: application/json');
    try {
        $d = sec_honey_stats($db, $days);
        $bl = [];
        if ($db) { try { foreach ($db->query('SELECT ip_str, mode, UNIX_TIMESTAMP(expires) expires FROM sec_blocklist WHERE expires IS NULL OR expires > NOW(3)') as $b) $bl[$b['ip_str']] = $b; } catch (\Throwable $e) {} }
        foreach ($d['ips'] as &$r) { $r['wall'] = $bl[$r['ip_str']]['mode'] ?? null; $r['wall_until'] = $bl[$r['ip_str']]['expires'] ?? null; }
        unset($r);
        echo json_encode(['days' => $days, 'migrated' => sy_migrated($db),
                          'config' => ['block_days' => (int)($cfg['honey_block_days'] ?? 14), 'report' => !empty($cfg['abuseipdb_report']), 'mode' => (string)($cfg['mode'] ?? 'observe')]] + $d,
                         JSON_INVALID_UTF8_SUBSTITUTE);
    } catch (\Throwable $e) { echo json_encode(['error' => isset($_GET['debug']) ? $e->getMessage() : 'error']); }
    exit;
}
$BOOT = ['mode' => (string)($cfg['mode'] ?? 'observe'), 'migrated' => sy_migrated($db), 'key' => $given];
define('SY_PAGE', 1);
require __DIR__ . '/honey.html.php';

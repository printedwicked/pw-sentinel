<?php
/**
 * PW Sentinel hub — PW Guard bridge (phones on the VPN).
 *
 * PW Guard (guard/pw-guard.py, on the server) filters the DNS of
 * every phone on the VPN. A phone linked to its VPN node on the Devices page
 * (sec_fleet_devices.vpn_node) has its lookups and refusals reported here by
 * PW Guard, straight into that phone's own card — so the phone runs ONE tunnel (the
 * VPN) instead of the VPN plus the Sentinel app's local DNS tunnel fighting over it.
 *
 *   GET  ?fmt=map     → { ok, devices: [ { id, node, node_id, name, rules_rev, domains[] } ], config }
 *                        (phones, and PCs/tablets with the PW Sentinel agent — hub/endpoint.php)
 *   POST {node, ...}  → the same report body the app sends to hub/device.php (events,
 *                        guard, net, device), stored under the device linked to node
 *                        → { ok, id, accepted }
 *
 * Who may call it: header X-Sentinel-Guard must equal config 'guard_token', AND the
 * connection must come from this machine or the VPN (REMOTE_ADDR loopback or
 * 100.64.0.0/10 / fd7a:115c:a1e0::/48) — i.e. pw-guard.py talking to Apache on
 * 127.0.0.1:8080 once the site runs on the server. Through Cloudflare REMOTE_ADDR is a
 * Cloudflare edge, so this endpoint is unreachable from the internet even with the token.
 * Anything wrong → plain 404. Under the skip_prefix: never logged or scored.
 */

if (!function_exists('sec_cfg')) { require_once __DIR__ . '/../../../includes/sec/lib.php'; }
require_once __DIR__ . '/../../../includes/sec/devices.php';
require_once __DIR__ . '/../../../includes/sec/trust.php';        // 087: the VPN control server lookup behind sec_dev_by_node

header('Cache-Control: no-store');
header('X-Robots-Tag: noindex, nofollow');

$cfg   = sec_cfg();
$token = (string)($cfg['guard_token'] ?? '');
$given = (string)($_SERVER['HTTP_X_SENTINEL_GUARD'] ?? '');
$peer  = (string)($_SERVER['REMOTE_ADDR'] ?? '');
$local = in_array($peer, ['127.0.0.1', '::1'], true)
      || sec_ip_in_cidr($peer, '100.64.0.0/10') || sec_ip_in_cidr($peer, 'fd7a:115c:a1e0::/48');
if ($token === '' || strlen($token) < 32 || !hash_equals($token, $given) || !$local) sec_dev_deny();

$db = sec_db();
if (!$db || !sec_dev_migrated($db)) sec_dev_deny();
header('Content-Type: application/json');

$method = (string)($_SERVER['REQUEST_METHOD'] ?? '');
if ($method === 'GET' && ($_GET['fmt'] ?? '') === 'map') {
    try { $rows = $db->query("SELECT * FROM sec_fleet_devices WHERE status = 'active' AND vpn_node IS NOT NULL AND vpn_node <> ''")->fetchAll(); }
    catch (\Throwable $e) { $rows = []; }                         // older schema: no vpn_node column
    $out = [];
    foreach ($rows as $r) {
        $rules = sec_dev_rules($db, (int)$r['id']);
        $out[] = ['id' => (int)$r['id'], 'node' => $r['vpn_node'], 'node_id' => isset($r['vpn_node_id']) ? (int)$r['vpn_node_id'] : null, 'name' => $r['name'], 'rules_rev' => $rules['rev'], 'domains' => $rules['domains']];
    }
    echo json_encode(['ok' => 1, 'devices' => $out, 'config' => ['keep_days' => max(1, (int)($cfg['device_keep_days'] ?? 30))]], JSON_UNESCAPED_SLASHES);
    exit;
}

if ($method !== 'POST') sec_dev_deny();
$len = (int)($_SERVER['CONTENT_LENGTH'] ?? 0);
if ($len > SEC_DEV_MAX_BODY) sec_dev_deny();
$raw = file_get_contents('php://input', false, null, 0, SEC_DEV_MAX_BODY + 1);
if ($raw === false || strlen($raw) > SEC_DEV_MAX_BODY) sec_dev_deny();
if (($_SERVER['HTTP_CONTENT_ENCODING'] ?? '') === 'gzip') { $raw = @gzdecode($raw, SEC_DEV_MAX_JSON); if ($raw === false) sec_dev_deny(); }
$in = json_decode($raw, true);
if (!is_array($in) || !is_string($in['node'] ?? null)) sec_dev_deny();

try {
    $dev = sec_dev_by_node($db, strtolower($in['node']), (int)($in['node_id'] ?? 0), (int)($in['user_id'] ?? 0));   // pw-guard 1.2 sends user_id
} catch (\Throwable $e) { $dev = null; }
if (!$dev || $dev['status'] !== 'active') sec_dev_deny();
$id = (int)$dev['id'];

$rows = [];
foreach (array_slice(is_array($in['events'] ?? null) ? $in['events'] : [], 0, SEC_DEV_MAX_BATCH) as $e) {
    if (is_array($e) && ($r = sec_dev_event($e))) $rows[] = $r;
}
// PW Guard speaks for the guard and the VPN link only; the app keeps model, posture,
// battery, location and RF. Only guard/net/events are taken from this report.
$touch = ['guard' => is_array($in['guard'] ?? null) ? $in['guard'] + ['on' => 1, 'via' => 'vpn'] : ['on' => 1, 'via' => 'vpn']];
// When PW Guard last spoke for this phone and whether its VPN node was up — hub/device.php
// hands this to the phone app so its Guard tab can say "On · PW Guard via VPN".
$touch['guard']['vpn_at'] = time();
$touch['guard']['vpn_online'] = !empty($in['net']['online']);
// app-less phone: the VPN is its only network view. A device running the PW Sentinel agent
// (hub/endpoint.php sets platform) reports its own, richer network state — keep that.
if (is_array($in['net'] ?? null) && empty($dev['android']) && empty($dev['platform'])) $touch['net'] = $in['net'];
try {
    $n = sec_dev_store($db, $id, $rows);
    sec_dev_touch($db, $id, $touch, $n);
    sec_dev_prune($db, (int)($cfg['device_keep_days'] ?? 30));
    echo json_encode(['ok' => 1, 'id' => $id, 'accepted' => $n]);
} catch (\Throwable $e) {
    echo json_encode(['ok' => 0, 'err' => 'store']);
}

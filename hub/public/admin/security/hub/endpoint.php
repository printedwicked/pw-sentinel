<?php
/**
 * PW Sentinel hub — PCs, laptops and tablets on the VPN (the PW Sentinel agent).
 *
 * The agent (agents/windows, a SYSTEM scheduled task) reports only over the
 * VPN, to the agent gateway on the server (guard/sentinel-agent-gw.py,
 * listening on the server's VPN address only). The gateway knows which VPN node is talking
 * from the WireGuard source address — something the machine can't fake — and forwards the
 * report here with that node name. So no key or password lives on the machine; leaving the
 * VPN (or being removed from it) is what cuts a device off.
 *
 *   POST {node, node_id, user, ip, report: {agent_ver, device, posture, net, policy_state, apps?, events?}}
 *        → { ok, id, created, name, policy, rules_rev }
 *
 * A node with no device yet gets one (platform from the report, linked by vpn_node), unless
 * config 'endpoint_autoenrol' is false. Its DNS already flows into the same card through
 * PW Guard (hub/guard.php), and Devices-page domain rules reach it through PW Guard too.
 *
 * Who may call it: exactly as hub/guard.php — header X-Sentinel-Guard = config 'guard_token'
 * AND the connection from this machine or the VPN. Anything wrong → plain 404.
 */

if (!function_exists('sec_cfg')) { require_once __DIR__ . '/../../../includes/sec/lib.php'; }
require_once __DIR__ . '/../../../includes/sec/devices.php';
require_once __DIR__ . '/../../../includes/sec/trust.php';        // 068: trust tiers

header('Cache-Control: no-store');
header('X-Robots-Tag: noindex, nofollow');

$cfg   = sec_cfg();
$token = (string)($cfg['guard_token'] ?? '');
$given = (string)($_SERVER['HTTP_X_SENTINEL_GUARD'] ?? '');
$peer  = (string)($_SERVER['REMOTE_ADDR'] ?? '');
$local = in_array($peer, ['127.0.0.1', '::1'], true)
      || sec_ip_in_cidr($peer, '100.64.0.0/10') || sec_ip_in_cidr($peer, 'fd7a:115c:a1e0::/48');
if ($token === '' || strlen($token) < 32 || !hash_equals($token, $given) || !$local) sec_dev_deny();
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') sec_dev_deny();

$db = sec_db();
if (!$db || !sec_dev_migrated($db)) sec_dev_deny();
header('Content-Type: application/json');

$len = (int)($_SERVER['CONTENT_LENGTH'] ?? 0);
if ($len > SEC_DEV_MAX_BODY) sec_dev_deny();
$raw = file_get_contents('php://input', false, null, 0, SEC_DEV_MAX_BODY + 1);
if ($raw === false || strlen($raw) > SEC_DEV_MAX_BODY) sec_dev_deny();
if (($_SERVER['HTTP_CONTENT_ENCODING'] ?? '') === 'gzip') { $raw = @gzdecode($raw, SEC_DEV_MAX_JSON); if ($raw === false) sec_dev_deny(); }
$in = json_decode($raw, true);
$node = strtolower((string)($in['node'] ?? ''));
if (!is_array($in) || !preg_match('/^[a-z0-9][a-z0-9-]{0,62}$/', $node) || !is_array($in['report'] ?? null)) sec_dev_deny();
$rep = $in['report'];

$cut = static fn($v, int $n) => ($v === null || $v === '') ? null : mb_substr(trim((string)$v), 0, $n);
$dev = is_array($rep['device'] ?? null) ? $rep['device'] : [];
// what the card calls the agent: "2.0.2 exe/arm64" for pwsentinel.exe, "1.1.0 ps1" for the script
$ag = is_array($rep['agent'] ?? null) ? $rep['agent'] : [];
$agentVer = $cut($rep['agent_ver'] ?? null, 12);
if ($agentVer !== null) {
    $plat = strtolower((string)($dev['platform'] ?? 'windows'));
    $agentVer .= (($ag['kind'] ?? '') === 'exe')
        ? ' exe/' . preg_replace('/[^a-z0-9]/', '', strtolower((string)($ag['arch'] ?? '')))
        : ($plat === 'linux' ? ' sh' : ' ps1');
}
$platform = strtolower((string)($dev['platform'] ?? ''));
if (!in_array($platform, ['windows', 'macos', 'linux', 'android', 'ios'], true)) $platform = null;

// ---- the device this node belongs to (create it on first contact)
$created = false;
try {
    $nodeId = (int)($in['node_id'] ?? 0);                          // gateway 1.5
    $row = sec_dev_by_node($db, $node, $nodeId, (int)($in['user_id'] ?? 0));   // the user gates a re-link by name
} catch (\Throwable $e) { sec_dev_deny(); }                       // older schema: no vpn_node column
if ($row === false) sec_dev_deny();                               // can't tell whose card this is yet: next check-in
if (!$row) {
    if (array_key_exists('endpoint_autoenrol', $cfg) && !$cfg['endpoint_autoenrol']) sec_dev_deny();
    $name = $cut($dev['hostname'] ?? null, 80) ?: $node;
    // New agent devices start in MONITOR (observe only); they auto-promote to enforce
    // after the soak window (sec_dev_autopromote, below). Falls back cleanly if 061 is pending.
    try {
        $db->prepare('INSERT INTO sec_fleet_devices (name, model, vpn_node, app_ver, mode) VALUES (?,?,?,?,"monitor")')
           ->execute([$name, $cut($dev['model'] ?? null, 120), $node, $cut($agentVer, 20)]);
    } catch (\Throwable $e) {
        $db->prepare('INSERT INTO sec_fleet_devices (name, model, vpn_node, app_ver) VALUES (?,?,?,?)')
           ->execute([$name, $cut($dev['model'] ?? null, 120), $node, $cut($agentVer, 20)]);
    }
    $id = (int)$db->lastInsertId();
    if ($nodeId > 0) sec_dev_link_node($db, $id, $node, $nodeId);
    sec_dev_audit($db, $id, 'enrolled', 'VPN node ' . $node . ' (user ' . $cut($in['user'] ?? '?', 40) . ') — PW Sentinel agent ' . $cut($rep['agent_ver'] ?? '?', 20) . ' — monitor');
    $row = sec_dev_get($db, $id);
    $created = true;
}
if (!$row || $row['status'] !== 'active') sec_dev_deny();         // paused / revoked: the agent goes quiet
$id = (int)$row['id'];

// ---- 065: the node's the VPN control server user (gateway 1.3 passes user_id) — set once, so a crew key sees its own agents
// Only a card with no user yet takes one; a reporting
// node never moves a card to its own user (that is how a node could take over a card).
$hsUser = (int)($in['user_id'] ?? 0);
if ($hsUser > 0 && $hsUser !== SEC_HS_TAGGED_USER && (int)($row['hs_user'] ?? 0) <= 0) {
    try { $db->prepare('UPDATE sec_fleet_devices SET hs_user = ? WHERE id = ?')->execute([$hsUser, $id]); $row['hs_user'] = $hsUser; } catch (\Throwable $e) {}
}

// ---- what the agent saw
$events = [];
foreach (array_slice(is_array($rep['events'] ?? null) ? $rep['events'] : [], 0, 500) as $e) {
    if (is_array($e) && ($r = sec_dev_event($e))) $events[] = $r;
}
$net = is_array($rep['net'] ?? null) ? $rep['net'] : [];
$net += ['type' => 'vpn', 'vpn' => 1, 'via' => 'VPN', 'online' => true];
if (!empty($in['ip']) && filter_var($in['ip'], FILTER_VALIDATE_IP)) $net['vpn_ip'] = $in['ip'];
$touch = [
    'device'  => ['model' => $dev['model'] ?? null,
                  'battery' => $dev['battery'] ?? null, 'charging' => $dev['charging'] ?? null],
    'net'     => $net,
    'posture' => is_array($rep['posture'] ?? null) ? $rep['posture'] : null,
    'app_ver' => $cut($agentVer, 20),
];
// the client IP sec_dev_touch records is the gateway's; record the node's VPN address instead
$_SERVER['REMOTE_ADDR'] = filter_var($in['ip'] ?? '', FILTER_VALIDATE_IP) ? $in['ip'] : $peer;
unset($_SERVER['HTTP_X_FORWARDED_FOR']); if (($eh = (string)(sec_cfg()['edge_ip_header'] ?? '')) !== '') unset($_SERVER[$eh]);

try {
    $n = sec_dev_store($db, $id, $events);
    sec_dev_touch($db, $id, $touch, $n);
    $apps = 0;
    if (is_array($rep['apps'] ?? null) && $rep['apps']) $apps = sec_dev_apps($db, $id, $rep['apps']);
    try {                                                          // policy columns an older schema lacks
        $db->prepare('UPDATE sec_fleet_devices SET platform = COALESCE(?, platform), os_ver = COALESCE(?, os_ver), policy_state = COALESCE(?, policy_state) WHERE id = ?')
           ->execute([$platform, $cut($dev['os_ver'] ?? null, 80),
                      is_array($rep['policy_state'] ?? null) ? mb_substr(json_encode($rep['policy_state'], JSON_UNESCAPED_SLASHES), 0, 4000) : null, $id]);
    } catch (\Throwable $e) {}
    sec_dev_prune($db, (int)($cfg['device_keep_days'] ?? 30));
    $over = null;
    try { $over = json_decode((string)($db->query('SELECT policy_json FROM sec_fleet_devices WHERE id = ' . $id)->fetchColumn() ?: ''), true); } catch (\Throwable $e) {}
    sec_dev_autopromote($db, $id);                                // monitor → enforce after the soak window
    if ($created || ($row['trust_note'] ?? null) === SEC_TRUST_ADOPT_PENDING) { try { sec_trust_adopt($db, $id); } catch (\Throwable $e) {} }   // 068: joined by a pre-tagged invite key
    try { sec_trust_sync($db, $id); } catch (\Throwable $e) {}      // 068: posture demotion / re-promotion, no-op when unchanged
    $mode = sec_dev_mode($db, $id);
    $rules = sec_dev_rules($db, $id);
    $vg = [];
    try { $vg = sec_dev_vpn_guard($db, sec_dev_get($db, $id) ?: ['id' => $id]); } catch (\Throwable $e) {}
    $out = ['ok' => 1, 'id' => $id, 'created' => $created, 'name' => $row['name'], 'accepted' => $n, 'apps' => $apps,
            'mode' => $mode, 'vpn_guard' => $vg,
            'policy' => sec_dev_policy(is_array($over) ? $over : null, $mode), 'rules_rev' => $rules['rev']];
    // 066: a dashboard key pushed from the Devices page rides along once, to the exe agent only (2.2.4+ stores it)
    // — and only to a build that stores it: an older exe would drop the one-time key on the floor.
    if (($ag['kind'] ?? '') === 'exe' && version_compare((string)($rep['agent_ver'] ?? '0'), '2.2.4', '>=')
        && ($pk = sec_dev_pushkey_take($db, $cfg, $id)) !== null) $out['dash_key'] = $pk;
    echo json_encode($out, JSON_UNESCAPED_SLASHES);
} catch (\Throwable $e) {
    echo json_encode(['ok' => 0, 'err' => 'store']);
}

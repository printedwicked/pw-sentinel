<?php
/**
 * PW Sentinel hub — device telemetry (the PW Sentinel Android app).
 *
 * Enrol:   POST /admin/security/hub/device.php?fmt=enrol&key=<dash_token | invite code | crew key>
 *          { "name": "the phone", "model": "Pixel 9", "android": "16", "patch": "<yyyy-mm-dd>", "app_ver": "1.1" }
 *          → { "ok": 1, "id": N, "key": "pwd_N_…" }             (the key is shown ONCE)
 *
 * Report:  POST /admin/security/hub/device.php   header X-Sentinel-Device: pwd_N_…
 *          { "v": 1, "app_ver": "1.1",
 *            "device":  { "model", "android", "patch", "battery": 0-100, "charging": 0|1 },
 *            "net":     { "type": "wifi|cell|none", "carrier", "ssid", "ip", "roaming", "metered", "vpn" },
 *            "posture": { "lock", "dev_opts", "adb", "root", "unknown_sources", "patch_age_d", … },
 *            "guard":   { "on", "feed_count", "feed_at", "feed_signed", "uptime_s" },
 *            "loc":     { "lat", "lon", "acc", "at" },                                  (optional)
 *            "apps":    [ { "pkg", "label", "ver", "inst", "sys", "first", "upd" }, … ], (optional, full inventory)
 *            "rf":      [ { "k":"wifi|bt|nfc", "id":"BSSID/MAC/UID", "l":"SSID/name", "rssi":-55, "ch":36,
 *                           "freq":5180, "x":"WPA2|ble|classic|tech", "v":"vendor", "src":"manual|auto",
 *                           "lat":.., "lon":.., "acc":.., "t":.., "n":1 }, … ],  (optional RF recon)
 *            "rules_rev": "…",                                                          (what the phone has)
 *            "events":  [ { "t": 1729600000.1, "k": "dns", "app": "com.x", "d": "api.x.com", "ip": "203.0.113.4", "n": 12 },
 *                         { "t": …, "k": "block", "app": "com.x", "d": "tracker.io", "a": "feed|rule|app", "w": "why" }, … ] }
 *          → { "ok": 1, "accepted": N, "apps": M, "rules": { "rev", "domains": [...], "apps": [...] } | null,
 *              "vpn_guard": { "linked", "on", "node", "host", "at", "lookups_24h", "blocked_24h", "feed_hits_24h", "feed_count" },
 *              "config": { "upload_s": 900, "inventory_s": 86400, "keep_days": 30 } }
 *
 * Update:  GET /admin/security/hub/device.php?fmt=update   header X-Sentinel-Device → { ok, release|null }
 *          GET /admin/security/hub/device.php?fmt=apk      header X-Sentinel-Device → the APK (X-Sha256 header)
 *          Releases come from <site root>/apk/release.json (your release script
 *          publishes them). A report reply also carries "update" when the phone's app_code is behind.
 *
 * Tailnet: POST /admin/security/hub/device.php?fmt=tailnet   header X-Sentinel-Device: pwd_N_…
 *          { "hostname": "a-phone" } → { ok, server, authkey, hostname, expires }
 *          A single-use, 15-minute the VPN control server pre-auth key: Sentinel 2.x carries the tailnet
 *          engine and joins the VPN itself (see sec_dev_tailnet_key below).
 *
 * Fail-closed: bad or missing key, paused/revoked device, oversize body, wrong
 * method → plain 404. Under the auto-prepend skip_prefix, so never logged or
 * scored. Rules come back only when the phone's rules_rev differs.
 */

if (!function_exists('sec_cfg')) { require_once __DIR__ . '/../../../includes/sec/lib.php'; }
require_once __DIR__ . '/../../../includes/sec/devices.php';
require_once __DIR__ . '/../../../includes/sec/trust.php';        // 068: trust tiers

header('Cache-Control: no-store');
header('X-Robots-Tag: noindex, nofollow');

$method = (string)($_SERVER['REQUEST_METHOD'] ?? '');
if ($method !== 'POST' && $method !== 'GET') sec_dev_deny();
$db = sec_db();
if (!$db || !sec_dev_migrated($db)) sec_dev_deny();
$cfg = sec_cfg();

/* ---- GET: the app update channel (device key in the header) ------------ */
if ($method === 'GET') {
    $fmt = (string)($_GET['fmt'] ?? '');
    // 064: with an invite code instead of a device key — the join page, the APK, the Windows join script
    if (isset($_GET['invite'])) {
        $inv = sec_dev_invite_check($db, (string)$_GET['invite']);
        if (!$inv) sec_dev_deny();
        if ($fmt === 'apk') {
            $rel = sec_dev_release();
            if (!$rel) sec_dev_deny();
            header('Content-Type: application/vnd.android.package-archive');
            header('Content-Length: ' . $rel['size']);
            header('Content-Disposition: attachment; filename="' . $rel['file'] . '"');
            header('X-Sha256: ' . $rel['sha256']);
            readfile($rel['path']);
            exit;
        }
        if ($fmt === 'winjoin') { sec_dev_winjoin($db, $inv, $cfg); exit; }
        if ($fmt === 'linuxjoin') { sec_dev_linuxjoin($db, $inv, $cfg); exit; }
        sec_dev_join_page($db, $inv, $cfg);
        exit;
    }
    if ($fmt !== 'apk' && $fmt !== 'update') sec_dev_deny();
    $dev = sec_dev_auth($db);
    if (!$dev) sec_dev_deny();
    $rel = sec_dev_release();
    if ($fmt === 'update') {
        header('Content-Type: application/json');
        echo json_encode(['ok' => 1, 'release' => $rel ? sec_dev_release_public($rel) : null]);
        exit;
    }
    if (!$rel) sec_dev_deny();
    // only the published file, never a path from the request
    sec_dev_audit($db, (int)$dev['id'], 'apk_download', $rel['file']);
    header('Content-Type: application/vnd.android.package-archive');
    header('Content-Length: ' . $rel['size']);
    header('Content-Disposition: attachment; filename="' . $rel['file'] . '"');
    header('X-Sha256: ' . $rel['sha256']);
    readfile($rel['path']);
    exit;
}

$len = (int)($_SERVER['CONTENT_LENGTH'] ?? 0);
if ($len > SEC_DEV_MAX_BODY) sec_dev_deny();
$raw = file_get_contents('php://input', false, null, 0, SEC_DEV_MAX_BODY + 1);
if ($raw === false || strlen($raw) > SEC_DEV_MAX_BODY) sec_dev_deny();
if (($_SERVER['HTTP_CONTENT_ENCODING'] ?? '') === 'gzip') { $raw = @gzdecode($raw, SEC_DEV_MAX_JSON); if ($raw === false) sec_dev_deny(); }
$in = json_decode($raw, true);
if (!is_array($in)) sec_dev_deny();

header('Content-Type: application/json');

/* ---- enrol (dashboard token) ------------------------------------------- */
if (($_GET['fmt'] ?? '') === 'enrol') {
    $token = (string)($cfg['dash_token'] ?? '');
    $given = (string)($_GET['key'] ?? '');
    $inv = null; $crew = null;
    if ($token === '' || !hash_equals($token, $given)) {
        $inv = sec_dev_invite_check($db, $given);          // 064: an invite code typed into the app's key field
        if (!$inv) $crew = sec_crew_auth($db, $given);      // 065: or a crew key — the device lands under its VPN control server user
        if (!$inv && !$crew) sec_dev_deny();
    }
    try {
        [$dev, $key] = sec_dev_enrol($db, $in);
        if ($inv) sec_dev_invite_use($db, $inv, (int)$dev['id']);
        if ($crew) {
            $db->prepare('UPDATE sec_fleet_devices SET hs_user = ? WHERE id = ?')->execute([(int)$crew['hs_user'], (int)$dev['id']]);
            sec_dev_audit($db, (int)$dev['id'], 'crew_enrol', $crew['name'] . ' (' . $crew['key_prefix'] . ')');
        }
        echo json_encode(['ok' => 1, 'id' => (int)$dev['id'], 'key' => $key, 'name' => $dev['name'],
                          'config' => sec_dev_config($cfg)]);
    } catch (\Throwable $e) {
        echo json_encode(['ok' => 0, 'err' => 'store']);
    }
    exit;
}

/* ---- crew: mint a crew key (dashboard token) ------------------------------ */
// POST ?fmt=crew&key=<dash_token>  {name, hs_user}  →  {ok, id, key: "pwc_…"}   (shown once)
if (($_GET['fmt'] ?? '') === 'crew') {
    $token = (string)($cfg['dash_token'] ?? '');
    if ($token === '' || !hash_equals($token, (string)($_GET['key'] ?? ''))) sec_dev_deny();
    $hs = (int)($in['hs_user'] ?? 0);
    if ($hs <= 0) { echo json_encode(['ok' => 0, 'err' => 'hs_user required']); exit; }
    try {
        [$row, $key] = sec_crew_new($db, (string)($in['name'] ?? 'crew'), $hs);
        echo json_encode(['ok' => 1, 'id' => (int)$row['id'], 'key' => $key]);
    } catch (\Throwable $e) { echo json_encode(['ok' => 0, 'err' => 'store (is the database schema complete? reload hub/schema/schema.sql)']); }
    exit;
}

/* ---- invite: mint one (dashboard token) ---------------------------------- */
if (($_GET['fmt'] ?? '') === 'invite') {
    $token = (string)($cfg['dash_token'] ?? '');
    if ($token === '' || !hash_equals($token, (string)($_GET['key'] ?? ''))) sec_dev_deny();
    $hs = isset($in['hs_user']) && $in['hs_user'] !== '' ? (int)$in['hs_user'] : null;
    try {
        // The label ends up inside the Windows and
        // Linux join scripts, so it is cut to a safe set when it is minted (and again when a script is written),
        // and the join link's host is filtered the same way sec_dev_release_public() filters it.
        $code = sec_dev_invite_new($db, sec_dev_label_safe((string)($in['label'] ?? 'invite')), $hs, (int)($in['uses'] ?? 2), (int)($in['days'] ?? 7), (string)($in['trust'] ?? 'member'));
        $base = 'https://' . preg_replace('/[^a-z0-9.\-:]/i', '', (string)($_SERVER['HTTP_HOST'] ?? 'sentinel.example.com')) . '/admin/security/hub/device.php';
        echo json_encode(['ok' => 1, 'code' => $code, 'join_url' => $base . '?invite=' . $code]);
    } catch (\Throwable $e) {
        echo json_encode(['ok' => 0, 'err' => 'store']);
    }
    exit;
}

/* ---- report (device key) ----------------------------------------------- */
$dev = sec_dev_auth($db);
if (!$dev) sec_dev_deny();
$id = (int)$dev['id'];

/* ---- tailnet key (device key): Sentinel 2.x joins the VPN by itself --- */
if (($_GET['fmt'] ?? '') === 'tailnet') {
    echo json_encode(sec_dev_tailnet_key($db, $dev, $in, $cfg), JSON_UNESCAPED_SLASHES);
    exit;
}

$rows = [];
$events = is_array($in['events'] ?? null) ? $in['events'] : [];
foreach (array_slice($events, 0, SEC_DEV_MAX_BATCH) as $e) {
    if (!is_array($e)) continue;
    $r = sec_dev_event($e);
    if ($r) $rows[] = $r;
}
$dropped = max(0, count($events) - SEC_DEV_MAX_BATCH);

try {
    $n = sec_dev_store($db, $id, $rows);
    $apps = 0;
    if (is_array($in['apps'] ?? null) && $in['apps']) $apps = sec_dev_apps($db, $id, $in['apps']);
    $rf = 0;
    if (is_array($in['rf'] ?? null) && $in['rf']) $rf = sec_dev_rf_store($db, $id, $in['rf']);
    // Linked to a VPN node: PW Guard (hub/guard.php) owns this phone's guard status,
    // so the app's own "guard off" (its tunnel is off while the VPN is up) is not news.
    if (!empty($dev['vpn_node'])) unset($in['guard']);
    sec_dev_touch($db, $id, $in, $n);
    sec_dev_net_note($db, $id, sec_client_ip($_SERVER));   // shields this network from blocks (lib.php sec_dev_shield)
    // 2.3: the built-in VPN's own account of itself (Sentinel app 2.3+). Audited while it
    // is not Running — state, the app's last join note, the engine's error lines — so a
    // stuck join on a phone can be read here instead of needing the phone's logcat.
    if (is_array($in['tailnet'] ?? null)) {
        sec_dev_tailnet_report($db, $id, $in['tailnet']);
        sec_dev_tailnet_link($db, $dev, $in['tailnet'], $cfg);
    }
    sec_dev_prune($db, (int)($cfg['device_keep_days'] ?? 30));
    $rules = sec_dev_rules($db, $id);
    $have  = (string)($in['rules_rev'] ?? '');
    // a newer app than the one reporting? say so; the app pulls it with ?fmt=apk
    $rel = sec_dev_release();
    $appCode = isset($in['app_code']) && is_numeric($in['app_code']) ? (int)$in['app_code'] : 0;
    $update = ($rel && $appCode > 0 && $rel['code'] > $appCode) ? sec_dev_release_public($rel) : null;
    echo json_encode([
        'ok' => 1, 'accepted' => $n, 'dropped' => $dropped, 'apps' => $apps, 'rf' => $rf, 'update' => $update,
        'rules' => $have === $rules['rev'] ? null : ['rev' => $rules['rev'], 'domains' => $rules['domains'], 'apps' => $rules['apps']],
        'rules_rev' => $rules['rev'],
        'vpn_guard' => sec_dev_vpn_guard($db, $dev),
        'config' => sec_dev_config($cfg),
    ], JSON_UNESCAPED_SLASHES);
} catch (\Throwable $e) {
    echo json_encode(['ok' => 0, 'err' => 'store']);
}

/**
 * An invite label as it may appear in a join
 * script: letters, digits, space, dot, underscore and dash only (the same set hub/install.php keeps for a
 * site name), at most 80 characters, and 'invite' when nothing is left. Older invites minted before this
 * still pass through it when their script is written.
 */
function sec_dev_label_safe(string $label): string {
    $label = trim(substr((string)preg_replace('/[^A-Za-z0-9 ._-]/', '', $label), 0, 80));
    return $label !== '' ? $label : 'invite';
}

function sec_dev_release_public(array $rel): array {
    return ['code' => $rel['code'], 'name' => $rel['name'], 'size' => $rel['size'], 'sha256' => $rel['sha256'], 'notes' => $rel['notes'], 'published' => $rel['published'],
            'url' => 'https://' . preg_replace('/[^a-z0-9.\-:]/i', '', (string)($_SERVER['HTTP_HOST'] ?? 'sentinel.example.com')) . '/admin/security/hub/device.php?fmt=apk'];
}

/**
 * Is PW Guard (the server, over the VPN) filtering this phone's DNS right now? The app
 * can't run its own DNS tunnel while the VPN holds Android's one VPN slot, so without
 * this its Guard tab could only say "off". on = PW Guard reported for the phone in the
 * last 10 minutes with its VPN node online.
 */
// sec_dev_vpn_guard() lives in sec/devices.php (shared with hub/endpoint.php, 2.2)

/**
 * Mint a one-time the VPN control server pre-auth key so the Sentinel app (2.x, which carries the
 * tailnet engine itself) joins the VPN with no codes to approve. Single use, 15 min,
 * one per device per 10 min, every mint audited. The VPN control server API key lives outside
 * the web root (vpn_api_key_file, default /etc/pw-sentinel/vpn-api.key).
 * Which the VPN control server user: tailnet_users[device id] in config, else tailnet_default_user (1).
 *   in:  { "hostname": "a-phone" }   (optional; the node name to use)
 *   out: { ok, server, authkey, hostname, expires } | { ok: 0, err }
 */
function sec_dev_tailnet_key(PDO $db, array $dev, array $in, array $cfg): array {
    $id = (int)$dev['id'];
    $server = rtrim((string)($cfg['vpn_control_url'] ?? 'https://vpn.example.com'), '/');
    $keyFile = (string)($cfg['vpn_api_key_file'] ?? '/etc/pw-sentinel/vpn-api.key');
    $api = is_readable($keyFile) ? trim((string)file_get_contents($keyFile)) : '';
    if ($api === '') return ['ok' => 0, 'err' => 'not_configured'];
    try {
        $st = $db->prepare("SELECT COUNT(*) FROM sec_device_events WHERE device_id = ? AND kind = 'guard' AND action = 'audit' AND why = 'tailnet_key' AND ts > NOW() - INTERVAL 10 MINUTE");
        $st->execute([$id]);
        if ((int)$st->fetchColumn() > 0) return ['ok' => 0, 'err' => 'too_soon'];
    } catch (\Throwable $e) {}
    $users = is_array($cfg['tailnet_users'] ?? null) ? $cfg['tailnet_users'] : [];
    $user = (int)($dev['hs_user'] ?? $users[$id] ?? $cfg['tailnet_default_user'] ?? 1);   // 064: invite's user first
    $host = strtolower(preg_replace('/[^a-z0-9-]+/i', '-', (string)($in['hostname'] ?? '')));
    $host = trim(substr($host, 0, 48), '-');
    if ($host === '') $host = 'sentinel-' . $id;
    $exp = gmdate('Y-m-d\TH:i:s\Z', time() + 900);
    $ch = curl_init($server . '/api/v1/preauthkey');
    curl_setopt_array($ch, [
        CURLOPT_POST => true, CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 15,
        CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . $api, 'Content-Type: application/json'],
        CURLOPT_POSTFIELDS => json_encode(array_merge(['user' => (string)$user, 'reusable' => false, 'ephemeral' => false, 'expiration' => $exp],
                                                      sec_trust_preauth_extra(function_exists('sec_trust_effective') ? sec_trust_effective($dev)[0] : null))),   // 068: pre-tagged with the tier; guest also ephemeral
    ]);
    $body = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    $j = is_string($body) ? json_decode($body, true) : null;
    $authkey = (string)($j['preAuthKey']['key'] ?? '');
    if ($code !== 200 || $authkey === '') {
        sec_dev_audit($db, $id, 'tailnet_key_failed', 'vpn-control http ' . $code);
        return ['ok' => 0, 'err' => 'vpn-control'];
    }
    sec_dev_audit($db, $id, 'tailnet_key', "user $user, node $host, expires $exp");
    // A phone that joins again normally keeps its node, so a card already linked by id stays as it
    // is; if it did come back as a new node, sec_dev_tailnet_link sees that from its VPN address
    // and links it only when the new node kept the card's name (else the admin links it).
    if ((int)($dev['vpn_node_id'] ?? 0) <= 0) {
        try { $db->prepare('UPDATE sec_fleet_devices SET vpn_node = ? WHERE id = ?')->execute([$host, $id]); } catch (\Throwable $e) {}
    }
    return ['ok' => 1, 'server' => $server, 'authkey' => $authkey, 'hostname' => $host, 'expires' => $exp];
}

/**
 * Audit what the app's built-in tailnet engine says about itself while it is not on the
 * VPN. One row per check-in (15 min) per phone that is still not Running; nothing while
 * it is. Read it with:  SELECT ts, why, detail FROM sec_device_events
 *                       WHERE device_id = N AND why LIKE 'tailnet_state%' ORDER BY ts DESC
 *   in: { state, ip, online, node, joined, note, log: [ "…engine lines…" ] }
 */
function sec_dev_tailnet_report(PDO $db, int $id, array $t): void {
    $state = substr(preg_replace('/[^A-Za-z]/', '', (string)($t['state'] ?? '')), 0, 20) ?: 'NoState';
    $ip = trim((string)($t['ip'] ?? ''));
    if ($state === 'Running' && $ip !== '' && $ip !== 'null') return;
    $joined = !empty($t['joined']) ? 'joined' : 'not joined';
    $note = trim((string)($t['note'] ?? ''));
    $log = is_array($t['log'] ?? null) ? implode(' | ', array_map(fn($l) => trim((string)$l), array_slice($t['log'], -6))) : '';
    $detail = $joined . ($note !== '' ? "; note: $note" : '') . ($log !== '' ? "; log: $log" : '');
    sec_dev_audit($db, $id, "tailnet_state $state", $detail);
}

/**
 * Link the card to the node that holds the VPN address the phone's own engine reports.
 * The address is only the phone's word, so it
 * links just the node sec_dev_tailnet_key issued to this card: the node's the VPN control server name must
 * equal the card's stored vpn_node, the node must be the card's own user's (or tagged with the
 * card's own tier), and no other card may hold that node or name. Anything else is audited
 * ('vpn_link_refused') and left for the admin to link on the Devices page. A refusal is
 * remembered for a day per address + card name, so the phone's check-ins every 15 minutes
 * don't each pull the whole node list from the VPN control server.
 */
function sec_dev_tailnet_link(PDO $db, array $dev, array $t, array $cfg): void {
    $ip = trim((string)($t['ip'] ?? ''));
    if (($t['state'] ?? '') !== 'Running' || !filter_var($ip, FILTER_VALIDATE_IP) || !sec_dev_has_node_id($db)) return;
    try {
        $id = (int)$dev['id'];
        $want = strtolower((string)($dev['vpn_node'] ?? ''));
        $tag = "ip $ip, card '$want'";
        $st = $db->prepare("SELECT detail FROM sec_device_events WHERE device_id = ? AND ts > (NOW() - INTERVAL 1 DAY)
                            AND kind = 'guard' AND action = 'audit' AND why = 'vpn_link_refused' ORDER BY ts DESC LIMIT 1");
        $st->execute([$id]);
        if (str_starts_with((string)$st->fetchColumn(), $tag . ':')) return;   // refused already, nothing changed
        $hs = sec_trust_node($cfg, '', $answered, 0, $ip);
        if (!$answered) return;                                    // the VPN control server did not answer: next check-in
        if ($hs && (int)$hs['id'] === (int)($dev['vpn_node_id'] ?? 0)) return;
        $name = $hs ? strtolower($hs['name']) : '';
        $users = is_array($cfg['tailnet_users'] ?? null) ? $cfg['tailnet_users'] : [];
        $user = (int)($dev['hs_user'] ?? $users[$id] ?? $cfg['tailnet_default_user'] ?? 1);
        $why = null;
        if (!$hs) $why = 'no node has that address';
        elseif ($want === '' || $name !== $want) $why = "node $name (" . (int)$hs['id'] . ') is not the one issued to this card';
        elseif ($hs['user'] !== $user && !($hs['user'] === SEC_HS_TAGGED_USER && !empty($dev['trust']) && in_array('tag:' . $dev['trust'], $hs['tags'], true)))
            $why = "node $name belongs to another user";
        else {
            $st = $db->prepare('SELECT id FROM sec_fleet_devices WHERE (vpn_node_id = ? OR vpn_node = ?) AND id <> ? LIMIT 1');
            $st->execute([(int)$hs['id'], $name, $id]);
            if ($other = (int)$st->fetchColumn()) $why = "node $name is held by device $other";
        }
        if ($why !== null) { sec_dev_audit($db, $id, 'vpn_link_refused', "$tag: $why; link it by hand on the Devices page"); return; }
        sec_dev_link_node($db, $id, $name, (int)$hs['id']);
        sec_dev_audit($db, $id, 'vpn_node_id', $name . ' is node ' . (int)$hs['id'] . ' (from its VPN address)');
    } catch (\Throwable $e) {}
}

function sec_dev_config(array $cfg): array {
    return [
        'upload_s'    => max(60, min(3600, (int)($cfg['device_upload_s'] ?? 900))),
        'inventory_s' => max(3600, min(604800, (int)($cfg['device_inventory_s'] ?? 86400))),
        'keep_days'   => max(1, (int)($cfg['device_keep_days'] ?? 30)),
        'feed_url'    => 'https://' . preg_replace('/[^a-z0-9.\-:]/i', '', (string)($_SERVER['HTTP_HOST'] ?? 'sentinel.example.com')) . '/projects/blocklist/feed.json',
        'crumb_url'   => (string)($cfg['device_crumb_url'] ?? ''),   // optional: JSON list of related apps for the phone app
    ];
}

/* ---- 064: the join page and the Windows join script (invite code) --------- */

/** Mint a VPN control server pre-auth key for the invite's user (single use, 1 h). */
function sec_dev_invite_hskey(array $inv, array $cfg): ?string {
    $server = rtrim((string)($cfg['vpn_control_url'] ?? 'https://vpn.example.com'), '/');
    $keyFile = (string)($cfg['vpn_api_key_file'] ?? '/etc/pw-sentinel/vpn-api.key');
    $api = is_readable($keyFile) ? trim((string)file_get_contents($keyFile)) : '';
    if ($api === '') return null;
    $user = (int)($inv['hs_user'] ?? $cfg['tailnet_default_user'] ?? 1);
    $ch = curl_init($server . '/api/v1/preauthkey');
    curl_setopt_array($ch, [
        CURLOPT_POST => true, CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 15,
        CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . $api, 'Content-Type: application/json'],
        CURLOPT_POSTFIELDS => json_encode(array_merge(['user' => (string)$user, 'reusable' => false, 'ephemeral' => false,
                                           'expiration' => gmdate('Y-m-d\TH:i:s\Z', time() + 3600)],
                                          sec_trust_preauth_extra($inv['trust'] ?? null))),   // 068: pre-tagged with the tier; guest also ephemeral
    ]);
    $body = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    $j = is_string($body) ? json_decode($body, true) : null;
    $k = (string)($j['preAuthKey']['key'] ?? '');
    return ($code === 200 && $k !== '') ? $k : null;
}

/**
 * GET ?fmt=winjoin&invite=…  → a PowerShell script for an elevated prompt on the new PC:
 * installs Tailscale if missing, joins the VPN as the invite's user, then runs the
 * Sentinel agent installer from the gateway (reachable once on the VPN). One use.
 */
function sec_dev_winjoin(PDO $db, array $inv, array $cfg): void {
    header('Content-Type: text/plain; charset=utf-8');
    $server = rtrim((string)($cfg['vpn_control_url'] ?? 'https://vpn.example.com'), '/');
    $gw = (string)($cfg['agent_gateway'] ?? 'http://sentinel-gw:8787');
    // a fetch is not a use (retries must not exhaust the invite); only enrolments count. But each fetch mints
    // the script says so and does nothing.
    if (!sec_dev_invite_mint_ok($db, $inv)) { echo "Write-Host '[PW Sentinel] this invite has fetched its share of join scripts - ask for a new invite'\n"; return; }
    $hk = sec_dev_invite_hskey($inv, $cfg);
    if ($hk === null) { echo "Write-Host '[PW Sentinel] the hub could not mint a VPN key right now - tell the hub admin'\n"; return; }
    $label = sec_dev_label_safe((string)$inv['label']);   // safe set only, see sec_dev_label_safe()
    echo <<<PS
# PW Sentinel — join the VPN and install the agent ($label). Run in an elevated PowerShell.
\$ErrorActionPreference = 'Stop'; \$ProgressPreference = 'SilentlyContinue'
function Say(\$m) { Write-Host "[PW Sentinel] \$m" }
\$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not \$admin) { throw 'Run this from an elevated (Administrator) PowerShell: right-click PowerShell, Run as administrator.' }
\$ts = "\$env:ProgramFiles\\Tailscale\\tailscale.exe"
if (-not (Test-Path \$ts)) {
  Say 'installing Tailscale...'
  \$arch = if ("\$env:PROCESSOR_ARCHITEW6432\$env:PROCESSOR_ARCHITECTURE" -match 'ARM64') { 'arm64' } else { 'amd64' }
  \$msi = Join-Path \$env:TEMP "tailscale-\$arch.msi"
  Invoke-WebRequest -Uri "https://pkgs.tailscale.com/stable/tailscale-setup-latest-\$arch.msi" -OutFile \$msi -UseBasicParsing
  Start-Process msiexec.exe -ArgumentList '/i', "`"\$msi`"", '/quiet', '/norestart', 'TS_UNATTENDEDMODE=always' -Wait
  Start-Sleep -Seconds 5
  if (-not (Test-Path \$ts)) { throw 'Tailscale did not install' }
}
Say 'joining the VPN...'
& \$ts up --login-server $server --authkey $hk --unattended --accept-dns=true --reset 2>&1 | Out-Null
\$ip = ''
for (\$i = 0; \$i -lt 30 -and -not \$ip; \$i++) { Start-Sleep -Seconds 2; \$ip = (& \$ts ip -4 2>\$null | Select-Object -First 1) }
if (-not \$ip) { throw 'the VPN did not come up (tailscale status for details)' }
Say "on the VPN as \$ip"
Say 'installing the Sentinel agent...'
Invoke-WebRequest -Uri '$gw/agent/install.ps1' -UseBasicParsing | Invoke-Expression
PS;
}

/**
 * GET ?fmt=linuxjoin&invite=…  → a shell script for root on a Linux box (a server, a
 * Proxmox VE host, a Pi): installs Tailscale if missing, joins the VPN as the invite's
 * user, then installs the Linux agent from the gateway. One use.
 */
function sec_dev_linuxjoin(PDO $db, array $inv, array $cfg): void {
    header('Content-Type: text/plain; charset=utf-8');
    $server = rtrim((string)($cfg['vpn_control_url'] ?? 'https://vpn.example.com'), '/');
    $gw = (string)($cfg['agent_gateway'] ?? 'http://sentinel-gw:8787');
    // a fetch is not a use; but each one mints a VPN key, so the invite's budget applies (see sec_dev_winjoin)
    if (!sec_dev_invite_mint_ok($db, $inv)) { echo "echo '[PW Sentinel] this invite has fetched its share of join scripts - ask for a new invite'\n"; return; }
    $hk = sec_dev_invite_hskey($inv, $cfg);
    if ($hk === null) { echo "echo '[PW Sentinel] the hub could not mint a VPN key right now - tell the hub admin'\n"; return; }
    $label = sec_dev_label_safe((string)$inv['label']);   // safe set only, see sec_dev_label_safe()
    echo <<<SH
#!/bin/sh
# PW Sentinel - join the VPN and install the agent ($label). Run as root.
set -eu
say() { echo "[PW Sentinel] \$*"; }
[ "\$(id -u)" = 0 ] || { say 'run as root (sudo -i first)'; exit 1; }
if ! command -v tailscale >/dev/null 2>&1; then
  say 'installing Tailscale...'
  if command -v curl >/dev/null 2>&1; then curl -fsSL https://tailscale.com/install.sh | sh; else wget -qO- https://tailscale.com/install.sh | sh; fi
fi
say 'joining the VPN...'
tailscale up --login-server $server --authkey $hk --accept-dns=true --reset
i=0; ip=''
while [ \$i -lt 30 ] && [ -z "\$ip" ]; do sleep 2; ip="\$(tailscale ip -4 2>/dev/null | head -1)"; i=\$((i+1)); done
[ -n "\$ip" ] || { say 'the VPN did not come up (tailscale status for details)'; exit 1; }
say "on the VPN as \$ip"
say 'installing the Sentinel agent...'
if command -v curl >/dev/null 2>&1; then curl -fsS $gw/agent/install.sh | sh; else wget -qO- $gw/agent/install.sh | sh; fi
SH;
}

/** GET ?invite=…  → the page a new person opens: the APK, the code to type, the Windows one-liner. */
function sec_dev_join_page(PDO $db, array $inv, array $cfg): void {
    header('Content-Type: text/html; charset=utf-8');
    $code = htmlspecialchars((string)$_GET['invite'], ENT_QUOTES);
    $label = htmlspecialchars((string)$inv['label'], ENT_QUOTES);
    // This URL lands inside the curl | sh and
    // PowerShell lines people paste, so the Host header keeps host characters only, as everywhere else here.
    $base = 'https://' . htmlspecialchars((string)preg_replace('/[^a-z0-9.\-:]/i', '', (string)($_SERVER['HTTP_HOST'] ?? 'sentinel.example.com')), ENT_QUOTES) . '/admin/security/hub/device.php';
    $rel = sec_dev_release();
    $apk = $rel ? htmlspecialchars($rel['name'], ENT_QUOTES) . ' · ' . round($rel['size'] / 1048576, 1) . ' MB' : 'not published yet';
    $exp = htmlspecialchars((string)$inv['expires_at'], ENT_QUOTES);
    $uses = (int)$inv['uses_left'];
    echo <<<HTML
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>Join PW Sentinel</title>
<style>body{margin:0;background:#111418;color:#e6e9ee;font:16px/1.5 "Segoe UI",system-ui,sans-serif}main{max-width:640px;margin:0 auto;padding:28px 20px}
h1{font-size:22px;margin:0 0 4px}.sub{color:#8d97a5;margin:0 0 22px}section{background:#1a1f26;border:1px solid #2a313b;border-radius:12px;padding:18px 20px;margin:0 0 16px}
h2{font-size:14px;text-transform:uppercase;letter-spacing:.8px;color:#8d97a5;margin:0 0 10px}ol{padding-left:20px;margin:8px 0}li{margin:6px 0}
code,pre{font:13px/1.5 Consolas,"Cascadia Mono",monospace;background:#0d1014;border:1px solid #2a313b;border-radius:8px;padding:2px 6px}
pre{padding:10px 12px;white-space:pre-wrap;word-break:break-all;margin:8px 0}.btn{display:inline-block;background:#3b7ddd;color:#fff;text-decoration:none;padding:10px 16px;border-radius:8px;font-weight:600}
.code{font-size:18px;letter-spacing:.5px;user-select:all}.mute{color:#8d97a5;font-size:13px}</style></head><body><main>
<h1>Join PW Sentinel</h1><p class="sub">Invite for <b>$label</b> · $uses use(s) left · expires $exp (UTC)</p>
<section><h2>Android phone</h2>
<ol><li><a class="btn" href="$base?fmt=apk&amp;invite=$code">Download PW Sentinel</a> <span class="mute">$apk</span></li>
<li>Open the download and install it (allow installs from your browser if Android asks).</li>
<li>Open <b>PW Sentinel</b>. Where it asks for the key, paste this code:<pre class="code">$code</pre></li>
<li>Turn <b>Guard</b> on and tap <b>Report</b>. Within a minute the Guard tab reads <i>On — VPN built in</i>.</li></ol></section>
<section><h2>Linux server · Proxmox VE host · Raspberry Pi</h2>
<ol><li>SSH in and become root (<code>sudo -i</code>). On Proxmox, run this on the <b>host</b> (the PVE shell), not inside a VM — the host is what gets watched.</li>
<li>Paste this — it installs Tailscale, joins the VPN, then installs the Sentinel agent (systemd timer, every 5 min):<pre>curl -fsS "$base?fmt=linuxjoin&amp;invite=$code" | sh</pre></li>
<li>The box shows up as a device card within a minute. On Proxmox the card lists the PVE version, running VMs and containers, pending updates and the repo state.</li></ol></section>
<section><h2>Windows PC or laptop</h2>
<ol><li>Open <b>PowerShell as Administrator</b> (Start → type PowerShell → right-click → Run as administrator).</li>
<li>Paste this and press Enter — it installs Tailscale, joins the VPN, then installs the Sentinel agent:<pre>iwr "$base?fmt=winjoin&amp;invite=$code" -UseBasicParsing | iex</pre></li>
<li>A shield icon appears in the tray; <b>Start → PW Sentinel</b> opens the window.</li></ol></section>
<p class="mute">This link is personal and single-purpose; it stops working once used up or expired.</p>
</main></body></html>
HTML;
}

<?php
/**
 * PW Sentinel — Devices library (phones reporting in). No output on include.
 *
 * The PW Sentinel Android app (the Android app) runs a DNS-only local
 * VPN on the phone: it sees every name every app resolves, refuses the ones
 * it is told to (its own rules, the rules written on the Devices page, and
 * any answer that lands in this Sentinel's signed threat feed), and ships
 * everything here. This file stores what it sends and builds what the page
 * shows. Tables: hub/schema/schema.sql.
 *
 * Trust model
 *  - Enrolment needs the dashboard token (the phone already holds it to show
 *    the dashboard). It mints ONE device key (pwd_<id>_<40 hex>); only the
 *    sha256 is kept. Reports carry the key in X-Sentinel-Device, never in a
 *    query string.
 *  - A paused or revoked device gets a plain 404 (fail closed) and the app
 *    stops reporting. Rotating the key from the page kills the old one now.
 *  - Rules flow one way, page → phone, as a signed-by-transport list of
 *    domain suffixes and package names. There is no other code path to the
 *    phone.
 */

if (defined('SEC_FLEET_DEVICES')) { return; }
define('SEC_FLEET_DEVICES', 1);

if (!function_exists('sec_cfg')) { require_once __DIR__ . '/lib.php'; }

const SEC_DEV_PROTO     = 1;
const SEC_DEV_MAX_BODY  = 2097152;   // 2 MB: an app inventory with 400 rows is ~60 KB
const SEC_DEV_MAX_JSON  = 8388608;   // a gzipped report once unpacked (a small body can otherwise unpack to gigabytes)
const SEC_DEV_MAX_BATCH = 2000;      // events per report
const SEC_DEV_MAX_APPS  = 1500;

/** Device tables present? — cached per request. */
function sec_dev_migrated(?PDO $db): bool {
    static $ok = null;
    if ($ok !== null) return $ok;
    $ok = false;
    try { $ok = $db && (bool)$db->query("SHOW TABLES LIKE 'sec_fleet_devices'")->fetch(); } catch (\Throwable $e) {}
    return $ok;
}

/* ===================================================================== keys */

/** Fresh device key. Returned ONCE; only its hash is stored. */
function sec_dev_key_new(int $id): array {
    $raw = bin2hex(random_bytes(20));
    $key = 'pwd_' . $id . '_' . $raw;
    return ['key' => $key, 'prefix' => 'pwd_' . $id . '_' . substr($raw, 0, 6), 'hash' => hash('sha256', $key)];
}

/** Authenticate a report by X-Sentinel-Device. Returns the sec_fleet_devices row or null. */
function sec_dev_auth(PDO $db, ?string $given = null): ?array {
    if ($given === null) $given = (string)($_SERVER['HTTP_X_SENTINEL_DEVICE'] ?? '');
    $given = trim($given);
    if (!preg_match('/^pwd_(\d{1,5})_([0-9a-f]{40})$/', $given, $m)) return null;
    $prefix = 'pwd_' . (int)$m[1] . '_' . substr($m[2], 0, 6);
    try {
        $st = $db->prepare('SELECT * FROM sec_fleet_devices WHERE key_prefix = ? LIMIT 1');
        $st->execute([$prefix]);
        $dev = $st->fetch();
    } catch (\Throwable $e) { return null; }
    if (!$dev || $dev['status'] !== 'active') return null;
    if (!hash_equals((string)$dev['key_hash'], hash('sha256', $given))) return null;
    return $dev;
}

/** Enrol a new device (dashboard-token gated by the caller). Returns [row, key]. */
function sec_dev_enrol(PDO $db, array $info): array {
    $cut = static fn($v, int $n) => ($v === null || $v === '') ? null : mb_substr(trim((string)$v), 0, $n);
    $name = $cut($info['name'] ?? '', 80) ?: 'phone';
    $db->prepare('INSERT INTO sec_fleet_devices (name, model, android, patch, app_ver) VALUES (?,?,?,?,?)')
       ->execute([$name, $cut($info['model'] ?? null, 120), $cut($info['android'] ?? null, 20), $cut($info['patch'] ?? null, 20), $cut($info['app_ver'] ?? null, 20)]);
    $id = (int)$db->lastInsertId();
    $k = sec_dev_key_new($id);
    $db->prepare('UPDATE sec_fleet_devices SET key_prefix = ?, key_hash = ?, key_created = NOW() WHERE id = ?')->execute([$k['prefix'], $k['hash'], $id]);
    sec_dev_audit($db, $id, 'enrolled', $name . ' from ' . sec_client_ip($_SERVER));
    return [sec_dev_get($db, $id), $k['key']];
}

/** Rotate a device's key (old one dies now). Returns the new key. */
function sec_dev_key_rotate(PDO $db, int $id): string {
    $k = sec_dev_key_new($id);
    $db->prepare('UPDATE sec_fleet_devices SET key_prefix = ?, key_hash = ?, key_created = NOW(), status = IF(status = "revoked", "active", status) WHERE id = ?')
       ->execute([$k['prefix'], $k['hash'], $id]);
    sec_dev_audit($db, $id, 'key_rotated', $k['prefix']);
    return $k['key'];
}

function sec_dev_get(PDO $db, int $id): ?array {
    $st = $db->prepare('SELECT * FROM sec_fleet_devices WHERE id = ?'); $st->execute([$id]);
    $r = $st->fetch(); return $r ?: null;
}

/** Does sec_fleet_devices have vpn_node_id, the VPN control server node id a card belongs to. */
function sec_dev_has_node_id(PDO $db): bool {
    static $ok = null;
    if ($ok !== null) return $ok;
    try { $db->query('SELECT vpn_node_id FROM sec_fleet_devices LIMIT 0'); return $ok = true; }
    catch (\Throwable $e) { return $ok = false; }
}

/** Link a card to a VPN control server node (id 0 = name only). No two cards may hold the same node. */
function sec_dev_link_node(PDO $db, int $id, string $node, int $nodeId): void {
    if (!sec_dev_has_node_id($db)) {
        $db->prepare('UPDATE sec_fleet_devices SET vpn_node = ? WHERE id = ?')->execute([$node !== '' ? $node : null, $id]);
        return;
    }
    if ($nodeId > 0) $db->prepare('UPDATE sec_fleet_devices SET vpn_node = NULL, vpn_node_id = NULL WHERE vpn_node_id = ? AND id <> ?')->execute([$nodeId, $id]);
    $db->prepare('UPDATE sec_fleet_devices SET vpn_node = ?, vpn_node_id = ? WHERE id = ?')
       ->execute([$node !== '' ? $node : null, $nodeId > 0 ? $nodeId : null, $id]);
}

/**
 * The card of the VPN node that is reporting. By node id: names are not identities, phones
 * of one model share a hostname. By name only for a card with no id yet (stamped here), or
 * when the card's old node is gone from the VPN control server: the same machine joined again.
 * Returns the row, null (no card), or false (the VPN control server did not answer, so ask again later).
 * $userId is the reporting node's the VPN control server user (0 = not known): a re-link needs it to match.
 * Needs sec/trust.php for the VPN control server lookup.
 */
function sec_dev_by_node(PDO $db, string $node, int $nodeId, int $userId = 0) {
    if ($nodeId > 0 && sec_dev_has_node_id($db)) {
        $st = $db->prepare('SELECT * FROM sec_fleet_devices WHERE vpn_node_id = ? LIMIT 1'); $st->execute([$nodeId]);
        if ($row = $st->fetch()) {
            if ((string)$row['vpn_node'] !== $node) {              // renamed in the VPN admin: follow it
                // A card still holding the new name by
                // name only would leave two cards with one name, so it lets go of it first.
                $db->prepare('UPDATE sec_fleet_devices SET vpn_node = NULL WHERE vpn_node = ? AND vpn_node_id IS NULL AND id <> ?')->execute([$node, (int)$row['id']]);
                $db->prepare('UPDATE sec_fleet_devices SET vpn_node = ? WHERE id = ?')->execute([$node, (int)$row['id']]);
                $row['vpn_node'] = $node;
            }
            return $row;
        }
    }
    // An active card first, so a paused twin with the same name can't shadow it
    $st = $db->prepare("SELECT * FROM sec_fleet_devices WHERE vpn_node = ? ORDER BY (status = 'active') DESC, id LIMIT 1"); $st->execute([$node]);
    $row = $st->fetch() ?: null;
    if (!$row || $nodeId <= 0 || !sec_dev_has_node_id($db)) return $row;
    $id = (int)$row['id'];
    $old = (int)($row['vpn_node_id'] ?? 0);
    if ($old > 0) {
        // A re-used name only carries the card over to a
        // node of the card's own the VPN control server user; another user's new node gets no card from a name.
        $cardUser = (int)($row['hs_user'] ?? 0);
        if ($userId <= 0 || $cardUser <= 0 || $userId !== $cardUser) return null;
        $hs = sec_trust_node(sec_cfg(), '', $answered, $old);
        if (!$answered) return false;
        if ($hs) return null;                                      // the old node still exists: this is another machine
        // Joined again. Its new node carries no tier tag, so apply the chosen one again,
        // but never hand out 'trusted' because of a name: that one is picked by hand.
        if (sec_trust_migrated($db)) {
            $db->prepare("UPDATE sec_fleet_devices SET trust = CASE WHEN trust = 'trusted' THEN NULL ELSE trust END, trust_applied = NULL WHERE id = ?")->execute([$id]);
        }
    }
    sec_dev_link_node($db, $id, $node, $nodeId);
    sec_dev_audit($db, $id, 'vpn_node_id', "$node is node $nodeId" . ($old > 0 ? " (was $old, gone)" : ''));
    return sec_dev_get($db, $id);
}

/** Strip secrets, decode JSON columns, int-ify. */
function sec_dev_public(array $d): array {
    unset($d['key_hash']);
    foreach (['net_json' => 'net', 'posture_json' => 'posture', 'guard_json' => 'guard', 'policy_json' => 'policy_over', 'policy_state' => 'policy_state'] as $col => $k) {
        if (!array_key_exists($col, $d)) continue;                 // policy_* need the current schema
        $d[$k] = $d[$col] ? (json_decode((string)$d[$col], true) ?: null) : null;
        unset($d[$col]);
    }
    $mode = (string)($d['mode'] ?? 'enforce');                      // no mode column on an older schema
    if (array_key_exists('policy_over', $d)) $d['policy'] = sec_dev_policy($d['policy_over'] ?? null, $mode);
    foreach (['id','guard_on','battery','charging','loc_acc','apps_count','events_total','app_code','auto_enforce'] as $k) if (isset($d[$k])) $d[$k] = (int)$d[$k];
    foreach (['loc_lat','loc_lon'] as $k) if (isset($d[$k])) $d[$k] = (float)$d[$k];
    // DB-clock columns (NOW()) are in the server's zone; loc_at is written in UTC by the ingest.
    $off = sec_dev_db_off();
    foreach (['created','last_seen','key_created','enforced_at','trust_applied_at'] as $k) if (!empty($d[$k])) $d[$k . '_ts'] = strtotime((string)$d[$k] . ' UTC') - $off;
    if (!empty($d['loc_at'])) $d['loc_at_ts'] = strtotime((string)$d['loc_at'] . ' UTC');
    // when a monitored device will auto-promote (for the "enforces in …" countdown on the page)
    if ($mode === 'monitor' && !empty($d['auto_enforce']) && !empty($d['created_ts'])) {
        $d['enforce_at_ts'] = $d['created_ts'] + sec_dev_enforce_after_h() * 3600;
        $d['enforce_in_s']  = max(0, $d['enforce_at_ts'] - time());
    }
    return $d;
}

/* ================================================================= policy */

/**
 * Endpoint policy — what the PW Sentinel agent (PCs, laptops, tablets on the VPN) keeps
 * true on the machine. Defaults here, overridden site-wide by config 'endpoint_policy' and
 * per device on the Devices page (sec_fleet_devices.policy_json). The agent reports
 * each item back as ok | applied | failed | off (policy_state).
 */
function sec_dev_policy_items(): array {
    return [
        'pw_dns'      => ['label' => 'Use PW Guard DNS',            'hint' => 'keeps the VPN app\'s "Use Tailscale DNS" on, so PW Guard filters every lookup'],
        'doh_off'     => ['label' => 'Browser secure DNS off',       'hint' => 'Chrome, Edge, Brave and Firefox policy: no DNS-over-HTTPS around PW Guard'],
        'firewall'    => ['label' => 'Windows Firewall on',          'hint' => 'all three profiles (domain, private, public)'],
        'defender_rt' => ['label' => 'Defender real-time on',        'hint' => 'skipped when another antivirus is the active one'],
        'auto_update' => ['label' => 'Agent updates itself',         'hint' => 'new agent versions come from the server over the VPN, sha256-checked'],
    ];
}

function sec_dev_policy(?array $over = null, string $mode = 'enforce'): array {
    $p = ['report_s' => 900, 'pw_dns' => true, 'doh_off' => true, 'firewall' => true, 'defender_rt' => true, 'auto_update' => true];
    $site = sec_cfg()['endpoint_policy'] ?? null;
    foreach ([is_array($site) ? $site : [], is_array($over) ? $over : []] as $layer) {
        foreach ($layer as $k => $v) {
            if ($k === 'report_s' && is_numeric($v)) $p[$k] = max(300, min(3600, (int)$v));
            elseif (array_key_exists($k, sec_dev_policy_items())) $p[$k] = (bool)$v;
        }
    }
    // Monitor mode: observe only. The agent reports posture but changes no machine
    // settings (and reverts anything it set, e.g. browser DoH). Agent self-update is
    // not a machine-setting change, so it stays on. Set on enrol.
    if ($mode === 'monitor') {
        foreach (['pw_dns', 'doh_off', 'firewall', 'defender_rt'] as $k) $p[$k] = false;
        $p['monitor'] = true;
    }
    return $p;
}

/** Enrolment soak window (hours) before a monitored device auto-promotes to enforce. */
function sec_dev_enforce_after_h(): int {
    return max(0, min(8760, (int)(sec_cfg()['device_enforce_after_h'] ?? 72)));
}

/**
 * Promote one device from monitor to enforce once it has been enrolled longer than the
 * soak window, unless its auto_enforce toggle is off. No-op on an older schema, and
 * when the device is already enforcing or being held in monitor. Called on each report.
 */
function sec_dev_autopromote(PDO $db, int $id): void {
    try {
        $st = $db->prepare('UPDATE sec_fleet_devices SET mode = "enforce", enforced_at = NOW()
                             WHERE id = ? AND mode = "monitor" AND auto_enforce = 1
                               AND created <= (NOW() - INTERVAL ? HOUR)');
        $st->execute([$id, sec_dev_enforce_after_h()]);
        if ($st->rowCount() > 0) sec_dev_audit($db, $id, 'enforce', 'auto-promoted after ' . sec_dev_enforce_after_h() . 'h in monitor');
    } catch (\Throwable $e) {}   // older schema — stays on whatever it was
}

/** A device's current mode, defaulting to enforce on an older schema. */
function sec_dev_mode(PDO $db, int $id): string {
    try { $m = (string)($db->query('SELECT mode FROM sec_fleet_devices WHERE id = ' . (int)$id)->fetchColumn() ?: ''); }
    catch (\Throwable $e) { $m = ''; }
    return $m === 'monitor' ? 'monitor' : 'enforce';
}

/** Seconds the DB clock (NOW()) is ahead of UTC — same trick as the Views and Sites pages. */
function sec_dev_db_off(): int {
    static $off = null;
    if ($off !== null) return $off;
    $off = 0;
    try { $db = sec_db(); $r = $db ? $db->query('SELECT TIMESTAMPDIFF(SECOND, UTC_TIMESTAMP(), NOW()) AS o')->fetch() : null; $off = (int)round(((int)($r['o'] ?? 0)) / 60) * 60; } catch (\Throwable $e) {}
    return $off;
}

/** Audit rows ride on sec_device_events as kind 'guard' with action 'audit'. */
function sec_dev_audit(PDO $db, int $id, string $what, ?string $detail = null): void {
    try {
        $db->prepare('INSERT INTO sec_device_events (device_id, kind, action, why, detail) VALUES (?, "guard", "audit", ?, ?)')
           ->execute([$id, mb_substr($what, 0, 120), $detail === null ? null : mb_substr($detail, 0, 512)]);
    } catch (\Throwable $e) {}
}

/** Deny like every other Sentinel endpoint. */
function sec_dev_deny(): void {
    http_response_code(404);
    header('Content-Type: text/plain; charset=utf-8');
    header('Cache-Control: no-store');
    echo "Not found\n";
    exit;
}

/* =================================================================== report */

/** Normalise one event from the wire. Returns a row or null. */
function sec_dev_event(array $e): ?array {
    $cut = static fn($v, int $n) => ($v === null || $v === '') ? null : mb_substr((string)$v, 0, $n);
    $kind = strtolower((string)($e['k'] ?? ''));
    if (!in_array($kind, ['dns','block','posture','net','app','loc','guard'], true)) return null;
    $dst = trim((string)($e['ip'] ?? ''));
    if ($dst !== '' && !filter_var($dst, FILTER_VALIDATE_IP)) $dst = '';
    $dom = strtolower(trim((string)($e['d'] ?? '')));
    if ($dom !== '' && !preg_match('/^[a-z0-9._\-]{1,253}$/', $dom)) $dom = mb_substr(preg_replace('/[^a-z0-9._\-]/', '', $dom), 0, 253);
    $t = isset($e['t']) && is_numeric($e['t']) ? (float)$e['t'] : null;
    $cts = null;
    if ($t !== null && $t > 1e9 && $t < 4e9) $cts = gmdate('Y-m-d H:i:s', (int)$t) . sprintf('.%03d', (int)round(($t - floor($t)) * 1000));
    $action = $cut(strtolower((string)($e['a'] ?? '')), 10);
    if ($kind === 'dns' && $action === null) $action = 'allow';
    if ($kind === 'block' && $action === null) $action = 'block';
    return [
        'cts'    => $cts,
        'kind'   => $kind,
        'app'    => $cut($e['app'] ?? null, 128),
        'domain' => $dom !== '' ? $dom : null,
        'dst'    => $dst !== '' ? $dst : null,
        'action' => $action,
        'n'      => max(1, min(1000000, (int)($e['n'] ?? 1))),
        'why'    => $cut($e['w'] ?? null, 120),
        'detail' => $cut(is_array($e['x'] ?? null) ? json_encode($e['x'], JSON_UNESCAPED_SLASHES) : ($e['x'] ?? null), 512),
    ];
}

/** Insert a batch of rows; bumps per-app counters. Returns the number stored. */
function sec_dev_store(PDO $db, int $id, array $rows): int {
    if (!$rows) return 0;
    $ins = $db->prepare('INSERT INTO sec_device_events (device_id, cts, kind, app, domain, dst, action, n, why, detail) VALUES (?,?,?,?,?,?,?,?,?,?)');
    $cnt = $db->prepare('INSERT INTO sec_device_apps (device_id, pkg, lookups, blocked) VALUES (?,?,?,?)
                          ON DUPLICATE KEY UPDATE lookups = lookups + VALUES(lookups), blocked = blocked + VALUES(blocked)');
    $n = 0;
    $db->beginTransaction();
    try {
        foreach ($rows as $r) {
            $ins->execute([$id, $r['cts'], $r['kind'], $r['app'], $r['domain'], $r['dst'], $r['action'], $r['n'], $r['why'], $r['detail']]);
            $n++;
            if ($r['app'] !== null && ($r['kind'] === 'dns' || $r['kind'] === 'block')) {
                $cnt->execute([$id, $r['app'], $r['kind'] === 'dns' ? $r['n'] : 0, $r['kind'] === 'block' ? $r['n'] : 0]);
            }
        }
        $db->commit();
    } catch (\Throwable $e) {
        try { $db->rollBack(); } catch (\Throwable $e2) {}
        throw $e;
    }
    return $n;
}

/** Replace the app inventory: upsert what was sent, mark the rest removed. */
function sec_dev_apps(PDO $db, int $id, array $apps): int {
    $cut = static fn($v, int $n) => ($v === null || $v === '') ? null : mb_substr((string)$v, 0, $n);
    $ts  = static fn($v) => (is_numeric($v) && $v > 1e9 && $v < 4e9) ? gmdate('Y-m-d H:i:s', (int)$v) : null;
    $up = $db->prepare('INSERT INTO sec_device_apps (device_id, pkg, label, ver, installer, sys, first_install, last_update, seen, removed)
                        VALUES (?,?,?,?,?,?,?,?,NOW(),NULL)
                        ON DUPLICATE KEY UPDATE label = VALUES(label), ver = VALUES(ver), installer = VALUES(installer), sys = VALUES(sys),
                                                first_install = VALUES(first_install), last_update = VALUES(last_update), seen = NOW(), removed = NULL');
    $n = 0; $pkgs = [];
    $db->beginTransaction();
    try {
        foreach (array_slice($apps, 0, SEC_DEV_MAX_APPS) as $a) {
            $pkg = $cut($a['pkg'] ?? null, 128);
            if ($pkg === null || !preg_match('/^[A-Za-z0-9._]+$/', $pkg)) continue;
            $up->execute([$id, $pkg, $cut($a['label'] ?? null, 120), $cut($a['ver'] ?? null, 60), $cut($a['inst'] ?? null, 80),
                          (int)!empty($a['sys']), $ts($a['first'] ?? null), $ts($a['upd'] ?? null)]);
            $pkgs[] = $pkg; $n++;
        }
        if ($n > 0) {
            // anything not in this inventory is gone from the phone
            $db->prepare('UPDATE sec_device_apps SET removed = NOW() WHERE device_id = ? AND removed IS NULL AND seen < (NOW() - INTERVAL 1 MINUTE)')->execute([$id]);
            $db->prepare('UPDATE sec_fleet_devices SET apps_count = ? WHERE id = ?')->execute([$n, $id]);
        }
        $db->commit();
    } catch (\Throwable $e) {
        try { $db->rollBack(); } catch (\Throwable $e2) {}
        throw $e;
    }
    return $n;
}

/** Record a check-in: last seen, posture, battery, network, guard state, location. */
function sec_dev_touch(PDO $db, int $id, array $in, int $added): void {
    $cut = static fn($v, int $n) => ($v === null || $v === '') ? null : mb_substr((string)$v, 0, $n);
    $dev = is_array($in['device'] ?? null) ? $in['device'] : [];
    $net = is_array($in['net'] ?? null) ? $in['net'] : null;
    $pos = is_array($in['posture'] ?? null) ? $in['posture'] : null;
    $grd = is_array($in['guard'] ?? null) ? $in['guard'] : null;
    $loc = is_array($in['loc'] ?? null) ? $in['loc'] : null;
    $lat = $lon = $acc = $locAt = null;
    if ($loc && isset($loc['lat'], $loc['lon']) && is_numeric($loc['lat']) && is_numeric($loc['lon'])
        && abs((float)$loc['lat']) <= 90 && abs((float)$loc['lon']) <= 180) {
        $lat = round((float)$loc['lat'], 6); $lon = round((float)$loc['lon'], 6);
        $acc = isset($loc['acc']) && is_numeric($loc['acc']) ? max(0, min(65535, (int)$loc['acc'])) : null;
        $locAt = (isset($loc['at']) && is_numeric($loc['at']) && $loc['at'] > 1e9) ? gmdate('Y-m-d H:i:s', (int)$loc['at']) : gmdate('Y-m-d H:i:s');
    }
    try {
        $db->prepare(
            'UPDATE sec_fleet_devices
                SET last_seen = NOW(3), last_ip = ?, events_total = events_total + ?,
                    model = COALESCE(?, model), android = COALESCE(?, android), patch = COALESCE(?, patch), app_ver = COALESCE(?, app_ver),
                    guard_on = COALESCE(?, guard_on), battery = COALESCE(?, battery), charging = COALESCE(?, charging),
                    net_json = COALESCE(?, net_json), posture_json = COALESCE(?, posture_json), guard_json = COALESCE(?, guard_json),
                    loc_lat = COALESCE(?, loc_lat), loc_lon = COALESCE(?, loc_lon), loc_acc = COALESCE(?, loc_acc), loc_at = COALESCE(?, loc_at),
                    rules_rev = COALESCE(?, rules_rev), app_code = COALESCE(?, app_code)
              WHERE id = ?')
           ->execute([
               $cut(sec_client_ip($_SERVER), 45), $added,
               $cut($dev['model'] ?? null, 120), $cut($dev['android'] ?? null, 20), $cut($dev['patch'] ?? null, 20), $cut($in['app_ver'] ?? ($dev['app_ver'] ?? null), 20),
               $grd === null ? null : (int)!empty($grd['on']),
               isset($dev['battery']) && is_numeric($dev['battery']) ? max(0, min(100, (int)$dev['battery'])) : null,
               isset($dev['charging']) ? (int)!empty($dev['charging']) : null,
               $net === null ? null : mb_substr(json_encode($net, JSON_UNESCAPED_SLASHES), 0, 4000),
               $pos === null ? null : mb_substr(json_encode($pos, JSON_UNESCAPED_SLASHES), 0, 4000),
               $grd === null ? null : mb_substr(json_encode($grd, JSON_UNESCAPED_SLASHES), 0, 4000),
               $lat, $lon, $acc, $locAt,
               preg_match('/^[0-9a-f]{16}$/', (string)($in['rules_rev'] ?? '')) ? $in['rules_rev'] : null,
               isset($in['app_code']) && is_numeric($in['app_code']) ? (int)$in['app_code'] : null,
               $id]);
    } catch (\Throwable $e) {}
}

/*
 * Remember the networks
 * an enrolled phone checks in from, so sec_dev_shield (lib.php) can keep the
 * analyst from blocking their own phones when the /64 their mobile carrier gives them moves.
 * Called only from hub/device.php after sec_dev_auth accepted the device key;
 * public addresses only (IPv6 /64, IPv4 /32). On an older schema the insert
 * fails quietly and the shield uses sec_fleet_devices.last_ip instead.
 */
function sec_dev_net_note(PDO $db, int $id, string $ip): void {
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) return;
    $net = sec_trust_cidr($ip);
    if ($net === null) return;
    try {
        // the owner's own devices only (lib.php SEC_DEV_SHIELD_OWN): not invite, crew, guest or quarantined ones.
        $db->prepare('INSERT INTO sec_dev_net (device_id, net)
                      SELECT d.id, ? FROM sec_fleet_devices d WHERE d.id = ? AND ' . SEC_DEV_SHIELD_OWN . '
                      ON DUPLICATE KEY UPDATE sec_dev_net.last_seen = NOW(3), sec_dev_net.hits = sec_dev_net.hits + 1')
           ->execute([$net, $id]);
    } catch (\Throwable $e) {}
}

/** Age out old rows cheaply (a slice per report, never a full sweep). */
function sec_dev_prune(PDO $db, int $days = 30): void {
    try { $db->prepare('DELETE FROM sec_device_events WHERE ts < (NOW() - INTERVAL ? DAY) LIMIT 500')->execute([max(1, $days)]); } catch (\Throwable $e) {}
    try { $db->prepare('DELETE FROM sec_dev_net WHERE last_seen < (NOW() - INTERVAL ? DAY) LIMIT 500')->execute([max(1, $days)]); } catch (\Throwable $e) {}
}

/* ====================================================================== ai */

/** A small curated set of ad/tracker domain suffixes the analysis flags. Not
 *  exhaustive — a starting point; blocks are always reversible on the page. */
function sec_dev_tracker_suffixes(): array {
    return [
        'doubleclick.net','googlesyndication.com','google-analytics.com','googleadservices.com',
        'adservice.google.com','app-measurement.com','firebase-settings.crashlytics.com',
        'graph.facebook.com','connect.facebook.net','facebook.com/tr','ads.yahoo.com',
        'scorecardresearch.com','adnxs.com','rubiconproject.com','pubmatic.com','criteo.com',
        'amplitude.com','mixpanel.com','segment.io','branch.io','adjust.com','appsflyer.com',
        'unity3d.com','applovin.com','ironsrc.com','vungle.com','chartboost.com','inmobi.com',
        'bytedance.com','tiktokv.com','analytics.tiktok.com','ad.doubleclick.net','mopub.com',
    ];
}

/** Is a looked-up name a known tracker/ad host (suffix match)? Returns the suffix. */
function sec_dev_tracker_hit(string $host): ?string {
    $host = strtolower($host);
    foreach (sec_dev_tracker_suffixes() as $suf) {
        $s = explode('/', $suf)[0];
        if ($host === $s || str_ends_with($host, '.' . $s)) return $s;
    }
    return null;
}

/**
 * Analyse one device and (re)generate reversible recommendations. Reads its
 * DNS events and RF; proposes domain blocks for chatty tracker hosts and app
 * blocks for apps doing a lot of tracker lookups. Skips anything already
 * blocked (phone or pushed rule) or already recommended. When $autoApply and
 * the device's ai_auto is on, SAFE domain recommendations are applied at once
 * (a reversible device rule), marked decided_by='auto'.
 */
function sec_dev_ai_generate(PDO $db, int $id, bool $autoApply = false): void {
    $days = 7;
    // existing rules (don't recommend what's already blocked)
    $rules = sec_dev_rules($db, $id);
    $blockedDomains = array_flip(array_merge($rules['domains'] ?? [], []));
    $blockedApps = array_flip($rules['apps'] ?? []);

    $recs = [];   // key => [kind,target,reason,severity]

    // chatty tracker domains
    $rows = sd_q($db, 'SELECT domain, SUM(n) AS hits, COUNT(DISTINCT app) AS apps
                         FROM sec_device_events
                        WHERE device_id = ? AND ts >= (NOW() - INTERVAL ? DAY) AND kind = "dns" AND domain IS NOT NULL
                        GROUP BY domain', [$id, $days]);
    foreach ($rows as $r) {
        $suf = sec_dev_tracker_hit((string)$r['domain']);
        if ($suf === null || isset($blockedDomains[$suf])) continue;
        $hits = (int)$r['hits'];
        $sev = $hits >= 200 ? 3 : ($hits >= 40 ? 2 : 1);
        $k = 'domain|' . $suf;
        if (!isset($recs[$k]) || $recs[$k]['severity'] < $sev)
            $recs[$k] = ['kind' => 'domain', 'target' => $suf, 'severity' => $sev,
                         'reason' => "tracker/ad host — {$hits} lookups across {$r['apps']} app(s) in {$days}d"];
    }

    // apps that lean heavily on trackers
    $appTrack = [];
    foreach ($rows as $r) {
        if (sec_dev_tracker_hit((string)$r['domain']) === null) continue;
    }
    $byApp = sd_q($db, 'SELECT app, domain, SUM(n) AS hits FROM sec_device_events
                         WHERE device_id = ? AND ts >= (NOW() - INTERVAL ? DAY) AND kind = "dns" AND app IS NOT NULL AND domain IS NOT NULL
                         GROUP BY app, domain', [$id, $days]);
    $appTrackers = [];
    foreach ($byApp as $r) {
        if (sec_dev_tracker_hit((string)$r['domain']) !== null) {
            $appTrackers[$r['app']] = ($appTrackers[$r['app']] ?? 0) + 1;
        }
    }
    foreach ($appTrackers as $app => $distinct) {
        if ($distinct < 4 || isset($blockedApps[$app])) continue;         // 4+ distinct tracker hosts
        $label = sd_q($db, 'SELECT label FROM sec_device_apps WHERE device_id = ? AND pkg = ?', [$id, $app])[0]['label'] ?? $app;
        $recs['app|' . $app] = ['kind' => 'app', 'target' => $app, 'severity' => 2,
                                'reason' => "{$label} resolved {$distinct} distinct tracker hosts in {$days}d"];
    }

    if (!$recs) return;
    // upsert as pending (don't disturb a decided row)
    $ins = $db->prepare('INSERT INTO sec_device_ai_action (device_id, kind, target, reason, severity, status)
                         VALUES (?,?,?,?,?,"pending")
                         ON DUPLICATE KEY UPDATE reason = VALUES(reason), severity = GREATEST(severity, VALUES(severity))');
    foreach ($recs as $r) {
        try { $ins->execute([$id, $r['kind'], $r['target'], $r['reason'], $r['severity']]); } catch (\Throwable $e) {}
    }

    // auto-apply: safe, reversible, phone-side domain blocks only
    if ($autoApply) {
        $pend = sd_q($db, 'SELECT id, target, severity FROM sec_device_ai_action
                            WHERE device_id = ? AND status = "pending" AND kind = "domain" AND severity >= 2', [$id]);
        foreach ($pend as $row) {
            if (sec_dev_rule_add($db, $id, 'domain', (string)$row['target'], 'AI auto: tracker host', 'auto')) {
                $db->prepare('UPDATE sec_device_ai_action SET status="applied", decided=CURRENT_TIMESTAMP(3), decided_by="auto" WHERE id = ?')
                   ->execute([(int)$row['id']]);
            }
        }
    }
}

/** Recommendations + a short analysis for the device detail. */
function sec_dev_ai(PDO $db, int $id): array {
    $dev = sec_dev_get($db, $id);
    $auto = $dev ? (int)($dev['ai_auto'] ?? 0) : 0;
    sec_dev_ai_generate($db, $id, $auto === 1);
    $recs = sd_q($db, 'SELECT id, kind, target, reason, severity, status, UNIX_TIMESTAMP(created) AS created,
                              UNIX_TIMESTAMP(decided) AS decided, decided_by
                         FROM sec_device_ai_action WHERE device_id = ?
                        ORDER BY FIELD(status,"pending","applied","dismissed"), severity DESC, created DESC LIMIT 100', [$id]);
    foreach ($recs as &$r) { foreach (['id','severity','created','decided'] as $k) if ($r[$k] !== null) $r[$k] = (int)$r[$k]; }
    unset($r);

    // analysis lines (plain, from the device's own data)
    $days = 7;
    $st = sec_dev_stats($db, $id, $days);
    $rf = sec_dev_rf_stats($db, $id);
    $openAps = (int)(sd_q($db, 'SELECT COUNT(*) n FROM sec_device_rf WHERE device_id = ? AND kind = "wifi" AND extra LIKE "open%"', [$id])[0]['n'] ?? 0);
    $pend = 0; foreach ($recs as $r) if ($r['status'] === 'pending') $pend++;
    $lines = [];
    $lines[] = "In the last {$days} days this phone made " . number_format($st['lookups']) . " DNS lookups across {$st['domains']} domains from {$st['apps']} apps; " . number_format($st['blocked']) . " were refused" . ($st['feed_hits'] ? ", {$st['feed_hits']} of them for addresses on the Sentinel threat feed" : "") . ".";
    if ($pend) $lines[] = "{$pend} tracker/ad host" . ($pend === 1 ? "" : "s") . " stand out as worth blocking — see the recommendations below.";
    else $lines[] = "No new tracker hosts stand out right now.";
    if ($rf['wifi'] || $rf['bt']) $lines[] = "RF: {$rf['wifi']} WiFi AP(s), {$rf['bt']} Bluetooth device(s) seen" . ($openAps ? ", {$openAps} on open (unencrypted) WiFi" : "") . ".";
    return ['analysis' => $lines, 'recs' => $recs, 'auto' => $auto === 1];
}

function sec_dev_ai_decide(PDO $db, int $id, int $recId, string $what): bool {
    $row = sd_q($db, 'SELECT kind, target FROM sec_device_ai_action WHERE id = ? AND device_id = ?', [$recId, $id])[0] ?? null;
    if (!$row) return false;
    if ($what === 'apply') {
        if (!sec_dev_rule_add($db, $id, (string)$row['kind'], (string)$row['target'], 'AI recommendation', 'dashboard')) return false;
        $db->prepare('UPDATE sec_device_ai_action SET status="applied", decided=CURRENT_TIMESTAMP(3), decided_by="dashboard" WHERE id = ?')->execute([$recId]);
        return true;
    }
    if ($what === 'dismiss') {
        $db->prepare('UPDATE sec_device_ai_action SET status="dismissed", decided=CURRENT_TIMESTAMP(3), decided_by="dashboard" WHERE id = ?')->execute([$recId]);
        return true;
    }
    return false;
}

/* ====================================================================== rf */

/** Store a batch of RF sightings (WiFi APs, BT devices, NFC taps). Upsert per
 *  (device, kind, ident): bump the hit count, keep the strongest-signal fix,
 *  move last_seen forward. Returns the number stored. */
function sec_dev_rf_store(PDO $db, int $id, array $rows): int {
    if (!$rows) return 0;
    $cut = static fn($v, int $n) => ($v === null || $v === '') ? null : mb_substr((string)$v, 0, $n);
    $ins = $db->prepare(
        'INSERT INTO sec_device_rf (device_id, kind, ident, label, rssi, channel, freq, extra, vendor, source, lat, lon, acc, first_seen, last_seen, hits)
         VALUES (:d,:k,:i,:l,:r,:c,:f,:x,:v,:s,:lat,:lon,:acc,
                 COALESCE(:fs, CURRENT_TIMESTAMP(3)), COALESCE(:ls, CURRENT_TIMESTAMP(3)), :hits)
         ON DUPLICATE KEY UPDATE
            label = COALESCE(VALUES(label), label),
            channel = COALESCE(VALUES(channel), channel),
            freq = COALESCE(VALUES(freq), freq),
            extra = COALESCE(VALUES(extra), extra),
            vendor = COALESCE(VALUES(vendor), vendor),
            source = VALUES(source),
            -- keep the location of the strongest signal we have ever seen
            lat = IF(VALUES(rssi) IS NOT NULL AND (rssi IS NULL OR VALUES(rssi) > rssi), VALUES(lat), lat),
            lon = IF(VALUES(rssi) IS NOT NULL AND (rssi IS NULL OR VALUES(rssi) > rssi), VALUES(lon), lon),
            acc = IF(VALUES(rssi) IS NOT NULL AND (rssi IS NULL OR VALUES(rssi) > rssi), VALUES(acc), acc),
            rssi = GREATEST(COALESCE(rssi, -32768), COALESCE(VALUES(rssi), -32768)),
            last_seen = GREATEST(last_seen, COALESCE(VALUES(last_seen), CURRENT_TIMESTAMP(3))),
            hits = hits + VALUES(hits)');
    $n = 0;
    $db->beginTransaction();
    try {
        foreach ($rows as $e) {
            if (!is_array($e)) continue;
            $kind = strtolower((string)($e['k'] ?? ''));
            if (!in_array($kind, ['wifi','bt','nfc'], true)) continue;
            $ident = strtolower(trim((string)($e['id'] ?? '')));
            if ($ident === '' || strlen($ident) > 64) continue;
            $rssi = isset($e['rssi']) && is_numeric($e['rssi']) ? max(-200, min(50, (int)$e['rssi'])) : null;
            $ts = isset($e['t']) && is_numeric($e['t']) && $e['t'] > 1e9 ? gmdate('Y-m-d H:i:s', (int)$e['t']) . '.000' : null;
            $lat = isset($e['lat']) && is_numeric($e['lat']) && abs((float)$e['lat']) <= 90 ? round((float)$e['lat'], 6) : null;
            $lon = isset($e['lon']) && is_numeric($e['lon']) && abs((float)$e['lon']) <= 180 ? round((float)$e['lon'], 6) : null;
            $st = $ins;
            $st->execute([
                ':d' => $id, ':k' => $kind, ':i' => $ident, ':l' => $cut($e['l'] ?? null, 128),
                ':r' => $rssi, ':c' => isset($e['ch']) && is_numeric($e['ch']) ? (int)$e['ch'] : null,
                ':f' => isset($e['freq']) && is_numeric($e['freq']) ? (int)$e['freq'] : null,
                ':x' => $cut($e['x'] ?? null, 160), ':v' => $cut($e['v'] ?? null, 80),
                ':s' => ($e['src'] ?? '') === 'auto' ? 'auto' : 'manual',
                ':lat' => $lat, ':lon' => $lon,
                ':acc' => isset($e['acc']) && is_numeric($e['acc']) ? max(0, min(65535, (int)$e['acc'])) : null,
                ':fs' => $ts, ':ls' => $ts, ':hits' => max(1, min(100000, (int)($e['n'] ?? 1))),
            ]);
            $n++;
        }
        $db->commit();
    } catch (\Throwable $e) { try { $db->rollBack(); } catch (\Throwable $e2) {} throw $e; }
    return $n;
}

/** RF sightings for one device (for the page): newest first, capped. */
function sec_dev_rf_list(PDO $db, int $id, string $kind = '', int $limit = 500): array {
    $sql = 'SELECT kind, ident, label, rssi, channel, freq, extra, vendor, source,
                   lat, lon, acc, UNIX_TIMESTAMP(first_seen) AS first_seen, UNIX_TIMESTAMP(last_seen) AS last_seen, hits
              FROM sec_device_rf WHERE device_id = ?';
    $a = [$id];
    if (in_array($kind, ['wifi','bt','nfc'], true)) { $sql .= ' AND kind = ?'; $a[] = $kind; }
    $sql .= ' ORDER BY last_seen DESC LIMIT ' . max(1, min(2000, $limit));
    $st = $db->prepare($sql); $st->execute($a);
    $out = $st->fetchAll();
    foreach ($out as &$r) {
        foreach (['rssi','channel','freq','acc','first_seen','last_seen','hits'] as $k) if ($r[$k] !== null) $r[$k] = (int)$r[$k];
        foreach (['lat','lon'] as $k) if ($r[$k] !== null) $r[$k] = (float)$r[$k];
    }
    return $out;
}

/** RF headline counts for a device. */
function sec_dev_rf_stats(PDO $db, int $id): array {
    $r = $db->prepare('SELECT SUM(kind="wifi") AS wifi, SUM(kind="bt") AS bt, SUM(kind="nfc") AS nfc,
                              SUM(lat IS NOT NULL) AS located, UNIX_TIMESTAMP(MAX(last_seen)) AS last
                         FROM sec_device_rf WHERE device_id = ?');
    $r->execute([$id]); $row = $r->fetch() ?: [];
    foreach (['wifi','bt','nfc','located'] as $k) $row[$k] = (int)($row[$k] ?? 0);
    $row['last'] = $row['last'] ? (int)$row['last'] : 0;
    return $row;
}

/* ================================================================= releases */

/**
 * The app release channel. APKs live OUTSIDE the web root, in
 * <site root>/apk/ (next to public/ and deploy/), published by
 * your release script over SSH: the APK plus release.json
 *   { "code": 3, "name": "1.2", "file": "PW-Sentinel-1.2.apk", "sha256": "…", "notes": "…", "published": "<ISO 8601 time>" }
 * Phones learn about it on check-in and pull it through hub/device.php?fmt=apk
 * with their device key; the app verifies the sha256 before installing.
 */
function sec_dev_apk_dir(): string {
    $c = sec_cfg();
    $d = (string)($c['device_apk_dir'] ?? '');
    if ($d === '') $d = dirname((string)($_SERVER['DOCUMENT_ROOT'] ?: dirname(__DIR__, 2))) . '/apk';
    return rtrim($d, '/');
}

function sec_dev_release(): ?array {
    $f = sec_dev_apk_dir() . '/release.json';
    if (!is_file($f)) return null;
    $j = json_decode((string)@file_get_contents($f), true);
    if (!is_array($j) || empty($j['file']) || !preg_match('/^[A-Za-z0-9._\-]+\.apk$/', (string)$j['file'])) return null;
    $path = sec_dev_apk_dir() . '/' . $j['file'];
    if (!is_file($path)) return null;
    return [
        'code'      => (int)($j['code'] ?? 0),
        'name'      => (string)($j['name'] ?? ''),
        'file'      => (string)$j['file'],
        'sha256'    => strtolower((string)($j['sha256'] ?? '')),
        'size'      => filesize($path),
        'notes'     => mb_substr((string)($j['notes'] ?? ''), 0, 1000),
        'published' => (string)($j['published'] ?? gmdate('c', filemtime($path))),
        'path'      => $path,
    ];
}

/* =================================================================== rules */

/** The rules that apply to one device: fleet-wide (device_id 0) plus its own. */
function sec_dev_rules(PDO $db, int $id): array {
    $st = $db->prepare('SELECT id, device_id, kind, value, why, UNIX_TIMESTAMP(added) AS added FROM sec_device_rules WHERE device_id IN (0, ?) ORDER BY kind, value');
    $st->execute([$id]);
    $dom = []; $apps = []; $all = [];
    foreach ($st->fetchAll() as $r) {
        $r['id'] = (int)$r['id']; $r['device_id'] = (int)$r['device_id']; $r['added'] = (int)$r['added'];
        if ($r['kind'] === 'domain') $dom[] = $r['value']; else $apps[] = $r['value'];
        $all[] = $r;
    }
    $dom = array_values(array_unique($dom)); $apps = array_values(array_unique($apps));
    $rev = substr(hash('sha256', json_encode([$dom, $apps])), 0, 16);
    return ['rev' => $rev, 'domains' => $dom, 'apps' => $apps, 'rows' => $all];
}

function sec_dev_rule_add(PDO $db, int $deviceId, string $kind, string $value, ?string $why, string $by = 'dashboard'): bool {
    $kind = $kind === 'app' ? 'app' : 'domain';
    $value = strtolower(trim($value));
    if ($kind === 'domain') {
        $value = ltrim($value, '.');
        if (!preg_match('/^(\*\.)?[a-z0-9]([a-z0-9\-]{0,62}[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]{0,62}[a-z0-9])?)+$/', $value) && !preg_match('/^[a-z0-9\-]{1,63}$/', $value)) return false;
        $value = preg_replace('/^\*\./', '', $value);
    } else {
        if (!preg_match('/^[a-z0-9._]{3,128}$/i', $value)) return false;
    }
    try {
        $db->prepare('INSERT INTO sec_device_rules (device_id, kind, value, why, added_by) VALUES (?,?,?,?,?)
                      ON DUPLICATE KEY UPDATE why = VALUES(why), added_by = VALUES(added_by)')
           ->execute([max(0, $deviceId), $kind, mb_substr($value, 0, 253), $why === null ? null : mb_substr($why, 0, 120), $by]);
    } catch (\Throwable $e) { return false; }
    return true;
}

function sec_dev_rule_del(PDO $db, int $ruleId): bool {
    try { $db->prepare('DELETE FROM sec_device_rules WHERE id = ?')->execute([$ruleId]); return true; } catch (\Throwable $e) { return false; }
}

/** Installer package → a short label. null means sideload or preload. */
function sec_dev_installer_label(?string $inst, bool $sys): string {
    if ($sys) return 'system';
    // Windows (PW Sentinel agent): win:store = Microsoft Store / MSIX, win:msi / win:exe = installer
    if (str_starts_with((string)$inst, 'win:')) return $inst === 'win:store' ? 'store' : 'installer';
    switch ((string)$inst) {
        case 'com.android.vending': return 'play';
        case 'com.sec.android.app.samsungapps': return 'galaxy';
        case 'com.amazon.venezia': return 'amazon';
        case '': return 'sideload';
        default: return 'other';
    }
}

/* ==================================================================== stats */

/** Headline numbers for one device over a window of days. */
function sec_dev_stats(PDO $db, int $id, int $days): array {
    $st = $db->prepare(
        'SELECT SUM(CASE WHEN kind = "dns" THEN n ELSE 0 END) AS lookups,
                SUM(CASE WHEN kind = "block" THEN n ELSE 0 END) AS blocked,
                SUM(CASE WHEN kind = "block" AND action = "feed" THEN n ELSE 0 END) AS feed_hits,
                COUNT(DISTINCT CASE WHEN kind IN ("dns","block") THEN domain END) AS domains,
                COUNT(DISTINCT CASE WHEN kind IN ("dns","block") THEN app END) AS apps,
                MAX(ts) AS last_event
           FROM sec_device_events WHERE device_id = ? AND ts >= (NOW() - INTERVAL ? DAY)');
    $st->execute([$id, $days]);
    $r = $st->fetch() ?: [];
    foreach (['lookups','blocked','feed_hits','domains','apps'] as $k) $r[$k] = (int)($r[$k] ?? 0);
    return $r;
}

/**
 * PW Guard's view of a VPN device: linked to a tailnet node, whether the server saw it
 * online in the last 10 min, and its 24 h lookups / refusals / feed hits. Returned to the
 * phone app and the Windows agent in every report reply, shown on the Devices card.
 */
function sec_dev_vpn_guard(PDO $db, array $dev): array {
    if (empty($dev['vpn_node'])) return ['linked' => false];
    $g = [];
    try {
        $st = $db->prepare('SELECT guard_json FROM sec_fleet_devices WHERE id = ?');
        $st->execute([(int)$dev['id']]);
        $g = json_decode((string)$st->fetchColumn(), true) ?: [];
    } catch (\Throwable $e) {}
    $at = (int)($g['vpn_at'] ?? 0);
    $out = ['linked' => true, 'node' => (string)$dev['vpn_node'], 'host' => (string)($g['host'] ?? 'sentinel-gw'),
            'at' => $at, 'on' => $at > 0 && (time() - $at) < 600 && !empty($g['vpn_online']),
            'feed_count' => (int)($g['feed_count'] ?? 0), 'lookups_24h' => 0, 'blocked_24h' => 0, 'feed_hits_24h' => 0];
    // A refused lookup is stored as one 'block' row, not also as 'dns' — so lookups = both.
    // Feed hits = refusals PW Guard traced to the signed Sentinel threat feed (action 'feed').
    try {
        $st = $db->prepare("SELECT COALESCE(SUM(n), 0), COALESCE(SUM(CASE WHEN kind = 'block' THEN n END), 0),
                                   COALESCE(SUM(CASE WHEN kind = 'block' AND action = 'feed' THEN n END), 0)
                              FROM sec_device_events WHERE device_id = ? AND kind IN ('dns','block') AND ts > NOW() - INTERVAL 1 DAY");
        $st->execute([(int)$dev['id']]);
        [$out['lookups_24h'], $out['blocked_24h'], $out['feed_hits_24h']] = array_map('intval', $st->fetch(PDO::FETCH_NUM) ?: [0, 0, 0]);
    } catch (\Throwable $e) {}
    return $out;
}

/* ---- invites (064): enrol without the dashboard token ------------------- */

// The dashboard token could mint an invite good for any number of uses and days;
// it is now 1..10 uses and 1..30 days. And each live invite may fetch only so many
// join scripts (each one mints a one-hour, single-use VPN pre-auth key): 5 per
// remaining use, so a default two-use invite gets 10 scripts, then a fresh invite
// is needed. Retries of a failed install still fit; an unattended loop does not.
const SEC_DEV_INVITE_MAX_USES      = 10;
const SEC_DEV_INVITE_MAX_DAYS      = 30;
const SEC_DEV_INVITE_MINTS_PER_USE = 5;

/** Mint an invite: pwi_<prefix>_<secret>. Shown once; only the hash is kept. */
function sec_dev_invite_new(PDO $db, string $label, ?int $hsUser, int $uses = 2, int $days = 7, string $trust = 'member'): string {
    $prefix = 'pwi_' . bin2hex(random_bytes(3));
    $code = $prefix . '_' . bin2hex(random_bytes(12));
    $uses = min(SEC_DEV_INVITE_MAX_USES, max(1, $uses));
    $days = min(SEC_DEV_INVITE_MAX_DAYS, max(1, $days));
    $db->prepare('INSERT INTO sec_device_invites (code_prefix, code_hash, label, hs_user, uses_left, expires_at) VALUES (?,?,?,?,?, DATE_ADD(NOW(), INTERVAL ? DAY))')
       ->execute([$prefix, hash('sha256', $code), mb_substr(trim($label), 0, 80) ?: 'invite', $hsUser, $uses, $days]);
    // 068: the invite's trust tier (member by default; guest joins ephemeral + pre-tagged)
    if (in_array($trust, ['trusted', 'member', 'guest'], true)) {
        try { $db->prepare('UPDATE sec_device_invites SET trust = ? WHERE code_prefix = ?')->execute([$trust, $prefix]); } catch (\Throwable $e) {}
    }
    return $code;
}

/** A live invite for this code, or null. */
function sec_dev_invite_check(PDO $db, string $code): ?array {
    $code = trim($code);
    if (!preg_match('/^(pwi_[0-9a-f]{6})_[0-9a-f]{24}$/', $code, $m)) return null;
    try {
        $st = $db->prepare('SELECT * FROM sec_device_invites WHERE code_prefix = ? AND uses_left > 0 AND expires_at > NOW()');
        $st->execute([$m[1]]);
        $r = $st->fetch();
    } catch (\Throwable $e) { return null; }
    if (!$r || !hash_equals((string)$r['code_hash'], hash('sha256', $code))) return null;
    return $r;
}

/**
 * May this invite fetch one more join script (and so mint one more VPN pre-auth key)?
 * `mints` column), so parallel fetches cannot slip past it; a fetch is still not a use.
 * the fetch is allowed as it always was, so a deploy racing its migration breaks nothing.
 */
function sec_dev_invite_mint_ok(PDO $db, array $inv): bool {
    try {
        $st = $db->prepare('UPDATE sec_device_invites SET mints = mints + 1, last_used = NOW() WHERE id = ? AND uses_left > 0 AND expires_at > NOW() AND mints < uses_left * ?');
        $st->execute([(int)$inv['id'], SEC_DEV_INVITE_MINTS_PER_USE]);
        return $st->rowCount() === 1;
    } catch (\Throwable $e) {
        return true;
    }
}

/** Spend one use; stamp the device with the invite's the VPN control server user. */
function sec_dev_invite_use(PDO $db, array $inv, ?int $deviceId): void {
    try {
        $db->prepare('UPDATE sec_device_invites SET uses_left = uses_left - 1, last_used = NOW() WHERE id = ?')->execute([(int)$inv['id']]);
        if ($deviceId) {
            $db->prepare('UPDATE sec_fleet_devices SET hs_user = ?, invite_id = ? WHERE id = ?')->execute([$inv['hs_user'] !== null ? (int)$inv['hs_user'] : null, (int)$inv['id'], $deviceId]);
            sec_dev_audit($db, $deviceId, 'invite_used', $inv['label'] . ' (' . $inv['code_prefix'] . ')');
            if (!empty($inv['trust'])) {                               // 068: the device starts at the invite's tier
                // The invite's pre-auth key is pre-tagged with that tier (sec_trust_preauth_extra),
                // so the node already carries it: record it as applied, too.
                try { $db->prepare('UPDATE sec_fleet_devices SET trust = ?, trust_applied = ?, trust_applied_at = NOW() WHERE id = ? AND trust IS NULL')->execute([$inv['trust'], $inv['trust'], $deviceId]); } catch (\Throwable $e) {}
            }
        }
    } catch (\Throwable $e) {}
}

/* ---- 065: crew keys ------------------------------------------------------ */
/*
 * A crew key (pwc_<id>_<40 hex>) is a scoped dashboard key for someone outside the
 * household — a buddy on the VPN under their own the VPN control server user. It does two things the
 * dashboard token does, and nothing else: it enrols their devices (the app's key field, the
 * join scripts), and it opens the Devices page showing only devices that carry their
 * the VPN control server user. Every other dashboard page sends it to Devices. The dashboard token
 * itself never leaves the household.
 */

/** Mint a crew key for a VPN control server user. Returns [row, key] — the key is shown once. */
function sec_crew_new(PDO $db, string $name, int $hsUser): array {
    $db->prepare('INSERT INTO sec_crew (name, hs_user, key_prefix, key_hash) VALUES (?, ?, "", "")')
       ->execute([mb_substr(trim($name), 0, 80) ?: 'crew', $hsUser]);
    $id = (int)$db->lastInsertId();
    $raw = bin2hex(random_bytes(20));
    $key = 'pwc_' . $id . '_' . $raw;
    $db->prepare('UPDATE sec_crew SET key_prefix = ?, key_hash = ? WHERE id = ?')
       ->execute(['pwc_' . $id . '_' . substr($raw, 0, 6), hash('sha256', $key), $id]);
    $st = $db->prepare('SELECT * FROM sec_crew WHERE id = ?'); $st->execute([$id]);
    return [$st->fetch() ?: ['id' => $id, 'name' => $name, 'hs_user' => $hsUser], $key];
}

/** The live sec_crew row for a key, or null. Stamps last_used. */
function sec_crew_auth(PDO $db, string $given): ?array {
    $given = trim($given);
    if (!preg_match('/^pwc_(\d{1,5})_([0-9a-f]{40})$/', $given, $m)) return null;
    try {
        $st = $db->prepare('SELECT * FROM sec_crew WHERE key_prefix = ? AND status = "active" LIMIT 1');
        $st->execute(['pwc_' . (int)$m[1] . '_' . substr($m[2], 0, 6)]);
        $row = $st->fetch();
    } catch (\Throwable $e) { return null; }           // table missing until 065 runs
    if (!$row || !hash_equals((string)$row['key_hash'], hash('sha256', $given))) return null;
    try { $db->prepare('UPDATE sec_crew SET last_used = NOW() WHERE id = ?')->execute([(int)$row['id']]); } catch (\Throwable $e) {}
    return $row;
}

/**
 * Who is behind ?key= : ['role' => 'admin'] for the dashboard token, the sec_crew row plus
 * 'role' => 'crew' for a live crew key, null for anything else. Constant-time on the token.
 */
function sec_dash_actor(array $cfg, ?string $given = null): ?array {
    if ($given === null) $given = (string)($_REQUEST['key'] ?? '');
    $token = (string)($cfg['dash_token'] ?? '');
    if ($token !== '' && $given !== '' && hash_equals($token, $given)) return ['role' => 'admin'];
    if (strncmp($given, 'pwc_', 4) !== 0) return null;
    $db = sec_db();
    if (!$db) return null;
    $row = sec_crew_auth($db, $given);
    return $row ? $row + ['role' => 'crew'] : null;
}

/**
 * Gate a dashboard page and return the actor. The admin passes everywhere. A crew key
 * passes only where $crewOk (the Devices page) and is redirected to Devices elsewhere, so
 * the phone app's and the tray window's dashboard tabs land somewhere useful instead of
 * on the fail-closed 404 (which the app reads as "key rejected"). Anyone else: plain 404.
 */
function sec_dash_gate(array $cfg, bool $crewOk = false): array {
    $actor = sec_dash_actor($cfg);
    if ($actor && $actor['role'] === 'admin') return $actor;
    if ($actor && $crewOk) return $actor;
    if ($actor) {
        header('Cache-Control: no-store');
        header('Location: /admin/security/devices.php?key=' . rawurlencode((string)($_REQUEST['key'] ?? '')), true, 302);
        exit;
    }
    http_response_code(404);
    header('Content-Type: text/plain; charset=utf-8');
    echo "Not found\n";
    exit;
}

/* ---- 066: push a dashboard key to an exe device ---------------------------- */
/*
 * The Windows agent keeps the dashboard (or crew) key service-side, DPAPI-wrapped. When
 * nobody is at the machine to type it, the admin pushes it from the Devices page: it waits
 * here encrypted (AES-256-GCM under a key derived from hub_sign_seed), rides along in the
 * reply to the agent's next check-in, and is cleared. Unclaimed after a day, it is dropped.
 */
function sec_dev_pushkey_secret(array $cfg): string {
    return hash('sha256', 'pw-sentinel-push-key|' . (string)($cfg['hub_sign_seed'] ?? '') . '|' . (string)($cfg['dash_token'] ?? ''), true);
}
function sec_dev_pushkey_set(PDO $db, array $cfg, int $id, string $key): bool {
    $key = trim($key);
    if ($key === '' || strlen($key) > 200) return false;
    $iv = random_bytes(12); $tag = '';
    $ct = openssl_encrypt($key, 'aes-256-gcm', sec_dev_pushkey_secret($cfg), OPENSSL_RAW_DATA, $iv, $tag);
    if ($ct === false) return false;
    $db->prepare('UPDATE sec_fleet_devices SET push_key = ?, push_key_at = NOW() WHERE id = ?')->execute([$iv . $tag . $ct, $id]);
    sec_dev_audit($db, $id, 'push_key', 'dashboard key queued for the agent (' . substr($key, 0, 6) . '…)');
    return true;
}
/** Take (and clear) a queued key for this device, or null. */
function sec_dev_pushkey_take(PDO $db, array $cfg, int $id): ?string {
    try {
        $st = $db->prepare('SELECT push_key, push_key_at FROM sec_fleet_devices WHERE id = ?'); $st->execute([$id]);
        $r = $st->fetch();
    } catch (\Throwable $e) { return null; }                              // 066 not applied yet
    if (!$r || $r['push_key'] === null) return null;
    $db->prepare('UPDATE sec_fleet_devices SET push_key = NULL, push_key_at = NULL WHERE id = ?')->execute([$id]);
    if ($r['push_key_at'] && strtotime((string)$r['push_key_at'] . ' UTC') < time() - 86400 - 3600 * 12) {
        sec_dev_audit($db, $id, 'push_key', 'queued key expired unclaimed'); return null;
    }
    $b = (string)$r['push_key'];
    if (strlen($b) < 12 + 16 + 1) return null;
    $k = openssl_decrypt(substr($b, 28), 'aes-256-gcm', sec_dev_pushkey_secret($cfg), OPENSSL_RAW_DATA, substr($b, 0, 12), substr($b, 12, 16));
    if ($k === false) return null;
    sec_dev_audit($db, $id, 'push_key', 'dashboard key delivered to the agent');
    return $k;
}

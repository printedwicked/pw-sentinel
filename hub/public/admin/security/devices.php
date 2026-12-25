<?php
/**
 * PW Sentinel — Devices (phones running the PW Sentinel app).
 *
 * Everything the app ships lands in sec_fleet_devices / sec_device_events /
 * sec_device_apps (sec/devices.php). This page
 * presents it per device: what each app looked up, what was refused and why
 * (the phone's own rules, rules written here, or an answer inside this
 * Sentinel's signed threat feed), the installed-app inventory with sideloads
 * flagged, battery, network, posture, and the last fix when location is
 * allowed. Rules added here are pushed to the phone on its next check-in.
 *
 * Same gate as the dashboard: dash_token, fails closed, wrong key = plain 404.
 * Under /admin/security/ (skip_prefix): never logged, never enforced against.
 *
 * Open:  /admin/security/devices.php?key=TOKEN
 * Data:  ?key=..&fmt=json&view=fleet
 *        ?key=..&fmt=json&view=network                 every node: this hub, sites, honeypots, phones
 *        ?key=..&fmt=json&view=device&id=N&days=1|3|7|14|30
 * Phone: ?key=..&mine=N   the app opens its own node (My node / Full network toggle)
 * Act:   POST key=..&fmt=action&action=
 *          rename     id, name
 *          notes      id, notes
 *          status     id, status=active|paused|revoked
 *          key        id                      → new device key (shown once; old one dies now)
 *          purge      id                      → delete its events + inventory, keep the row
 *          forget     id                      → delete the device entirely
 *          rule_add   device_id (0 = all), kind=domain|app, value, why
 *          rule_del   id
 */

if (!function_exists('sec_cfg')) { require_once __DIR__ . '/../../includes/sec/lib.php'; }
require_once __DIR__ . '/../../includes/sec/devices.php';
require_once __DIR__ . '/../../includes/sec/trust.php';           // 068: trust tiers
require_once __DIR__ . '/qr.php';                                  // enrolment QR codes
$cfg = sec_cfg();
$SD_HOST = preg_replace('/[^a-z0-9.\-:]/i', '', (string)($_SERVER['HTTP_HOST'] ?? 'sentinel.example.com'));

// 065: the dashboard token sees everything; a crew key (pwc_…) sees only devices under its
// the VPN control server user and may act only on those. Anyone else: plain 404.
$ACTOR = sec_dash_gate($cfg, true);
$given = (string)($_REQUEST['key'] ?? '');
$CREW  = $ACTOR['role'] === 'crew' ? $ACTOR : null;
$HS    = $CREW ? (int)$CREW['hs_user'] : null;          // null = admin, unfiltered
header('X-Robots-Tag: noindex, nofollow');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store');
$db = sec_db();

function sd_q(?PDO $db, string $sql, array $a = []): array {
    if (!$db) return [];
    try { $st = $db->prepare($sql); $st->execute($a); return $st->fetchAll(); } catch (\Throwable $e) { return []; }
}

$DAYS = (int)($_REQUEST['days'] ?? 1);
if (!in_array($DAYS, [1, 3, 7, 14, 30], true)) $DAYS = 1;

/* ---- actions ---------------------------------------------------------- */
if (($_POST['fmt'] ?? '') === 'action') {
    header('Content-Type: application/json');
    $j = static function (array $o): void { echo json_encode($o, JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES); exit; };
    if (!$db) $j(['ok' => false, 'err' => 'no database connection']);
    if (!sec_dev_migrated($db)) $j(['ok' => false, 'err' => 'database schema is out of date (reload hub/schema/schema.sql)']);
    $act = (string)($_POST['action'] ?? '');
    $id  = (int)($_POST['id'] ?? 0);
    // 065: crew may touch only its own devices; nothing fleet-wide, nothing that adds devices by hand
    $own = static function (int $did) use ($db, $HS, $j): void {
        if ($HS === null) return;
        $d = $did > 0 ? sec_dev_get($db, $did) : null;
        if (!$d || (int)($d['hs_user'] ?? 0) !== $HS) $j(['ok' => false, 'err' => 'not one of your devices']);
    };
    if ($CREW && $act === 'vpn_add') $j(['ok' => false, 'err' => 'the admin adds VPN devices']);
    if ($CREW && in_array($act, ['rule_add', 'ai_apply', 'ai_dismiss', 'ai_auto'], true)) $own((int)($_POST['device_id'] ?? 0));
    if ($CREW && $act === 'rule_del') {
        $st = $db->prepare('SELECT device_id FROM sec_device_rules WHERE id = ?'); $st->execute([$id]);
        $own((int)$st->fetchColumn());
    }
    try {
        // The app's manifest claims https://<host>/admin/security* as a browsable VIEW link, so a
        // QR of a page URL with a key on it enrols a phone from its own camera — nothing typed.
        // The key in the code is a FRESH single-use invite (pwi_…, 1 day), never the dashboard
        // token: a code that ends up in a photo library or a scanner's history is then worth one
        // enrolment for one day, not the run of the whole admin surface. The app takes an invite
        // in the same field as a key (064), and `fmt=enrol` accepts it.
        if ($act === 'enrol_qr') {
            $trust = (string)($_POST['trust'] ?? 'trusted');
            if ($CREW) $trust = 'member';                               // a crew invite lands under its own user, as member
            elseif (!in_array($trust, ['trusted', 'member', 'guest'], true)) $trust = 'trusted';
            $label = $CREW ? mb_substr((string)$CREW['name'], 0, 40) . ' (scanned)' : 'scanned';
            $code = sec_dev_invite_new($db, $label, $HS, 1, 1, $trust);
            $join = 'https://' . $SD_HOST . '/admin/security/devices.php?key=' . rawurlencode($code);
            $j(['ok' => true, 'code' => $code, 'trust' => $trust,
                'svg_join' => sec_qr_svg($join, 'M', 5), 'svg_code' => sec_qr_svg($code, 'M', 5)]);
        }
        if ($act === 'rule_add') {
            $did = (int)($_POST['device_id'] ?? 0);
            $ok = sec_dev_rule_add($db, $did, (string)($_POST['kind'] ?? 'domain'), (string)($_POST['value'] ?? ''), trim((string)($_POST['why'] ?? '')) ?: null);
            $j(['ok' => $ok, 'err' => $ok ? null : 'bad value']);
        }
        if ($act === 'rule_del') $j(['ok' => sec_dev_rule_del($db, $id)]);
        if ($act === 'ai_apply')   $j(['ok' => sec_dev_ai_decide($db, (int)($_POST['device_id'] ?? 0), (int)($_POST['rec'] ?? 0), 'apply')]);
        if ($act === 'ai_dismiss') $j(['ok' => sec_dev_ai_decide($db, (int)($_POST['device_id'] ?? 0), (int)($_POST['rec'] ?? 0), 'dismiss')]);
        if ($act === 'ai_auto') {
            $did = (int)($_POST['device_id'] ?? 0); $on = !empty($_POST['on']) ? 1 : 0;
            $db->prepare('UPDATE sec_fleet_devices SET ai_auto = ? WHERE id = ?')->execute([$on, $did]);
            if ($on) sec_dev_ai_generate($db, $did, true);
            $j(['ok' => true, 'auto' => $on]);
        }

        if ($act === 'vpn_add') {
            // A VPN device with no app and no agent (iPad, Mac, a friend's laptop): a card linked
            // to its VPN node. PW Guard reports its DNS into it and Devices-page rules reach it.
            $node = strtolower(trim((string)($_POST['node'] ?? '')));
            $name = mb_substr(trim((string)($_POST['name'] ?? '')), 0, 80) ?: $node;
            if (!preg_match('/^[a-z0-9][a-z0-9-]{0,62}$/', $node)) $j(['ok' => false, 'err' => 'node names are lowercase letters, digits and dashes']);
            $st = $db->prepare('SELECT id FROM sec_fleet_devices WHERE vpn_node = ?'); $st->execute([$node]);
            if ($had = $st->fetchColumn()) $j(['ok' => false, 'err' => 'already linked to device #' . $had]);
            $db->prepare('INSERT INTO sec_fleet_devices (name, model, vpn_node) VALUES (?, ?, ?)')->execute([$name, 'VPN device', $node]);
            $nid = (int)$db->lastInsertId();
            if ($hs = sec_trust_node(sec_cfg(), $node)) sec_dev_link_node($db, $nid, $node, (int)$hs['id']);
            sec_dev_audit($db, $nid, 'enrolled', 'VPN node ' . $node . ' (added on the Devices page)');
            $j(['ok' => true, 'id' => $nid]);
        }

        $dev = $id > 0 ? sec_dev_get($db, $id) : null;
        if (!$dev) $j(['ok' => false, 'err' => 'no such device']);
        $own($id);
        if ($act === 'mode') {
            // monitor = observe only; enforce = apply the endpoint policy
            $m = (string)($_POST['mode'] ?? '');
            if (!in_array($m, ['monitor', 'enforce'], true)) $j(['ok' => false, 'err' => 'bad mode']);
            try {
                $db->prepare('UPDATE sec_fleet_devices SET mode = ?, enforced_at = IF(? = "enforce", NOW(), enforced_at) WHERE id = ?')->execute([$m, $m, $id]);
            } catch (\Throwable $e) { $j(['ok' => false, 'err' => 'database schema is out of date (reload hub/schema/schema.sql)']); }
            sec_dev_audit($db, $id, $m === 'enforce' ? 'enforce' : 'monitor', 'set on the Devices page');
            $j(['ok' => true, 'mode' => $m]);
        }
        if ($act === 'trust') {
            // 068: hot-swap a device's trust tier (tags its VPN node); the household decides, not crew
            if ($CREW) $j(['ok' => false, 'err' => 'the admin sets trust tiers']);
            $t = (string)($_POST['tier'] ?? '');
            $j(sec_trust_set($db, $id, $t === 'untiered' ? null : $t));
        }
        if ($act === 'trust_sync') { if ($CREW) $j(['ok' => false, 'err' => 'the admin sets trust tiers']); $j(sec_trust_sync($db, $id, true)); }
        if ($act === 'auto_enforce') {
            // hold a device in monitor indefinitely (off), or let it auto-promote after the soak window (on)
            $on = !empty($_POST['on']) ? 1 : 0;
            try {
                $db->prepare('UPDATE sec_fleet_devices SET auto_enforce = ? WHERE id = ?')->execute([$on, $id]);
            } catch (\Throwable $e) { $j(['ok' => false, 'err' => 'database schema is out of date (reload hub/schema/schema.sql)']); }
            sec_dev_audit($db, $id, 'auto_enforce', $on ? 'on' : 'off');
            $j(['ok' => true, 'auto_enforce' => $on]);
        }
        if ($act === 'policy') {
            // one endpoint-policy item for this device; value 'default' drops the override
            $item = (string)($_POST['item'] ?? ''); $val = (string)($_POST['value'] ?? '');
            if (!array_key_exists($item, sec_dev_policy_items()) && $item !== 'report_s') $j(['ok' => false, 'err' => 'unknown policy item']);
            if (!array_key_exists('policy_json', $dev)) $j(['ok' => false, 'err' => 'database schema is out of date (reload hub/schema/schema.sql)']);
            $over = json_decode((string)($dev['policy_json'] ?? ''), true) ?: [];
            if ($val === 'default') unset($over[$item]);
            elseif ($item === 'report_s') $over[$item] = max(300, min(3600, (int)$val));
            else $over[$item] = in_array($val, ['1', 'true', 'on'], true);
            $db->prepare('UPDATE sec_fleet_devices SET policy_json = ? WHERE id = ?')->execute([$over ? json_encode($over) : null, $id]);
            sec_dev_audit($db, $id, 'policy', $item . ' = ' . $val);
            $j(['ok' => true, 'policy' => sec_dev_policy($over)]);
        }
        if ($act === 'rename') {
            $name = mb_substr(trim((string)($_POST['name'] ?? '')), 0, 80);
            if ($name === '') $j(['ok' => false, 'err' => 'name required']);
            $db->prepare('UPDATE sec_fleet_devices SET name = ? WHERE id = ?')->execute([$name, $id]);
            $j(['ok' => true]);
        }
        if ($act === 'vpn_node') {
            // VPN (the VPN control server) node name whose DNS PW Guard reports into this card; empty unlinks
            $node = strtolower(trim((string)($_POST['node'] ?? '')));
            if ($node !== '' && !preg_match('/^[a-z0-9][a-z0-9-]{0,62}$/', $node)) $j(['ok' => false, 'err' => 'node names are lowercase letters, digits and dashes']);
            // A crew key links only a node of its own
            // the VPN control server user (never a tagged one), and never takes a node another card holds. The
            // admin may move a node; the card that held it then lets go of its name AND its node id,
            // or that card's next report would pull the name back.
            $hs = $node !== '' ? sec_trust_node(sec_cfg(), $node) : null;
            if ($CREW && $node !== '' && (!$hs || $hs['user'] !== $HS)) $j(['ok' => false, 'err' => 'not one of your VPN nodes']);
            try {
                if ($node !== '') {
                    $hasId = sec_dev_has_node_id($db);
                    $nid = $hs ? (int)$hs['id'] : 0;
                    $held = $hasId ? '(vpn_node = ? OR vpn_node_id = ?) AND id <> ?' : 'vpn_node = ? AND id <> ?';
                    $args = $hasId ? [$node, $nid, $id] : [$node, $id];
                    if ($CREW) {
                        $st = $db->prepare("SELECT id FROM sec_fleet_devices WHERE $held LIMIT 1"); $st->execute($args);
                        if ($st->fetchColumn()) $j(['ok' => false, 'err' => 'another device already holds that node; ask the admin']);
                    }
                    $db->prepare('UPDATE sec_fleet_devices SET vpn_node = NULL' . ($hasId ? ', vpn_node_id = NULL' : '') . " WHERE $held")->execute($args);
                    sec_dev_link_node($db, $id, $node, $nid);
                } else {
                    sec_dev_link_node($db, $id, '', 0);
                }
            } catch (\Throwable $e) { $j(['ok' => false, 'err' => 'database schema is out of date (reload hub/schema/schema.sql)']); }
            sec_dev_audit($db, $id, 'vpn_node', $node !== '' ? $node : 'unlinked');
            $j(['ok' => true]);
        }
        if ($act === 'notes') {
            $db->prepare('UPDATE sec_fleet_devices SET notes = ? WHERE id = ?')->execute([mb_substr(trim((string)($_POST['notes'] ?? '')), 0, 500) ?: null, $id]);
            $j(['ok' => true]);
        }
        if ($act === 'status') {
            $s = (string)($_POST['status'] ?? '');
            if (!in_array($s, ['active','paused','revoked'], true)) $j(['ok' => false, 'err' => 'bad status']);
            $db->prepare('UPDATE sec_fleet_devices SET status = ? WHERE id = ?')->execute([$s, $id]);
            sec_dev_audit($db, $id, 'status', $s);
            $j(['ok' => true]);
        }
        if ($act === 'key') $j(['ok' => true, 'key' => sec_dev_key_rotate($db, $id)]);
        if ($act === 'push_key') {
            // 066: queue a dashboard/crew key for the exe agent on this machine; delivered on its next check-in
            if (!sec_dev_pushkey_set($db, $cfg, $id, (string)($_POST['value'] ?? ''))) $j(['ok' => false, 'err' => 'bad key (empty or over 200 chars), or database schema is out of date (reload hub/schema/schema.sql)']);
            $j(['ok' => true]);
        }
        if ($act === 'purge') {
            $db->prepare('DELETE FROM sec_device_events WHERE device_id = ?')->execute([$id]);
            $db->prepare('DELETE FROM sec_device_apps WHERE device_id = ?')->execute([$id]);
            $db->prepare('UPDATE sec_fleet_devices SET events_total = 0, apps_count = 0, loc_lat = NULL, loc_lon = NULL, loc_acc = NULL, loc_at = NULL WHERE id = ?')->execute([$id]);
            sec_dev_audit($db, $id, 'purged');
            $j(['ok' => true]);
        }
        if ($act === 'forget') {
            $db->prepare('DELETE FROM sec_device_events WHERE device_id = ?')->execute([$id]);
            $db->prepare('DELETE FROM sec_device_apps WHERE device_id = ?')->execute([$id]);
            $db->prepare('DELETE FROM sec_device_rules WHERE device_id = ?')->execute([$id]);
            $db->prepare('DELETE FROM sec_fleet_devices WHERE id = ?')->execute([$id]);
            $j(['ok' => true]);
        }
        $j(['ok' => false, 'err' => 'bad action']);
    } catch (\Throwable $e) {
        $j(['ok' => false, 'err' => isset($_GET['debug']) ? $e->getMessage() : 'db']);
    }
}

/* ---- data ------------------------------------------------------------- */
/** 065: the VPN control server user → crew member's name, so the admin sees whose device a card is. Household = no label. */
function sd_owners(?PDO $db): array {
    static $m = null;
    if ($m !== null) return $m;
    $m = [];
    foreach (sd_q($db, 'SELECT hs_user, name FROM sec_crew WHERE status = "active" ORDER BY id') as $r) $m[(int)$r['hs_user']] ??= (string)$r['name'];
    return $m;
}
function sd_fleet(?PDO $db, ?int $hs = null): array {
    $out = [];
    $rows = $hs === null ? sd_q($db, 'SELECT * FROM sec_fleet_devices ORDER BY last_seen DESC, id')
                         : sd_q($db, 'SELECT * FROM sec_fleet_devices WHERE hs_user = ? ORDER BY last_seen DESC, id', [$hs]);   // 065: a crew key's own
    foreach ($rows as $d) {
        $p = sec_dev_public($d);
        $p['today'] = $db ? sec_dev_stats($db, (int)$d['id'], 1) : [];
        $p['owner'] = sd_owners($db)[(int)($d['hs_user'] ?? 0)] ?? null;
        $out[] = $p;
    }
    return $out;
}

function sd_device(?PDO $db, int $id, int $days, ?int $hs = null): ?array {
    if (!$db) return null;
    $d = sec_dev_get($db, $id);
    if (!$d) return null;
    if ($hs !== null && (int)($d['hs_user'] ?? 0) !== $hs) return null;   // 065: not this crew key's device
    $dev = sec_dev_public($d);
    $stats = sec_dev_stats($db, $id, $days);
    $topDomains = sd_q($db,
        'SELECT domain, SUM(CASE WHEN kind = "dns" THEN n ELSE 0 END) AS lookups, SUM(CASE WHEN kind = "block" THEN n ELSE 0 END) AS blocked,
                COUNT(DISTINCT app) AS apps, GROUP_CONCAT(DISTINCT app ORDER BY app SEPARATOR ",") AS app_list,
                SUBSTRING_INDEX(GROUP_CONCAT(dst ORDER BY ts DESC SEPARATOR ","), ",", 1) AS dst, UNIX_TIMESTAMP(MAX(ts)) AS last
           FROM sec_device_events WHERE device_id = ? AND ts >= (NOW() - INTERVAL ? DAY) AND kind IN ("dns","block") AND domain IS NOT NULL
          GROUP BY domain ORDER BY SUM(n) DESC LIMIT 120', [$id, $days]);
    $topApps = sd_q($db,
        'SELECT e.app, a.label, a.installer, a.sys, SUM(CASE WHEN e.kind = "dns" THEN e.n ELSE 0 END) AS lookups, SUM(CASE WHEN e.kind = "block" THEN e.n ELSE 0 END) AS blocked,
                COUNT(DISTINCT e.domain) AS domains, UNIX_TIMESTAMP(MAX(e.ts)) AS last
           FROM sec_device_events e LEFT JOIN sec_device_apps a ON a.device_id = e.device_id AND a.pkg = e.app
          WHERE e.device_id = ? AND e.ts >= (NOW() - INTERVAL ? DAY) AND e.kind IN ("dns","block") AND e.app IS NOT NULL
          GROUP BY e.app ORDER BY SUM(e.n) DESC LIMIT 80', [$id, $days]);
    $blocked = sd_q($db,
        'SELECT UNIX_TIMESTAMP(COALESCE(cts, ts)) AS t, app, domain, dst, action, n, why FROM sec_device_events
          WHERE device_id = ? AND ts >= (NOW() - INTERVAL ? DAY) AND kind = "block" ORDER BY ts DESC LIMIT 150', [$id, $days]);
    $events = sd_q($db,
        'SELECT UNIX_TIMESTAMP(COALESCE(cts, ts)) AS t, kind, app, domain, dst, action, why, detail FROM sec_device_events
          WHERE device_id = ? AND ts >= (NOW() - INTERVAL ? DAY) AND kind NOT IN ("dns","block") ORDER BY ts DESC LIMIT 100', [$id, $days]);
    $apps = sd_q($db,
        'SELECT pkg, label, ver, installer, sys, UNIX_TIMESTAMP(first_install) AS first_install, UNIX_TIMESTAMP(last_update) AS last_update,
                lookups, blocked, UNIX_TIMESTAMP(seen) AS seen, UNIX_TIMESTAMP(removed) AS removed
           FROM sec_device_apps WHERE device_id = ? ORDER BY removed IS NOT NULL, sys, lookups DESC, label', [$id]);
    foreach ($apps as &$a) {
        $a['sys'] = (int)$a['sys']; $a['lookups'] = (int)$a['lookups']; $a['blocked'] = (int)$a['blocked'];
        $a['source'] = sec_dev_installer_label($a['installer'], (bool)$a['sys']);
    }
    unset($a);
    foreach ($topApps as &$t) { $t['source'] = sec_dev_installer_label($t['installer'] ?? null, !empty($t['sys'])); }
    unset($t);
    $series = sd_q($db,
        'SELECT UNIX_TIMESTAMP(DATE_FORMAT(ts, "%Y-%m-%d %H:00:00")) AS h, SUM(CASE WHEN kind = "dns" THEN n ELSE 0 END) AS lookups, SUM(CASE WHEN kind = "block" THEN n ELSE 0 END) AS blocked
           FROM sec_device_events WHERE device_id = ? AND ts >= (NOW() - INTERVAL ? DAY) AND kind IN ("dns","block") GROUP BY h ORDER BY h', [$id, min($days, 7)]);
    return [
        'device' => $dev, 'days' => $days, 'stats' => $stats,
        'top_domains' => $topDomains, 'top_apps' => $topApps, 'blocked' => $blocked, 'events' => $events,
        'apps' => $apps, 'rules' => sec_dev_rules($db, $id), 'series' => $series,
        'rf' => sec_dev_rf_list($db, $id), 'rf_stats' => sec_dev_rf_stats($db, $id),
        'ai' => sec_dev_ai($db, $id),
    ];
}

/** Every node Sentinel knows: this hub, the sites and honeypots reporting to it, and the phones. */
function sd_network(?PDO $db, ?int $hs = null): array {
    $off = sec_dev_db_off();
    $nodes = [];
    if ($hs !== null) {
        // 065: a crew key's network is its own devices around this hub — no site stats, no sites, no honeypots
        $host = preg_replace('/[^a-z0-9.\-:]/i', '', (string)($_SERVER['HTTP_HOST'] ?? 'sentinel.example.com'));
        $nodes[] = ['kind' => 'hub', 'id' => 0, 'name' => $host, 'status' => 'active', 'last' => time(), 'stats' => []];
        foreach (sd_fleet($db, $hs) as $d) {
            $t = $d['today'] ?? [];
            $nodes[] = ['kind' => 'phone', 'id' => $d['id'], 'name' => $d['name'], 'model' => $d['model'], 'status' => $d['status'], 'last' => $d['last_seen_ts'] ?? 0,
                        'guard_on' => $d['guard_on'], 'battery' => $d['battery'], 'app_ver' => $d['app_ver'], 'owner' => $d['owner'] ?? null,
                        'stats' => ['lookups' => (int)($t['lookups'] ?? 0), 'blocked' => (int)($t['blocked'] ?? 0), 'feed_hits' => (int)($t['feed_hits'] ?? 0), 'apps' => (int)($t['apps'] ?? 0)]];
        }
        return $nodes;
    }
    // this hub: its own last-24h traffic (sec_events is the site's own log)
    // "hostile" is
    // sec_hostile_min() (config hostile_min_score), bound as an int.
    // Gate sites: requests the gate tagged for a gate site (e.g.
    // shop.example.com) are counted on that site's node below, so the hub
    // node takes only site_id IS NULL: each request shows on one node. On a
    // database without the site_id column sd_q returns [] and the old query
    // runs.
    $hubSql = 'SELECT COUNT(*) AS hits, COUNT(DISTINCT ip_str) AS ips, SUM(score >= ?) AS hostile,
                      SUM(FIND_IN_SET("blocked", COALESCE(flags,"")) > 0) AS refused, UNIX_TIMESTAMP(MAX(ts)) AS last
                 FROM sec_events WHERE ts >= (NOW() - INTERVAL 1 DAY)';
    $hub = sd_q($db, $hubSql . ' AND site_id IS NULL', [sec_hostile_min()])[0]
        ?? sd_q($db, $hubSql, [sec_hostile_min()])[0] ?? [];
    $host = preg_replace('/[^a-z0-9.\-:]/i', '', (string)($_SERVER['HTTP_HOST'] ?? 'sentinel.example.com'));
    $nodes[] = ['kind' => 'hub', 'id' => 0, 'name' => $host, 'status' => 'active', 'last' => (int)($hub['last'] ?? 0) ?: time(),
                'stats' => ['hits' => (int)($hub['hits'] ?? 0), 'ips' => (int)($hub['ips'] ?? 0), 'hostile' => (int)($hub['hostile'] ?? 0), 'refused' => (int)($hub['refused'] ?? 0)]];
    // remote sites + honeypots (hub tables)
    $hubFile = __DIR__ . '/../../includes/sec/hub.php';
    if (is_file($hubFile)) {
        require_once $hubFile;
        foreach (sd_q($db, 'SELECT * FROM sec_sites WHERE id <> 1 ORDER BY name') as $s) {
            // Gate sites: a gate site's traffic is in sec_events and it has no
            // agent check-in, so its last request stands in for last_seen.
            $gate = !empty($s['gate']);
            $st = (function_exists('sec_hub_site_stats') && $db) ? (function () use ($db, $s, $gate) { try { return sec_hub_site_stats($db, (int)$s['id'], 1, 0, $gate); } catch (\Throwable $e) { return []; } })() : [];
            $seen = $gate ? ($st['last_event'] ?? null) : $s['last_seen'];
            $nodes[] = ['kind' => ($s['kind'] ?? 'site') === 'honeypot' ? 'honeypot' : 'site', 'id' => (int)$s['id'], 'name' => $s['name'], 'slug' => $s['slug'],
                        'hosts' => $s['hosts'], 'status' => $s['status'], 'last' => $seen ? strtotime((string)$seen . ' UTC') - $off : 0,
                        'stats' => ['hits' => (int)($st['hits'] ?? 0), 'ips' => (int)($st['ips'] ?? 0), 'hostile' => (int)($st['hostile'] ?? 0), 'refused' => (int)($st['refused'] ?? 0)]];
        }
    }
    // phones
    foreach (sd_fleet($db) as $d) {
        $t = $d['today'] ?? [];
        $nodes[] = ['kind' => 'phone', 'id' => $d['id'], 'name' => $d['name'], 'model' => $d['model'], 'status' => $d['status'], 'last' => $d['last_seen_ts'] ?? 0,
                    'guard_on' => $d['guard_on'], 'battery' => $d['battery'], 'app_ver' => $d['app_ver'], 'owner' => $d['owner'] ?? null,
                    'stats' => ['lookups' => (int)($t['lookups'] ?? 0), 'blocked' => (int)($t['blocked'] ?? 0), 'feed_hits' => (int)($t['feed_hits'] ?? 0), 'apps' => (int)($t['apps'] ?? 0)]];
    }
    return $nodes;
}

if (($_GET['fmt'] ?? '') === 'json') {
    header('Content-Type: application/json');
    try {
        $view = (string)($_GET['view'] ?? 'fleet');
        if (!sec_dev_migrated($db)) { echo json_encode(['migrated' => false, 'devices' => []]); exit; }
        if ($view === 'network') {
            echo json_encode(['migrated' => true, 'nodes' => sd_network($db, $HS)], JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES);
        } elseif ($view === 'device') {
            $d = sd_device($db, (int)($_GET['id'] ?? 0), $DAYS, $HS);
            echo json_encode($d ?? ['error' => 'no such device'], JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES);
        } else {
            $rel = sec_dev_release(); if ($rel) unset($rel['path']);
            echo json_encode(['migrated' => true, 'devices' => sd_fleet($db, $HS), 'rules' => $db ? sec_dev_rules($db, 0) : null, 'release' => $rel], JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES);
        }
    } catch (\Throwable $e) { echo json_encode(['error' => isset($_GET['debug']) ? $e->getMessage() : 'error']); }
    exit;
}

$BOOT = ['mode' => (string)($cfg['mode'] ?? 'observe'), 'migrated' => sec_dev_migrated($db), 'key' => $given,
         'crew' => $CREW ? (string)$CREW['name'] : null,   // 065: a crew key sees its own devices; the page hides the admin-only bits
         'mine' => max(0, (int)($_GET['mine'] ?? 0)),      // a phone opening its own node page: that device by default, the network on request
         'policy_items' => sec_dev_policy_items(),
         'enforce_after_h' => sec_dev_enforce_after_h(),
         'enrol_url' => 'https://' . $SD_HOST . '/admin/security/hub/device.php'];
define('SD_PAGE', 1);
require __DIR__ . '/devices.html.php';

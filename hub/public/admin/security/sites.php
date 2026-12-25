<?php
/**
 * PW Sentinel — Sites (the hub / fleet page).
 *
 * Enrol other servers, hand each one a key (shown ONCE), watch what their
 * agents report, and apply blocks that are fleet-wide or scoped to one site.
 * Everything a remote agent sends lives in sec_site_events; nothing here
 * writes sec_events, so the hub's own dashboards are untouched.
 *
 * Gate sites: other domains served from THIS web root (e.g. shop.example.com
 * through a front-door proxy, store.example.net as a vhost on the same root)
 * have no agent: the gate (seclog.php) tags each of their requests with the
 * site's id in sec_events. A gate site (sec_sites.gate = 1) is read from
 * sec_events here, takes no key / install / connector, and its enforce
 * switch decides whether blocks scoped to it refuse (on) or only flag
 * site_would_block (off). Fleet-wide rules apply either way.
 *
 * Same gate as the dashboard: dash_token, fails closed, wrong key = plain 404.
 * Under /admin/security/ (the auto-prepend skip_prefix): never logged, never
 * enforced against.
 *
 * Open:  /admin/security/sites.php?key=YOURTOKEN
 * Data:  ?key=..&fmt=json&view=fleet
 *        ?key=..&fmt=json&view=site&id=N&days=1|3|7|14|30&thr=20
 * Act:   POST key=..&fmt=action&action=
 *          add        name, slug, hosts, inherit_fleet, store_qs      → new site + its key (once)
 *          key        id                                              → rotate key (old one dies now; returned once)
 *          enrol      id                                              → new one-command install (token valid 24 h; consuming it mints a new key)
 *          status     id, status=active|paused|revoked
 *          enforce    id, on=0|1
 *          settings   id, inherit_fleet, store_qs, hosts, name, notes
 *          block      ip, site_id, scope=site|all, mode=block|tarpit, why   (ttl = ai_block_ttl_days, 0 = permanent)
 *          unblock    ip
 *          fleet_enrol   hours=0|24|168|720                           → fleet self-enrol secret (shown once) + its one-liner
 *          fleet_revoke                                               → kill the fleet secret
 *  GET ?fmt=connector&id=N  → download sentinel-connect-<slug>.php (one-file PHP connector; mints a NEW key for the site)
 */

if (!function_exists('sec_cfg')) { require_once __DIR__ . '/../../includes/sec/lib.php'; }
require_once __DIR__ . '/../../includes/sec/hub.php';
$cfg = sec_cfg();

/* ---- gate ---------------------------------------------------------------- */
// 065: the dashboard token passes; a crew key (pwc_…) is sent to the Devices page; anyone else 404s.
if (!function_exists('sec_dash_gate')) { require_once __DIR__ . '/../../includes/sec/devices.php'; }
$ACTOR = sec_dash_gate($cfg);
$given = (string)($_REQUEST['key'] ?? '');
$DEBUG = isset($_GET['debug']);
header('X-Robots-Tag: noindex, nofollow');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store');

$db = sec_db();

/** Hub tables present? — cached per request. */
function sh_migrated(?PDO $db): bool {
    static $ok = null;
    if ($ok !== null) return $ok;
    $ok = false;
    try { $ok = $db && (bool)$db->query("SHOW TABLES LIKE 'sec_sites'")->fetch(); } catch (\Throwable $e) {}
    return $ok;
}
function sh_site(PDO $db, int $id): ?array {
    $st = $db->prepare('SELECT * FROM sec_sites WHERE id = ?'); $st->execute([$id]);
    $r = $st->fetch(); return $r ?: null;
}
function sh_public(array $s): array {
    unset($s['key_hash'], $s['enrol_hash']);
    $s['install_pending'] = !empty($s['enrol_expires']) && empty($s['enrol_used']) && strtotime((string)$s['enrol_expires']) > time();
    foreach (['id','enforce','inherit_fleet','store_qs','events_total','gate'] as $k) if (isset($s[$k])) $s[$k] = (int)$s[$k];
    return $s;
}
function sh_slug(string $s): string { return sec_hub_slug($s); }
/** Gate sites: after a gate site's enforce / status /
 *  hosts change, rebuild the gate's 60 s site cache now so the switch takes
 *  effect on the next request, not a minute later. */
function sh_gate_refresh(?array $site): void {
    if (empty($site['gate']) || !function_exists('sec_gate_sites')) return;
    try { sec_gate_sites(true); } catch (\Throwable $e) {}
}
/** Seconds the DB clock (NOW()) is ahead of UTC — sec_site_events.ts is NOW(3). Same trick as Views. */
function sh_db_off(?PDO $db): int {
    static $off = null;
    if ($off !== null) return $off;
    $off = 0;
    try { $r = $db ? $db->query('SELECT TIMESTAMPDIFF(SECOND, UTC_TIMESTAMP(), NOW()) AS o')->fetch() : null; $off = (int)round(((int)($r['o'] ?? 0)) / 60) * 60; } catch (\Throwable $e) {}
    return $off;
}
/** The hub URL agents should talk to (origin of this very page). */
function sh_hub_url(): string {
    $host = (string)($_SERVER['HTTP_HOST'] ?? 'sentinel.example.com');
    return 'https://' . preg_replace('/[^a-z0-9.\-:]/i', '', $host) . '/admin/security/hub/';
}

$DAYS = (int)($_REQUEST['days'] ?? 7);
if (!in_array($DAYS, [1, 3, 7, 14, 30], true)) $DAYS = 7;
// the default line is
// sec_hostile_min() (config hostile_min_score), not a literal.
$THR  = max(5, min(100, (int)($_REQUEST['thr'] ?? sec_hostile_min())));

/* ---- actions --------------------------------------------------------------- */
if (($_POST['fmt'] ?? '') === 'action') {
    header('Content-Type: application/json');
    $j = static function (array $o): void { echo json_encode($o, JSON_INVALID_UTF8_SUBSTITUTE); exit; };
    if (!$db) $j(['ok' => false, 'err' => 'no database connection']);
    if (!sh_migrated($db)) $j(['ok' => false, 'err' => 'database schema is out of date (reload hub/schema/schema.sql)']);
    $act = (string)($_POST['action'] ?? '');
    $id  = (int)($_POST['id'] ?? 0);
    $ttl = max(0, (int)($cfg['ai_block_ttl_days'] ?? 3));
    try {
        if ($act === 'add') {
            $name = mb_substr(trim((string)($_POST['name'] ?? '')), 0, 120);
            $slug = sh_slug((string)($_POST['slug'] ?? $name));
            if ($name === '' || $slug === '') $j(['ok' => false, 'err' => 'name and slug are required']);
            $kind = ($_POST['kind'] ?? 'site') === 'honeypot' ? 'honeypot' : 'site';
            try {
                $db->prepare('INSERT INTO sec_sites (slug, name, hosts, kind, inherit_fleet, store_qs, notes) VALUES (?,?,?,?,?,?,?)')
                   ->execute([$slug, $name, mb_substr(trim((string)($_POST['hosts'] ?? '')), 0, 255) ?: null, $kind,
                              (int)!empty($_POST['inherit_fleet']), (int)!empty($_POST['store_qs']),
                              mb_substr(trim((string)($_POST['notes'] ?? '')), 0, 500) ?: null]);
            } catch (\PDOException $e) {
                if (($e->getCode() ?? '') !== '42S22') throw $e;     // no kind column yet (pre-048): plain site
                $db->prepare('INSERT INTO sec_sites (slug, name, hosts, inherit_fleet, store_qs, notes) VALUES (?,?,?,?,?,?)')
                   ->execute([$slug, $name, mb_substr(trim((string)($_POST['hosts'] ?? '')), 0, 255) ?: null,
                              (int)!empty($_POST['inherit_fleet']), (int)!empty($_POST['store_qs']),
                              mb_substr(trim((string)($_POST['notes'] ?? '')), 0, 500) ?: null]);
            }
            $id = (int)$db->lastInsertId();
            $k  = sec_hub_key_new($id);
            $db->prepare('UPDATE sec_sites SET key_prefix = ?, key_hash = ?, key_created = NOW() WHERE id = ?')->execute([$k['prefix'], $k['hash'], $id]);
            sec_hub_audit($db, $id, 'dashboard', 'created', "$slug ($name)");
            // The install command carries a single-use token; when the box runs it the
            // key above is REPLACED by a fresh one minted inside that response. Both
            // are shown so a by-hand install still works, but the command is the way.
            $tok = sec_hub_enrol_new($db, $id);
            $j(['ok' => true, 'id' => $id, 'key' => $k['key'], 'site' => sh_public(sh_site($db, $id)), 'hub_url' => sh_hub_url(), 'pubkey' => sec_hub_pubkey_hex(),
                'install' => sec_hub_install_cmd(sh_hub_url(), $tok), 'install_expires_h' => 24]);
        }
        $site = $id > 0 ? sh_site($db, $id) : null;
        if (in_array($act, ['key','status','enforce','settings','enrol'], true)) {
            if (!$site || $id === 1) $j(['ok' => false, 'err' => 'no such site']);
        }
        // Gate sites: fed by this server's own gate, so a
        // key or an install command would only invite a second copy of its traffic.
        if (in_array($act, ['key','enrol'], true) && !empty($site['gate'])) {
            $j(['ok' => false, 'err' => "gate site: fed by this server's gate, takes no agent key"]);
        }
        if ($act === 'key') {
            $k = sec_hub_key_new($id);
            $db->prepare('UPDATE sec_sites SET key_prefix = ?, key_hash = ?, key_created = NOW(), status = IF(status = "revoked", "active", status) WHERE id = ?')
               ->execute([$k['prefix'], $k['hash'], $id]);
            sec_hub_audit($db, $id, 'dashboard', 'key_rotated', $k['prefix']);
            $j(['ok' => true, 'key' => $k['key'], 'site' => sh_public(sh_site($db, $id)), 'hub_url' => sh_hub_url(), 'pubkey' => sec_hub_pubkey_hex()]);
        }
        if ($act === 'fleet_enrol') {
            $hours = (int)($_POST['hours'] ?? 168);
            if (!in_array($hours, [0, 24, 168, 720], true)) $hours = 168;
            $sec = sec_hub_fleet_enrol_new($db, $hours);
            $j(['ok' => true, 'secret' => $sec, 'cmd' => sec_hub_self_enrol_cmd(sh_hub_url(), $sec),
                'cmd_connector' => 'curl -fsSL -H "X-Sentinel-Enrol: ' . $sec . '" "' . rtrim(sh_hub_url(), '/') . '/install.php?name=SITE-NAME&fmt=connector" -o sentinel-connect.php',
                'fleet_enrol' => sec_hub_fleet_enrol_info()]);
        }
        if ($act === 'fleet_revoke') {
            sec_hub_fleet_enrol_revoke($db);
            $j(['ok' => true, 'fleet_enrol' => sec_hub_fleet_enrol_info()]);
        }
        if ($act === 'enrol') {
            // New install command. Consuming it mints a new key, so a running agent
            // on that site stops reporting until it is reinstalled with this command.
            $tok = sec_hub_enrol_new($db, $id);
            $j(['ok' => true, 'install' => sec_hub_install_cmd(sh_hub_url(), $tok), 'install_expires_h' => 24, 'site' => sh_public(sh_site($db, $id))]);
        }
        if ($act === 'status') {
            $s = (string)($_POST['status'] ?? '');
            if (!in_array($s, ['active','paused','revoked'], true)) $j(['ok' => false, 'err' => 'bad status']);
            if ($s === 'revoked') {
                $db->prepare('UPDATE sec_sites SET status = "revoked", key_hash = NULL, enforce = 0 WHERE id = ?')->execute([$id]);
            } else {
                $db->prepare('UPDATE sec_sites SET status = ? WHERE id = ?')->execute([$s, $id]);
            }
            sec_hub_audit($db, $id, 'dashboard', 'status_' . $s);
            sh_gate_refresh($site);
            $j(['ok' => true, 'site' => sh_public(sh_site($db, $id))]);
        }
        if ($act === 'enforce') {
            $on = (int)!empty($_POST['on']);
            $db->prepare('UPDATE sec_sites SET enforce = ? WHERE id = ?')->execute([$on, $id]);
            sec_hub_audit($db, $id, 'dashboard', $on ? 'enforce_on' : 'enforce_off');
            sh_gate_refresh($site);
            $j(['ok' => true, 'site' => sh_public(sh_site($db, $id))]);
        }
        if ($act === 'settings') {
            $db->prepare('UPDATE sec_sites SET name = ?, hosts = ?, inherit_fleet = ?, store_qs = ?, notes = ? WHERE id = ?')
               ->execute([mb_substr(trim((string)($_POST['name'] ?? $site['name'])), 0, 120) ?: $site['name'],
                          mb_substr(trim((string)($_POST['hosts'] ?? '')), 0, 255) ?: null,
                          (int)!empty($_POST['inherit_fleet']), (int)!empty($_POST['store_qs']),
                          mb_substr(trim((string)($_POST['notes'] ?? '')), 0, 500) ?: null, $id]);
            if (isset($_POST['kind'])) {
                try { $db->prepare('UPDATE sec_sites SET kind = ? WHERE id = ?')->execute([$_POST['kind'] === 'honeypot' ? 'honeypot' : 'site', $id]); } catch (\Throwable $e) {}
            }
            sec_hub_audit($db, $id, 'dashboard', 'settings');
            sh_gate_refresh($site);
            $j(['ok' => true, 'site' => sh_public(sh_site($db, $id))]);
        }
        if ($act === 'block') {
            $ip    = trim((string)($_POST['ip'] ?? ''));
            $sid   = max(1, (int)($_POST['site_id'] ?? 1));
            $scope = ($_POST['scope'] ?? 'site') === 'all' ? 'all' : 'site';
            $mode  = ($_POST['mode'] ?? 'block') === 'tarpit' ? 'tarpit' : 'block';
            $why   = mb_substr(preg_replace('/[\x00-\x1F\x7F]/u', ' ', (string)($_POST['why'] ?? '')), 0, 150);
            if (!filter_var($ip, FILTER_VALIDATE_IP)) $j(['ok' => false, 'err' => 'bad ip']);
            if (sec_is_trusted($ip)) $j(['ok' => false, 'err' => 'trusted ip']);
            $s = sh_site($db, $sid);
            if (!$s) $j(['ok' => false, 'err' => 'no such site']);
            $why = 'Sites: ' . ($why !== '' ? $why : "hostile on {$s['slug']}");
            $permanent = !empty($_POST['permanent']);
            if (!sec_hub_block_ip($db, $ip, $why, $permanent ? 0 : $ttl, $mode, $sid, $scope)) $j(['ok' => false, 'err' => 'db']);
            $j(['ok' => true, 'ttl_days' => $permanent ? 0 : $ttl]);
        }
        if ($act === 'unblock') {
            $ip = trim((string)($_POST['ip'] ?? ''));
            if (!filter_var($ip, FILTER_VALIDATE_IP)) $j(['ok' => false, 'err' => 'bad ip']);
            sec_unblock_ip($db, $ip);
            $j(['ok' => true]);
        }
        $j(['ok' => false, 'err' => 'bad action']);
    } catch (\Throwable $e) {
        $j(['ok' => false, 'err' => $DEBUG ? $e->getMessage() : 'db']);
    }
}

/* ---- JSON views ------------------------------------------------------------ */
function view_fleet(PDO $db, int $days, int $thr): array {
    $sites = [];
    foreach ($db->query('SELECT * FROM sec_sites ORDER BY id') as $s) {
        $s = sh_public($s);
        if ($s['id'] !== 1) {
            // Gate sites: a gate site's rows are in sec_events. Guarded so a
            // half-loaded schema (gate set, sec_events.site_id missing) cannot blank the page.
            try { $s['stats'] = sec_hub_site_stats($db, $s['id'], $days, $thr, !empty($s['gate'])); }
            catch (\Throwable $e) { $s['stats'] = sec_hub_site_stats($db, $s['id'], $days, $thr); }
            try { $s['policy_live_rev'] = sec_hub_policy($db, $s + ['key_hash' => ''])['rev']; } catch (\Throwable $e) { $s['policy_live_rev'] = null; }
            $s['policy_count'] = count(sec_hub_policy_rows($db, $s));
        }
        $sites[] = $s;
    }
    $bl = $db->query('SELECT COUNT(*) AS n, SUM(scope = "all") AS fleet, SUM(scope = "site") AS scoped
                        FROM sec_blocklist WHERE expires IS NULL OR expires > NOW(3)')->fetch() ?: [];
    $audit = $db->query('SELECT a.ts, a.site_id, s.slug, a.actor, a.action, a.detail FROM sec_site_audit a
                           LEFT JOIN sec_sites s ON s.id = a.site_id ORDER BY a.id DESC LIMIT 40')->fetchAll();
    // Devices (phones running the Sentinel app) so the fleet page shows the whole
    // network — sites AND devices — with a type column. Presence + status only;
    // the full per-device view stays on devices.php. Guarded: if the device
    // tables are not present (migration not run) this is simply an empty list.
    $devices = [];
    try {
        if ($db->query("SHOW TABLES LIKE 'sec_fleet_devices'")->fetch()) {
            foreach ($db->query('SELECT *, UNIX_TIMESTAMP(last_seen) AS last_seen_ts FROM sec_fleet_devices ORDER BY last_seen DESC, id') as $d) {
                $devices[] = ['id' => (int)$d['id'], 'name' => $d['name'] ?? null, 'model' => $d['model'] ?? null,
                              'status' => $d['status'] ?? 'active', 'guard_on' => (int)($d['guard_on'] ?? 0),
                              'platform' => $d['platform'] ?? null,
                              'last_seen_ts' => (int)($d['last_seen_ts'] ?? 0)];
            }
        }
    } catch (\Throwable $e) {}
    return ['sites' => $sites, 'devices' => $devices,
            'blocklist' => ['n' => (int)($bl['n'] ?? 0), 'fleet' => (int)($bl['fleet'] ?? 0), 'scoped' => (int)($bl['scoped'] ?? 0)], 'audit' => $audit,
            'fleet_enrol' => sec_hub_fleet_enrol_info()];
}
function view_site(PDO $db, int $id, int $days, int $thr): array {
    $site = sh_site($db, $id);
    if (!$site || $id === 1) throw new RuntimeException('no such site');
    // Gate sites: read sec_events for a site the gate feeds.
    $gate = !empty($site['gate']);
    $tbl  = sec_hub_site_table($gate);
    $hostile = sec_hub_site_hostile($db, $id, $days, $thr, 80, $gate);
    // flag mix
    $flags = [];
    $st = $db->prepare('SELECT flags FROM ' . $tbl . ' WHERE site_id = ? AND ts >= (NOW() - INTERVAL ? DAY) AND flags IS NOT NULL');
    $st->execute([$id, $days]);
    foreach ($st->fetchAll() as $r) foreach (explode(',', (string)$r['flags']) as $f) if ($f !== '') $flags[$f] = ($flags[$f] ?? 0) + 1;
    arsort($flags);
    // hourly for the window (UTC buckets; the page labels them local)
    $st = $db->prepare('SELECT DATE_FORMAT(ts, "%Y-%m-%d %H:00") AS h, COUNT(*) AS n, SUM(score >= ?) AS bad
                          FROM ' . $tbl . ' WHERE site_id = ? AND ts >= (NOW() - INTERVAL ? DAY)
                         GROUP BY h ORDER BY h');
    $st->execute([$thr, $id, $days]);
    $hours = $st->fetchAll();
    // recent tail
    // sec_events has no client clock (cts); the gate's ts is the request time.
    $st = $db->prepare('SELECT ts, ' . ($gate ? 'ts AS cts' : 'cts') . ', ip_str, country, method, host, uri, qs, status, dur_ms, score, flags
                          FROM ' . $tbl . ' WHERE site_id = ? ORDER BY id DESC LIMIT 60');
    $st->execute([$id]);
    $tail = $st->fetchAll();
    $policy = sec_hub_policy($db, $site);
    $st = $db->prepare('SELECT ts, actor, action, detail FROM sec_site_audit WHERE site_id = ? ORDER BY id DESC LIMIT 30');
    $st->execute([$id]);
    return ['site' => sh_public($site), 'stats' => sec_hub_site_stats($db, $id, $days, $thr, $gate), 'hostile' => $hostile,
            'flags' => $flags, 'hours' => $hours, 'tail' => $tail,
            'policy' => ['rev' => $policy['rev'], 'enforce' => $policy['enforce'], 'count' => count($policy['block']), 'block' => array_slice($policy['block'], 0, 200)],
            'audit' => $st->fetchAll(), 'hub_url' => sh_hub_url(), 'pubkey' => sec_hub_pubkey_hex()];
}

/* ---- connector download: one PHP file with a FRESH key for the site --------- */
if (($_GET['fmt'] ?? '') === 'connector') {
    $id = (int)($_GET['id'] ?? 0);
    $site = ($db && sh_migrated($db) && $id > 1) ? sh_site($db, $id) : null;
    if (!$site || $site['status'] === 'revoked') { http_response_code(404); header('Content-Type: text/plain'); echo "Not found\n"; exit; }
    // Gate sites: a gate site takes no connector (it would mint a key).
    if (!empty($site['gate'])) { http_response_code(404); header('Content-Type: text/plain'); echo "Not found\n"; exit; }
    $k = sec_hub_key_new($id);
    $db->prepare('UPDATE sec_sites SET key_prefix = ?, key_hash = ?, key_created = NOW(), status = IF(status = "paused", "active", status) WHERE id = ?')->execute([$k['prefix'], $k['hash'], $id]);
    sec_hub_audit($db, $id, 'dashboard', 'connector', $k['prefix'] . ' downloaded');
    $site = sh_site($db, $id);
    $body = sec_hub_connector($site, $k['key'], sec_hub_pubkey_hex(), rtrim(sh_hub_url(), '/'));
    if ($body === '') { http_response_code(404); header('Content-Type: text/plain'); echo "Not found\n"; exit; }
    header('Content-Type: application/x-php; charset=utf-8');
    header('Content-Disposition: attachment; filename="sentinel-connect-' . preg_replace('/[^a-z0-9-]/', '', (string)$site['slug']) . '.php"');
    echo $body;
    exit;
}

if (($_GET['fmt'] ?? '') === 'json') {
    header('Content-Type: application/json');
    $view = (string)($_GET['view'] ?? 'fleet');
    try {
        if (!$db) throw new RuntimeException('no database connection');
        if (!sh_migrated($db)) throw new RuntimeException('database schema is out of date (reload hub/schema/schema.sql)');
        $d = $view === 'site' ? view_site($db, (int)($_GET['id'] ?? 0), $DAYS, $THR) : view_fleet($db, $DAYS, $THR);
        echo json_encode(['ok' => true, 'view' => $view, 'days' => $DAYS, 'thr' => $THR, 'ts' => gmdate('Y-m-d\TH:i:s\Z'), 'db_off' => sh_db_off($db)] + $d, JSON_INVALID_UTF8_SUBSTITUTE);
    } catch (\Throwable $e) {
        // message (table names, SQL fragments) stays in the log unless ?debug is on, as the other pages do.
        $plain = $e instanceof RuntimeException && !($e instanceof PDOException);
        echo json_encode(['ok' => false, 'err' => $DEBUG ? ($e->getMessage() . ' @' . basename($e->getFile()) . ':' . $e->getLine()) : ($plain ? $e->getMessage() : 'error')]);
    }
    exit;
}

/* ---- page ------------------------------------------------------------------- */
$BOOT = [
    'key'      => $given,
    'mode'     => $cfg['mode'] ?? 'observe',
    'ttl'      => max(0, (int)($cfg['ai_block_ttl_days'] ?? 3)),
    'enabled'  => sec_hub_enabled(),
    'migrated' => sh_migrated($db),
    'sodium'   => function_exists('sodium_crypto_sign_detached'),
    'pubkey'   => sec_hub_pubkey_hex(),
    'hub_url'  => sh_hub_url(),
    'tz'       => (string)($cfg['dash_tz'] ?? 'UTC'),
];
define('SH_PAGE', 1);
header('Content-Type: text/html; charset=utf-8');
require __DIR__ . '/sites.html.php';

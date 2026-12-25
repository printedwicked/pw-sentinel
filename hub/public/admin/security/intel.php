<?php
/**
 * PW Sentinel — Intel (threat feeds in and out).
 *
 * Inbound:  the public reputation lists (Spamhaus DROP, Tor exits, AbuseIPDB,
 *           custom URLs) — when each was pulled, how many entries, how many
 *           requests they tagged, and a refresh button per list.
 * Outbound: the published feed at /projects/blocklist/ — what it holds, who is
 *           fetching it, the signing key.
 * AbuseIPDB: reports sent, reports due, a "report now" button per block.
 *
 * Same gate as the dashboard: dash_token, fails closed, wrong key = plain 404.
 * Under /admin/security/ (skip_prefix): never logged, never enforced against.
 *
 * Open:  /admin/security/intel.php?key=TOKEN
 * Data:  ?key=..&fmt=json&days=7
 *        ?key=..&fmt=payloads[&pfp=<12 hex>|&pip=<ip>]   payload history, 30 d
 * Act:   POST key=..&fmt=action&action=refresh&feed=drop|tor|abuseipdb|all
 *                                 action=rebuild           (outbound feed cache)
 *                                 action=report&ip=203.0.113.4 (AbuseIPDB, one block)
 *                                 action=report_due        (everything pending, up to 100)
 *                                 action=payloads&value=on|off|config  (payload layers switch)
 */

if (!function_exists('sec_cfg')) { require_once __DIR__ . '/../../includes/sec/lib.php'; }
require_once __DIR__ . '/../../includes/sec/feeds.php';
$cfg = sec_cfg();

// 065: the dashboard token passes; a crew key (pwc_…) is sent to the Devices page; anyone else 404s.
if (!function_exists('sec_dash_gate')) { require_once __DIR__ . '/../../includes/sec/devices.php'; }
$ACTOR = sec_dash_gate($cfg);
$given = (string)($_REQUEST['key'] ?? '');
header('X-Robots-Tag: noindex, nofollow');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store');
$db = sec_db();

function si_migrated(?PDO $db): bool {
    static $ok = null;
    if ($ok !== null) return $ok;
    $ok = false;
    try { $ok = $db && (bool)$db->query("SHOW TABLES LIKE 'sec_feed_ip'")->fetch(); } catch (\Throwable $e) {}
    return $ok;
}
function si_q(?PDO $db, string $sql, array $a = []): array {
    if (!$db) return [];
    try { $st = $db->prepare($sql); $st->execute($a); return $st->fetchAll(); } catch (\Throwable $e) { return []; }
}

/* ---- actions ---------------------------------------------------------- */
if (($_POST['fmt'] ?? '') === 'action') {
    header('Content-Type: application/json');
    $act = (string)($_POST['action'] ?? '');
    $out = ['ok' => false];
    if (!$db) { echo json_encode(['ok' => false, 'err' => 'no-db']); exit; }
    try {
        if ($act === 'refresh') {
            $feed = (string)($_POST['feed'] ?? 'all');
            @set_time_limit(120);
            $res = sec_feeds_refresh($db, $feed === 'all' ? null : $feed, true);
            $out = ['ok' => true, 'result' => $res];
        } elseif ($act === 'rebuild') {
            $f = sec_feed_publish(true);
            $out = ['ok' => (bool)$f, 'count' => $f['count'] ?? 0];
        } elseif ($act === 'report') {
            $ip = trim((string)($_POST['ip'] ?? ''));
            $row = si_q($db, 'SELECT ip_str, reason, hits FROM sec_blocklist WHERE ip_str = ? LIMIT 1', [$ip])[0] ?? null;
            if (!$row) $out = ['ok' => false, 'err' => 'not on the blocklist'];
            else {
                $fl = si_q($db, 'SELECT GROUP_CONCAT(DISTINCT flags) f FROM sec_events WHERE ip_str = ? AND ts >= (NOW() - INTERVAL 7 DAY) AND flags IS NOT NULL', [$ip])[0]['f'] ?? '';
                $flags = implode(',', array_values(array_unique(array_filter(explode(',', (string)$fl)))));
                [$ok, $msg] = sec_abuse_report($db, $ip, (string)$row['reason'], $flags, (int)$row['hits']);
                $out = ['ok' => $ok, 'msg' => $msg];
            }
        } elseif ($act === 'report_due') {
            @set_time_limit(120);
            [$sent, $fail, $last] = sec_abuse_report_due($db, 100, 14);
            $out = ['ok' => true, 'sent' => $sent, 'failed' => $fail, 'msg' => $last];
        } elseif ($act === 'payloads') {
            // Payload layers: the no-deploy switch. 'on' / 'off' set
            // the pw_payloads_enabled setting (it wins over config.php); 'config'
            // deletes it so config.php decides again. Takes up to a minute to
            // reach every request (the settings file cache).
            $v = (string)($_POST['value'] ?? '');
            if (!in_array($v, ['on', 'off', 'config'], true)) $out = ['ok' => false, 'err' => 'value must be on, off or config'];
            else $out = ['ok' => sec_setting_set('pw_payloads_enabled', $v === 'config' ? null : ($v === 'on'), 'intel')];
        } else $out = ['ok' => false, 'err' => 'unknown action'];
    } catch (\Throwable $e) { $out = ['ok' => false, 'err' => isset($_GET['debug']) ? $e->getMessage() : 'error']; }
    echo json_encode($out);
    exit;
}

/* ---- data --------------------------------------------------------------- */
function si_data(?PDO $db, array $cfg, int $days): array {
    $feeds = sec_feeds_status($db);
    // how many requests each list tagged in the window, and distinct IPs
    $tagged = [];
    // "hostile" is
    // sec_hostile_min() (config hostile_min_score), bound as an int.
    $hm = sec_hostile_min();
    foreach ($feeds as $f) {
        $flag = 'feed:' . (strpos($f['name'], 'custom:') === 0 ? 'custom' : $f['name']);
        $r = si_q($db, 'SELECT COUNT(*) n, COUNT(DISTINCT ip_str) ips, SUM(score >= ?) hostile FROM sec_events WHERE ts >= (NOW() - INTERVAL ? DAY) AND FIND_IN_SET(?, COALESCE(flags,"")) > 0', [$hm, $days, $flag])[0] ?? [];
        $tagged[$f['name']] = ['hits' => (int)($r['n'] ?? 0), 'ips' => (int)($r['ips'] ?? 0), 'hostile' => (int)($r['hostile'] ?? 0)];
    }
    // listed addresses that actually showed up, with what they did
    $seen = si_q($db,
        'SELECT ip_str, MIN(country) country, COUNT(*) hits, MAX(score) max_score, UNIX_TIMESTAMP(MAX(ts)) last_seen,
                GROUP_CONCAT(DISTINCT flags ORDER BY flags SEPARATOR ",") flags,
                SUBSTRING_INDEX(GROUP_CONCAT(uri ORDER BY score DESC, ts DESC SEPARATOR "\n"), "\n", 1) top_uri
           FROM sec_events
          WHERE ts >= (NOW() - INTERVAL ? DAY) AND flags LIKE "%feed:%" AND ip_str IS NOT NULL
          GROUP BY ip_str ORDER BY max_score DESC, hits DESC LIMIT 60', [$days]);
    $bl = [];
    foreach (si_q($db, 'SELECT ip_str, mode, expires, reported_at FROM sec_blocklist WHERE expires IS NULL OR expires > NOW(3)') as $b) $bl[$b['ip_str']] = $b;
    foreach ($seen as &$s) {
        $f = array_values(array_unique(array_filter(explode(',', (string)$s['flags'])))); sort($f);
        $s['flags'] = implode(',', $f);
        $s['feeds'] = array_values(array_filter($f, fn($x) => strpos($x, 'feed:') === 0));
        $s['block'] = $bl[$s['ip_str']]['mode'] ?? null;
        $s['listed_in'] = array_keys(sec_feed_hits($s['ip_str']));
    }
    unset($s);
    // outbound: consumers of the published feed
    $consumers = si_q($db,
        'SELECT ip_str, MIN(country) country, COUNT(*) fetches, UNIX_TIMESTAMP(MAX(ts)) last, UNIX_TIMESTAMP(MIN(ts)) first,
                SUBSTRING_INDEX(GROUP_CONCAT(DISTINCT ua SEPARATOR "\n"), "\n", 1) ua,
                GROUP_CONCAT(DISTINCT SUBSTRING_INDEX(uri, "/", -1) SEPARATOR ",") files
           FROM sec_events
          WHERE ts >= (NOW() - INTERVAL ? DAY) AND uri LIKE "/projects/blocklist/feed.%"
          GROUP BY ip_str ORDER BY fetches DESC LIMIT 40', [$days]);
    $pageViews = (int)(si_q($db, 'SELECT COUNT(*) n FROM sec_events WHERE ts >= (NOW() - INTERVAL ? DAY) AND uri = "/projects/blocklist/"', [$days])[0]['n'] ?? 0);
    $pub = sec_feed_publish();
    $pubInfo = $pub ? ['count' => (int)$pub['count'], 'generated' => (int)$pub['generated'], 'signed' => $pub['sig'] !== ''] : null;
    // AbuseIPDB
    $rep = si_q($db, 'SELECT SUM(reported_at IS NOT NULL AND reported_at >= (NOW() - INTERVAL ? DAY)) sent,
                             SUM(reported_at IS NULL AND scope = "all" AND mode IN ("block","tarpit") AND added >= (NOW() - INTERVAL 14 DAY) AND (expires IS NULL OR expires > NOW(3))) due
                        FROM sec_blocklist', [$days])[0] ?? [];
    $recentBlocks = si_q($db, 'SELECT ip_str, mode, reason, UNIX_TIMESTAMP(added) added, UNIX_TIMESTAMP(reported_at) reported_at, hits FROM sec_blocklist WHERE (expires IS NULL OR expires > NOW(3)) ORDER BY added DESC LIMIT 40');
    require_once __DIR__ . '/../../includes/sec/hub.php';
    return [
        'days' => $days, 'migrated' => si_migrated($db),
        'config' => ['feeds_score' => !empty($cfg['feeds_score']), 'feed_block' => (array)($cfg['feed_block'] ?? []), 'feed_public' => !empty($cfg['feed_public']),
                     'abuse_key' => sec_abuse_key() !== '', 'abuse_report' => !empty($cfg['abuseipdb_report']), 'mode' => (string)($cfg['mode'] ?? 'observe'),
                     'pubkey' => sec_hub_pubkey_hex(), 'cache_s' => (int)($cfg['feed_pub_cache_s'] ?? 300)],
        'feeds' => $feeds, 'tagged' => $tagged, 'seen' => $seen,
        'outbound' => ['feed' => $pubInfo, 'consumers' => $consumers, 'page_views' => $pageViews],
        'abuse' => ['sent' => (int)($rep['sent'] ?? 0), 'due' => (int)($rep['due'] ?? 0), 'recent' => $recentBlocks],
    ];
}

/**
 * Payload history (payloads.php, not part of this release): the payload
 * layers. Per attacker identity (fingerprint, or IP when
 * there was none) over the last 30 days: every value we handed out, how often,
 * and for each whether it came back — where, from whom, confirmed or not.
 * ?pfp=<12 hex> or ?pip=<ip> narrows it to one attacker. Same gate as the
 * rest of this page (admin). Paths and details are attacker text: the page
 * escapes them.
 */
function si_payloads(?PDO $db, array $cfg, string $pfp, string $pip): array {
    // a build without payloads.php: say so instead of a fatal require
    if (!is_file(__DIR__ . '/../../includes/sec/payloads.php')) return ['installed' => false, 'migrated' => false, 'state' => null, 'filter' => ['fp' => $pfp, 'ip' => $pip], 'identities' => []];
    require_once __DIR__ . '/../../includes/sec/payloads.php';
    $setting = function_exists('sec_setting') ? sec_setting('pw_payloads_enabled', null) : null;
    $state = ['enabled' => sec_pl_enabled(), 'source' => $setting === null ? 'config' : 'setting',
              'config_value' => (bool)($cfg['pw_payloads_enabled'] ?? true), 'secret' => sec_pl_secret() !== ''];
    $has = (bool)si_q($db, "SHOW TABLES LIKE 'sec_payload'");
    $out = ['installed' => true, 'migrated' => $has, 'state' => $state, 'filter' => ['fp' => $pfp, 'ip' => $pip], 'identities' => []];
    if (!$has) return $out;
    $kin = "'" . implode("','", SEC_PL_ISSUED) . "'";
    $where = "kind IN ($kin) AND ts >= (NOW() - INTERVAL 30 DAY)";
    $args = [];
    if ($pfp !== '')     { $where .= ' AND fingerprint = ?'; $args[] = $pfp; }
    elseif ($pip !== '') { $where .= ' AND ip = ?';          $args[] = $pip; }
    $issued = si_q($db, "SELECT id, UNIX_TIMESTAMP(ts) ts, UNIX_TIMESTAMP(last_ts) last_ts, kind, nonce, fingerprint, ip, path, hits, detail
                           FROM sec_payload WHERE $where ORDER BY id DESC LIMIT 300", $args);
    $nonces = array_values(array_unique(array_map(fn($r) => (string)$r['nonce'], $issued)));
    $seen = [];
    if ($nonces) {
        $in = implode(',', array_fill(0, count($nonces), '?'));
        foreach (si_q($db, "SELECT nonce, kind, UNIX_TIMESTAMP(ts) ts, UNIX_TIMESTAMP(last_ts) last_ts, fingerprint, ip, path, hits, confirmed, detail
                              FROM sec_payload WHERE kind IN ('seen','slow-trigger') AND nonce IN ($in) AND ts >= (NOW() - INTERVAL 30 DAY)
                             ORDER BY id DESC LIMIT 600", $nonces) as $s) {
            $d = json_decode((string)$s['detail'], true) ?: [];
            $seen[(string)$s['nonce']][] = ['kind' => $s['kind'], 'ts' => (int)$s['ts'], 'last' => (int)$s['last_ts'], 'fp' => $s['fingerprint'], 'ip' => $s['ip'],
                                            'path' => mb_substr((string)$s['path'], 0, 160), 'hits' => (int)$s['hits'], 'confirmed' => (int)$s['confirmed'] === 1,
                                            'where' => is_string($d['where'] ?? null) ? $d['where'] : null, 'same_identity' => !empty($d['same_identity'])];
        }
    }
    $ids = [];
    foreach ($issued as $r) {
        $id = (string)($r['fingerprint'] ?: $r['ip']);
        if (!isset($ids[$id])) $ids[$id] = ['identity' => $id, 'fp' => $r['fingerprint'], 'ips' => [], 'first' => (int)$r['ts'], 'last' => (int)$r['last_ts'], 'nonces' => [], 'sightings' => 0, 'confirmed' => 0];
        $I =& $ids[$id];
        if ($r['ip'] !== null && !in_array($r['ip'], $I['ips'], true) && count($I['ips']) < 12) $I['ips'][] = $r['ip'];
        $I['first'] = min($I['first'], (int)$r['ts']); $I['last'] = max($I['last'], (int)$r['last_ts']);
        $n = (string)$r['nonce'];
        $sg = $seen[$n] ?? [];
        $I['nonces'][] = ['nonce' => $n, 'kind' => $r['kind'], 'ts' => (int)$r['ts'], 'last' => (int)$r['last_ts'], 'hits' => (int)$r['hits'],
                          'path' => mb_substr((string)$r['path'], 0, 160), 'detail' => sec_pl_detail_short($r['detail'], 120), 'seen' => $sg];
        $I['sightings'] += count($sg);
        $I['confirmed'] += count(array_filter($sg, fn($x) => $x['confirmed']));
        unset($I);
    }
    $list = array_values($ids);
    usort($list, fn($a, $b) => ($b['confirmed'] <=> $a['confirmed']) ?: ($b['last'] <=> $a['last']));
    $out['identities'] = array_slice($list, 0, 60);
    return $out;
}

$days = max(1, min(30, (int)($_GET['days'] ?? 7)));
if (($_GET['fmt'] ?? '') === 'payloads') {
    header('Content-Type: application/json');
    $pfp = strtolower(trim((string)($_GET['pfp'] ?? '')));
    if (!preg_match('/^[0-9a-f]{12}$/', $pfp)) $pfp = '';
    $pip = trim((string)($_GET['pip'] ?? ''));
    if (!filter_var($pip, FILTER_VALIDATE_IP)) $pip = '';
    try { echo json_encode(si_payloads($db, $cfg, $pfp, $pip), JSON_INVALID_UTF8_SUBSTITUTE); }
    catch (\Throwable $e) { echo json_encode(['error' => isset($_GET['debug']) ? $e->getMessage() : 'error']); }
    exit;
}
if (($_GET['fmt'] ?? '') === 'json') {
    header('Content-Type: application/json');
    try { echo json_encode(si_data($db, $cfg, $days)); }
    catch (\Throwable $e) { echo json_encode(['error' => isset($_GET['debug']) ? $e->getMessage() : 'error']); }
    exit;
}

$BOOT = ['mode' => (string)($cfg['mode'] ?? 'observe'), 'migrated' => si_migrated($db), 'key' => $given];
define('SI_PAGE', 1);
require __DIR__ . '/intel.html.php';

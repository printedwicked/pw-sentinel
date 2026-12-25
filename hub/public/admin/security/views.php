<?php
/**
 * PW Sentinel — Views. Selective visual views over the same sec_* data the
 * live dashboard reads: heat map, clean vs hostile, attack matrix, geo + live
 * pulse, the B& wall, campaigns (one user-agent, many IPs) and neighbourhoods
 * (hostile IPs clustered by /24 or /48).
 *
 * Same gate as the dashboard: dash_token, fails closed, wrong key = plain 404.
 * Lives under /admin/security/ (the auto-prepend skip_prefix), so it is never
 * logged and can never be enforced against.
 *
 * Read-only except for three actions, all of which go through lib.php's
 * sec_block_ip / sec_unblock_ip like every other block on the site:
 *   POST key=..&fmt=action&action=block|tarpit|unblock&ip=..
 *   POST key=..&fmt=action&action=bulk_block&ips=a,b,c&why=..&mode=block|tarpit
 *
 * Open:  /admin/security/views.php?key=YOURTOKEN
 * Data:  /admin/security/views.php?key=..&fmt=json&view=hours|geo|pulse|wall|campaigns|hoods&days=7&thr=20
 *
 * Nothing here needs a schema change. All times go to the browser as ISO 8601
 * (UTC), converted from the database's own clock, and the heat maps bucket by
 * dash_tz (default UTC).
 */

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
if (!function_exists('sec_block_ip')) {
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    echo "PW Sentinel: includes/sec/lib.php is out of date — upload the v3+ includes/sec/ files first.\n";
    exit;
}
$DEBUG = isset($_GET['debug']);
header('X-Robots-Tag: noindex, nofollow');
header('Referrer-Policy: no-referrer');      // the key is in the URL — never leak it to the CDNs

$db = sec_db();
if ($db) { try { $db->exec('SET SESSION group_concat_max_len = 65535'); } catch (\Throwable $e) {} }

const SV_FLAGS = ['sqli','xss','traversal','cmdi','scanner','probe','noua','decoy','blocked','tarpit'];

function sv_q(?PDO $db, string $sql, array $a = []): array {
    if (!$db) return [];
    $s = $db->prepare($sql); $s->execute($a); return $s->fetchAll();
}
/** Same, but a failure (missing optional table/column) is just "no rows". */
function sv_qs(?PDO $db, string $sql, array $a = []): array {
    try { return sv_q($db, $sql, $a); } catch (\Throwable $e) { return []; }
}
/** Does sec_events have the city/region/lat/lon columns here? Cached per request. */
function sv_has_geo(?PDO $db): bool {
    static $has = null;
    if ($has !== null) return $has;
    $has = false;
    try { $has = (bool)sv_q($db, "SHOW COLUMNS FROM sec_events LIKE 'lat'"); } catch (\Throwable $e) {}
    return $has;
}
/** Geo select list that degrades to NULLs before the migration. */
function sv_geo_cols(?PDO $db): string {
    return sv_has_geo($db) ? 'city, lat, lon' : 'NULL AS city, NULL AS lat, NULL AS lon';
}

/* ---- request parameters (all whitelisted / clamped) ----------------------- */
$DAYS = (int)($_REQUEST['days'] ?? 7);
if (!in_array($DAYS, [1, 3, 7, 14, 30, 45], true)) $DAYS = 7;
// the default line is
// sec_hostile_min() (config hostile_min_score), not a literal.
$THR  = max(5, min(100, (int)($_REQUEST['thr'] ?? sec_hostile_min())));
try { $TZ = new DateTimeZone((string)($cfg['dash_tz'] ?? 'UTC')); }
catch (\Throwable $e) { $TZ = new DateTimeZone('UTC'); }

/* "hostile" = scored at/over the threshold, or refused (blocked), or a decoy trip.
 * "clean"   = score 0 and no flag at all. Everything between is "noise" (404s etc). */
const SV_HOSTILE = '(score >= ? OR FIND_IN_SET("blocked", COALESCE(flags,"")) > 0 OR FIND_IN_SET("decoy", COALESCE(flags,"")) > 0)';
const SV_CLEAN   = '(score = 0 AND (flags IS NULL OR flags = ""))';

function sv_flag_cols(): string {
    $c = [];
    foreach (SV_FLAGS as $f) $c[] = "SUM(FIND_IN_SET('$f', COALESCE(flags,'')) > 0) AS f_$f";
    return implode(",\n       ", $c);
}

/** Seconds the DB clock (NOW()) is ahead of UTC. sec_events.ts is written with NOW(3). */
function sv_db_off(?PDO $db): int {
    static $off = null;
    if ($off !== null) return $off;
    $off = 0;
    try { $r = sv_q($db, 'SELECT TIMESTAMPDIFF(SECOND, UTC_TIMESTAMP(), NOW()) AS o'); $off = (int)round(((int)($r[0]['o'] ?? 0)) / 60) * 60; }
    catch (\Throwable $e) {}
    return $off;
}
/** DB-local Y-m-d H:i:s[.uuu] -> ISO 8601 UTC, or null. */
function sv_iso(?string $s, ?PDO $db): ?string {
    if ($s === null || $s === '') return null;
    try {
        $d = new DateTimeImmutable(substr($s, 0, 19), new DateTimeZone('UTC'));
        return $d->modify('-' . sv_db_off($db) . ' seconds')->format('Y-m-d\TH:i:s\Z');
    } catch (\Throwable $e) { return null; }
}
function sv_flags_of(?string $s): array {
    return $s === null || $s === '' ? [] : array_values(array_filter(explode(',', $s)));
}
function sv_is_bad(array $r, int $thr): bool {
    $f = sv_flags_of($r['flags'] ?? null);
    return (int)($r['score'] ?? 0) >= $thr || in_array('blocked', $f, true) || in_array('decoy', $f, true);
}
function sv_blockset(?PDO $db): array {
    $s = [];
    foreach (sv_qs($db, 'SELECT ip_str FROM sec_blocklist WHERE expires IS NULL OR expires > NOW(3)') as $r) $s[$r['ip_str']] = true;
    return $s;
}
/** /24 for IPv4, /48 for IPv6 — what Cloudflare IP Access Rules accept as ranges. */
function sv_prefix(string $ip): ?string {
    $p = @inet_pton($ip);
    if ($p === false) return null;
    if (strlen($p) === 4) return inet_ntop(substr($p, 0, 3) . "\0") . '/24';
    return inet_ntop(substr($p, 0, 6) . str_repeat("\0", 10)) . '/48';
}

/* =========================================================================
 *  Views (each returns an array; the router json-encodes it)
 * ========================================================================= */

/** Hour buckets in dash_tz: volume, clean, hostile, IPs, errors, per-flag counts.
 *  Feeds Heat map, Clean vs hostile and Attack matrix in one query. */
function view_hours(?PDO $db, int $days, int $thr, DateTimeZone $tz): array {
    $rows = sv_q($db,
      'SELECT DATE_FORMAT(ts, "%Y-%m-%d %H") AS b,
              COUNT(*) AS n,
              SUM' . SV_CLEAN . ' AS clean,
              SUM' . SV_HOSTILE . ' AS bad,
              COUNT(DISTINCT ip_str) AS ips,
              SUM(status >= 400) AS errs,
       ' . sv_flag_cols() . '
         FROM sec_events
        WHERE ts >= NOW() - INTERVAL ? DAY
        GROUP BY b
        ORDER BY b', [$thr, $days]);

    $off = sv_db_off($db);
    $utc = new DateTimeZone('UTC');
    $out = [];
    foreach ($rows as $r) {
        $d = DateTimeImmutable::createFromFormat('Y-m-d H:i:s', $r['b'] . ':00:00', $utc);
        if (!$d) continue;
        $k = $d->modify("-$off seconds")->setTimezone($tz)->format('Y-m-d H');   // DST fall-back folds two hours into one
        $o = $out[$k] ?? ['t' => $k, 'n' => 0, 'clean' => 0, 'bad' => 0, 'ips' => 0, 'errs' => 0, 'f' => array_fill_keys(SV_FLAGS, 0)];
        foreach (['n', 'clean', 'bad', 'ips', 'errs'] as $c) $o[$c] += (int)$r[$c];
        foreach (SV_FLAGS as $f) $o['f'][$f] += (int)$r["f_$f"];
        $out[$k] = $o;
    }
    $now   = new DateTimeImmutable('now', $tz);
    $start = $now->modify("-$days days");
    $dates = [];
    for ($d = $start->setTime(0, 0); $d <= $now; $d = $d->modify('+1 day')) $dates[] = $d->format('Y-m-d');
    return [
        'buckets' => array_values($out),
        'dates'   => $dates,                       // every local date in the window, oldest first
        'from'    => $start->format('Y-m-d H'),     // cells before this are outside the window
        'now'     => $now->format('Y-m-d H'),
        'flags'   => SV_FLAGS,
    ];
}

/** Per-country totals for the choropleth. Country = CF-IPCountry. */
function view_geo(?PDO $db, int $days, int $thr): array {
    $rows = sv_q($db,
      'SELECT COALESCE(country, "??") AS cc, COUNT(*) AS n,
              SUM' . SV_CLEAN . ' AS clean, SUM' . SV_HOSTILE . ' AS bad,
              COUNT(DISTINCT ip_str) AS ips
         FROM sec_events
        WHERE ts >= NOW() - INTERVAL ? DAY
        GROUP BY COALESCE(country, "??")
        ORDER BY n DESC', [$thr, $days]);
    foreach ($rows as &$r) foreach (['n', 'clean', 'bad', 'ips'] as $c) $r[$c] = (int)$r[$c];
    unset($r);

    // GA human sessions per country over the same window (for the globe's
    // "humans" overlay). Fail-soft: no GA table => empty, toggle hides itself.
    $humans = [];
    foreach (sv_qs($db,
      'SELECT country AS cc, SUM(sessions) AS s FROM sec_ga_daily
        WHERE country <> "" AND day >= (CURRENT_DATE() - INTERVAL ? DAY)
        GROUP BY country', [$days]) as $g) {
        $humans[$g['cc']] = (int)$g['s'];
    }
    // Arcs for the globe: the newest requests in the window, each with the
    // city fix Cloudflare's location headers gave it (country centroid on an
    // older schema, and for older rows). Every arc lands on showcase_origin.
    $arcs = sv_q($db,
      'SELECT id, ts, ip_str, country, uri, score, flags, ' . sv_geo_cols($db) . '
         FROM sec_events WHERE ts >= NOW() - INTERVAL ? DAY
        ORDER BY id DESC LIMIT 80', [$days]);
    $maxId = 0;
    foreach ($arcs as &$a) {
        $a['id'] = (int)$a['id']; $a['score'] = (int)$a['score'];
        $a['bad'] = sv_is_bad($a, $thr);
        $a['lat'] = $a['lat'] === null ? null : (float)$a['lat']; $a['lon'] = $a['lon'] === null ? null : (float)$a['lon'];
        $a['uri'] = mb_substr((string)$a['uri'], 0, 90);
        $a['ts']  = sv_iso($a['ts'], $db);
        $maxId = max($maxId, $a['id']);
    }
    unset($a);
    $o = sec_cfg()['showcase_origin'] ?? [];
    return ['countries' => $rows, 'humans' => $humans, 'ga_on' => !empty($humans),
            'arcs' => array_reverse($arcs), 'max_id' => $maxId, 'geo' => sv_has_geo($db),
            'origin' => ['lat' => (float)($o['lat'] ?? 51.5074), 'lng' => (float)($o['lng'] ?? -0.1278),
                         'label' => (string)($o['label'] ?? 'origin')]];
}

/** Newest events after ?since=ID (first call: the last 40) for the live pulse. */
function view_pulse(?PDO $db, int $thr): array {
    $since = max(0, (int)($_GET['since'] ?? 0));
    $rows = $since > 0
        ? sv_q($db, 'SELECT id, ts, ip_str, country, method, uri, status, score, flags, ' . sv_geo_cols($db) . '
                       FROM sec_events WHERE id > ? ORDER BY id ASC LIMIT 120', [$since])
        : array_reverse(sv_q($db, 'SELECT id, ts, ip_str, country, method, uri, status, score, flags, ' . sv_geo_cols($db) . '
                                     FROM sec_events ORDER BY id DESC LIMIT 40'));
    $max = $since;
    foreach ($rows as &$r) {
        $r['id'] = (int)$r['id']; $r['score'] = (int)$r['score']; $r['status'] = $r['status'] === null ? null : (int)$r['status'];
        $r['bad']   = sv_is_bad($r, $thr);
        $r['clean'] = $r['score'] === 0 && sv_flags_of($r['flags']) === [];
        $r['lat']   = $r['lat'] === null ? null : (float)$r['lat']; $r['lon'] = $r['lon'] === null ? null : (float)$r['lon'];
        $r['ts']    = sv_iso($r['ts'], $db);
        $max = max($max, $r['id']);
    }
    unset($r);
    return ['events' => $rows, 'max_id' => $max];
}

/** The B& wall: every active block, enriched with its rap sheet from sec_events. */
function view_wall(?PDO $db): array {
    $bl = sv_q($db, 'SELECT ip_str, mode, reason, added, expires, hits FROM sec_blocklist
                      WHERE expires IS NULL OR expires > NOW(3)
                      ORDER BY added DESC LIMIT 300');
    $edge = [];
    foreach (sv_qs($db, 'SELECT ip_str FROM sec_cf_rule') as $r) $edge[$r['ip_str']] = true;
    $ips = array_values(array_unique(array_map(fn($r) => $r['ip_str'], $bl)));

    $intel = function_exists('sec_intel_cached') ? sec_intel_cached($db, $ips) : [];
    $sheet = $ai = [];
    if ($ips) {
        $in = implode(',', array_fill(0, count($ips), '?'));
        foreach (sv_qs($db,
          "SELECT ip_str, COUNT(*) AS n, MAX(score) AS peak, MIN(ts) AS first_ts, MAX(ts) AS last_ts,
                  MAX(country) AS cc,
                  SUBSTRING_INDEX(GROUP_CONCAT(uri ORDER BY id SEPARATOR '|~|'), '|~|', 1) AS first_uri,
                  SUBSTRING_INDEX(GROUP_CONCAT(uri ORDER BY score DESC, id SEPARATOR '|~|'), '|~|', 1) AS worst_uri,
                  SUBSTRING_INDEX(GROUP_CONCAT(ua ORDER BY id DESC SEPARATOR '|~|'), '|~|', 1) AS last_ua,
                  " . sv_flag_cols() . "
             FROM sec_events WHERE ip_str IN ($in) GROUP BY ip_str", $ips) as $r) $sheet[$r['ip_str']] = $r;
        foreach (sv_qs($db,
          "SELECT ip_str, day, action, confidence, reason FROM sec_ai_action
            WHERE ip_str IN ($in) ORDER BY day DESC", $ips) as $r) {
            if (!isset($ai[$r['ip_str']])) $ai[$r['ip_str']] = $r;
        }
    }

    $cards = [];
    foreach ($bl as $b) {
        $ip = $b['ip_str']; $s = $sheet[$ip] ?? null;
        $rap = [];
        if ($s) foreach (SV_FLAGS as $f) if ((int)$s["f_$f"] > 0) $rap[$f] = (int)$s["f_$f"];
        $reason = (string)($b['reason'] ?? '');
        $src = 'other';
        if (stripos($reason, 'AI ') === 0)               $src = 'ai';
        elseif (stripos($reason, 'manual') === 0)        $src = 'manual';
        elseif (stripos($reason, 'decoy') !== false)     $src = 'decoy';
        elseif (stripos($reason, 'autoblock') === 0)     $src = 'auto';
        elseif (stripos($reason, 'campaign') === 0 || stripos($reason, 'neighbourhood') === 0) $src = 'bulk';
        $cards[] = [
            'ip'       => $ip,
            'mode'     => $b['mode'],
            'reason'   => $reason,
            'src'      => $src,
            'added'    => sv_iso($b['added'], $db),
            'expires'  => sv_iso($b['expires'], $db),
            'stops'    => (int)$b['hits'],
            'edge'     => isset($edge[$ip]),
            'cc'       => $s['cc'] ?? null,
            'n'        => $s ? (int)$s['n'] : 0,
            'peak'     => $s ? (int)$s['peak'] : 0,
            'first'    => sv_iso($s['first_ts'] ?? null, $db),
            'last'     => sv_iso($s['last_ts'] ?? null, $db),
            'first_uri'=> $s['first_uri'] ?? null,
            'worst_uri'=> $s['worst_uri'] ?? null,
            'ua'       => $s['last_ua'] ?? null,
            'rap'      => (object)$rap,
            'verdict'  => $intel[$ip]['verdict'] ?? '',
            'as_org'   => $intel[$ip]['as_org'] ?? null,
            'asn'      => isset($intel[$ip]['asn']) ? (int)$intel[$ip]['asn'] : null,
            'ai'       => isset($ai[$ip]) ? ['day' => $ai[$ip]['day'], 'action' => $ai[$ip]['action'],
                                             'conf' => (int)$ai[$ip]['confidence'], 'reason' => $ai[$ip]['reason']] : null,
        ];
    }
    return ['cards' => $cards, 'gn_on' => function_exists('sec_gn_on') && sec_gn_on()];
}

/** Does sec_events have the fp column yet? Cached per request. */
function sv_has_fp(?PDO $db): bool {
    static $has = null;
    if ($has !== null) return $has;
    if (!$db) return $has = false;
    try {
        $has = (bool)$db->query(
          "SELECT COUNT(*) FROM information_schema.columns
            WHERE table_schema = DATABASE() AND table_name = 'sec_events'
              AND column_name = 'fp'")->fetchColumn();
    } catch (\Throwable $e) { $has = false; }
    return $has;
}

/**
 * Campaigns: hostile traffic grouped by the attacker's CLIENT, where >= 2 IPs
 * share it — the point being to see one actor behind many rotating IPs.
 *
 * Grouping key is the request fingerprint (UA + Accept headers) once migration
 * 004 is in; before that it falls back to the user-agent string. Each campaign
 * carries its velocity: requests per minute over its active span. A fingerprint
 * firing from a dozen IPs at tens of rpm is a coordinated, IP-rotating
 * campaign that per-IP blocking will never keep up with.
 */
function view_campaigns(?PDO $db, int $days, int $thr): array {
    $hasFp = sv_has_fp($db);
    $key   = $hasFp ? "COALESCE(NULLIF(fp,''), CONCAT('ua:', SHA1(COALESCE(ua,''))))" : "COALESCE(ua, '')";

    $rows = sv_q($db,
      "SELECT $key AS grp,
              MAX(COALESCE(ua, '')) AS ua,
              " . ($hasFp ? "MAX(NULLIF(fp,'')) AS fp," : "NULL AS fp,") . "
              COUNT(*) AS n, COUNT(DISTINCT ip_str) AS ips, MAX(score) AS peak,
              MIN(ts) AS first_ts, MAX(ts) AS last_ts,
              TIMESTAMPDIFF(SECOND, MIN(ts), MAX(ts)) AS span_s,
              GROUP_CONCAT(DISTINCT ip_str SEPARATOR ',') AS iplist,
              GROUP_CONCAT(DISTINCT country SEPARATOR ',') AS ccs,
              SUBSTRING_INDEX(GROUP_CONCAT(DISTINCT uri SEPARATOR '|~|'), '|~|', 8) AS uris,
              " . sv_flag_cols() . "
         FROM sec_events
        WHERE ts >= NOW() - INTERVAL ? DAY AND ip_str IS NOT NULL AND " . SV_HOSTILE . "
        GROUP BY grp
       HAVING ips >= 2
        ORDER BY ips DESC, n DESC
        LIMIT 40", [$days, $thr]);
    $blk = sv_blockset($db);
    $out = [];
    foreach ($rows as $r) {
        $list = array_values(array_filter(explode(',', (string)$r['iplist']), fn($ip) => $ip !== '' && !sec_is_trusted($ip)));
        if (count($list) < 2) continue;
        $fl = [];
        foreach (SV_FLAGS as $f) if ((int)$r["f_$f"] > 0) $fl[$f] = (int)$r["f_$f"];
        $n = (int)$r['n']; $span = max(0, (int)$r['span_s']);
        // requests per minute over the active span; a burst in <1 min reads as n/min.
        $rpm = $span > 0 ? round($n / ($span / 60), 1) : (float)$n;
        $out[] = [
            'fp' => $r['fp'] ?: null,
            'ua' => $r['ua'], 'n' => $n, 'ips' => count($list), 'peak' => (int)$r['peak'],
            'first' => sv_iso($r['first_ts'], $db), 'last' => sv_iso($r['last_ts'], $db),
            'span_s' => $span, 'rpm' => $rpm,
            'iplist' => $list,
            'blocked' => count(array_filter($list, fn($ip) => isset($blk[$ip]))),
            'ccs' => array_values(array_unique(array_filter(explode(',', (string)$r['ccs'])))),
            'uris' => array_values(array_filter(explode('|~|', (string)$r['uris']))),
            'flags' => (object)$fl,
        ];
    }
    return ['campaigns' => $out, 'by_fp' => $hasFp];
}

/** Neighbourhoods: hostile IPs folded into /24 (v4) and /48 (v6) prefixes. */
function view_hoods(?PDO $db, int $days, int $thr): array {
    $rows = sv_q($db,
      'SELECT ip_str, COUNT(*) AS n, MAX(score) AS peak, MAX(country) AS cc, MAX(ts) AS last_ts
         FROM sec_events
        WHERE ts >= NOW() - INTERVAL ? DAY AND ip_str IS NOT NULL AND ' . SV_HOSTILE . '
        GROUP BY ip_str
        ORDER BY n DESC
        LIMIT 5000', [$days, $thr]);
    $blk = sv_blockset($db);
    $h = [];
    foreach ($rows as $r) {
        $ip = $r['ip_str'];
        if (sec_is_trusted($ip) || !($pfx = sv_prefix($ip))) continue;
        $o = $h[$pfx] ?? ['cidr' => $pfx, 'v6' => strpos($pfx, ':') !== false, 'n' => 0, 'peak' => 0, 'ccs' => [], 'last' => null, 'ips' => []];
        $o['n'] += (int)$r['n'];
        $o['peak'] = max($o['peak'], (int)$r['peak']);
        if ($r['cc']) $o['ccs'][$r['cc']] = true;
        $last = sv_iso($r['last_ts'], $db);
        if ($last && ($o['last'] === null || $last > $o['last'])) $o['last'] = $last;
        $o['ips'][] = ['ip' => $ip, 'n' => (int)$r['n'], 'peak' => (int)$r['peak'], 'blocked' => isset($blk[$ip])];
        $h[$pfx] = $o;
    }
    $out = [];
    foreach ($h as $o) {
        if (count($o['ips']) < 2) continue;
        $o['ccs'] = array_keys($o['ccs']);
        $o['count'] = count($o['ips']);
        $o['blocked'] = count(array_filter($o['ips'], fn($x) => $x['blocked']));
        $out[] = $o;
    }
    usort($out, fn($a, $b) => [$b['count'], $b['n']] <=> [$a['count'], $a['n']]);
    return ['hoods' => array_slice($out, 0, 60), 'hostile_ips' => count($rows)];
}

/* ---- actions -------------------------------------------------------------- */
if (($_POST['fmt'] ?? '') === 'action') {
    header('Content-Type: application/json');
    header('Cache-Control: no-store');
    $act = (string)($_POST['action'] ?? '');
    $ttl = max(0, (int)($cfg['ai_block_ttl_days'] ?? 3));
    $j = static function (array $a) { echo json_encode($a); exit; };
    if (!$db) $j(['ok' => false, 'err' => 'db']);
    try {
        if ($act === 'block' || $act === 'tarpit' || $act === 'unblock') {
            $ip = (string)($_POST['ip'] ?? '');
            if (!filter_var($ip, FILTER_VALIDATE_IP)) $j(['ok' => false, 'err' => 'bad ip']);
            if ($act === 'unblock') {
                sec_unblock_ip($db, $ip);
                try { $db->prepare('UPDATE sec_ai_action SET status="reverted", decided=CURRENT_TIMESTAMP(3), decided_by="views"
                                     WHERE ip_str = ? AND status = "applied"')->execute([$ip]); } catch (\Throwable $e) {}
                $j(['ok' => true]);
            }
            if (sec_is_trusted($ip)) $j(['ok' => false, 'err' => 'trusted ip']);
            $j(['ok' => sec_block_ip($db, $ip, 'manual from views', 0, $act)]);
        }
        if ($act === 'bulk_block') {
            $mode = ($_POST['mode'] ?? '') === 'tarpit' ? 'tarpit' : 'block';
            $why  = mb_substr(preg_replace('/[\x00-\x1F\x7F]/u', ' ', (string)($_POST['why'] ?? 'bulk')), 0, 150);
            $list = array_slice(array_unique(array_filter(array_map('trim', explode(',', (string)($_POST['ips'] ?? ''))))), 0, 256);
            $done = $skip = 0;
            foreach ($list as $ip) {
                if (!filter_var($ip, FILTER_VALIDATE_IP) || sec_is_trusted($ip)) { $skip++; continue; }
                sec_block_ip($db, $ip, $why, $ttl, $mode) ? $done++ : $skip++;
            }
            $j(['ok' => true, 'blocked' => $done, 'skipped' => $skip, 'ttl_days' => $ttl]);
        }
        if ($act === 'gn_lookup') {
            $ip = (string)($_POST['ip'] ?? '');
            if (!function_exists('sec_gn_lookup') || !sec_gn_on()) $j(['ok' => false, 'err' => 'greynoise_key not set']);
            if (!filter_var($ip, FILTER_VALIDATE_IP)) $j(['ok' => false, 'err' => 'bad ip']);
            $row = sec_gn_lookup($db, $ip);
            $j($row ? ['ok' => true, 'verdict' => $row['verdict'] ?? ''] : ['ok' => false, 'err' => 'no result (rate-limited or unavailable)']);
        }
        $j(['ok' => false, 'err' => 'bad action']);
    } catch (\Throwable $e) {
        $j(['ok' => false, 'err' => $DEBUG ? $e->getMessage() : 'db']);
    }
}

/* ---- JSON router ---------------------------------------------------------- */
if (($_GET['fmt'] ?? '') === 'json') {
    header('Content-Type: application/json');
    header('Cache-Control: no-store');
    $view = (string)($_GET['view'] ?? '');
    try {
        if (!$db) throw new RuntimeException('no database connection');
        switch ($view) {
            case 'hours':     $d = view_hours($db, $DAYS, $THR, $TZ); break;
            case 'geo':       $d = view_geo($db, $DAYS, $THR); break;
            case 'pulse':     $d = view_pulse($db, $THR); break;
            case 'wall':      $d = view_wall($db); break;
            case 'campaigns': $d = view_campaigns($db, $DAYS, $THR); break;
            case 'hoods':     $d = view_hoods($db, $DAYS, $THR); break;
            default: throw new RuntimeException('unknown view');
        }
        echo json_encode(['ok' => true, 'view' => $view, 'days' => $DAYS, 'thr' => $THR,
                          'tz' => $TZ->getName(), 'ts' => gmdate('Y-m-d\TH:i:s\Z')] + $d,
                         JSON_INVALID_UTF8_SUBSTITUTE);
    } catch (\Throwable $e) {
        echo json_encode(['ok' => false, 'err' => $DEBUG ? ($e->getMessage() . ' @' . basename($e->getFile()) . ':' . $e->getLine()) : 'query failed']);
    }
    exit;
}

/* ---- page ----------------------------------------------------------------- */
$BOOT = [
    'key'     => $given,
    'mode'    => $cfg['mode'] ?? 'observe',
    'tz'      => $TZ->getName(),
    'ttl'     => max(0, (int)($cfg['ai_block_ttl_days'] ?? 3)),
    'posture' => ['tarpit' => !empty($cfg['tarpit']), 'decoys' => !empty($cfg['decoys']), 'cf_push' => !empty($cfg['cf_push'])],
    'you'     => ['ip' => sec_client_ip($_SERVER), 'trusted' => sec_is_trusted(sec_client_ip($_SERVER))],
];
define('SV_PAGE', 1);
header('Content-Type: text/html; charset=utf-8');
require __DIR__ . '/views.html.php';

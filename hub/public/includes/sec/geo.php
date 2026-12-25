<?php
/**
 * PW Sentinel — geographic rules (table sec_geo_rules).
 *
 * Block / tarpit / watch INBOUND traffic to our own origin by territory:
 * continent, country, region, city, or a lat/lon radius (the neighbourhood /
 * block rungs). This is access control over our own server — the same kind of
 * knob a WAF's "block this country" is. It reads the request's geo that
 * seclog.php already put in $ctx and decides an action; it never identifies a
 * person, never stores who was matched, and never joins a rule to anyone's
 * identity. A rule is geography -> action, nothing more.
 *
 * Fail-safe like the rest of Sentinel: any error here is swallowed by the
 * caller and the request proceeds as if no geo rule existed. Enforcement
 * (seclog.php) keeps every exemption a normal block has — trusted_ips, the PW
 * VPN, Cloudflare-shared ranges (sec_never_block), and the /admin/security/
 * skip_prefix that is never enforced against — so a rule can never shut the
 * dashboard out, and refuses only in enforce mode.
 *
 * Honest limits, by rung:
 *   continent / country   from HTTP_CF_IPCOUNTRY (present on every CF request)
 *   region / city         need Cloudflare's "Add visitor location headers"
 *                         managed transform (free plan) to be on
 *   area (radius)         needs request coordinates, which are the same coarse
 *                         IP fix — so it is best-effort REGION, not household
 *                         precision. Do not treat a tight radius as "this house".
 */

require_once __DIR__ . '/lib.php';

if (defined('SEC_GEO')) { return; }
define('SEC_GEO', 1);

const SEC_GEO_SCOPES  = ['global', 'continent', 'country', 'region', 'city', 'area'];
const SEC_GEO_ACTIONS = ['allow', 'block', 'tarpit', 'watch'];
/** allow is handled specially (it exempts); the rest rank most-severe-first. */
const SEC_GEO_SEVERITY = ['block' => 3, 'tarpit' => 2, 'watch' => 1];

/**
 * ISO-3166-1 alpha-2 -> Cloudflare continent code (AF AN AS EU NA OC SA).
 * Best-effort and aligned to how Cloudflare groups edge countries; a code not
 * in the map simply never matches a 'continent' rule (country rules still do).
 * Grouped by continent for easy review, inverted once on first use.
 */
function sec_geo_continent(string $cc): ?string
{
    static $map = null;
    if ($map === null) {
        $groups = [
            'EU' => 'AD AL AT AX BA BE BG BY CH CZ DE DK EE ES FI FO FR GB GG GI GR HR HU IE IM IS IT JE LI LT LU LV MC MD ME MK MT NL NO PL PT RO RS RU SE SI SJ SK SM UA VA XK',
            'AS' => 'AE AF AM AZ BD BH BN BT CN CY GE HK ID IL IN IQ IR JO JP KG KH KP KR KW KZ LA LB LK MM MN MO MV MY NP OM PH PK PS QA SA SG SY TH TJ TL TM TR TW UZ VN YE',
            'AF' => 'AO BF BI BJ BW CD CF CG CI CM CV DJ DZ EG EH ER ET GA GH GM GN GQ GW KE KM LR LS LY MA MG ML MR MU MW MZ NA NE NG RE RW SC SD SH SL SN SO SS ST SZ TD TG TN TZ UG YT ZA ZM ZW',
            'NA' => 'AG AI AW BB BL BM BQ BS BZ CA CR CU CW DM DO GD GL GP GT HN HT JM KN KY LC MF MQ MS MX NI PA PM PR SV SX TC TT US VC VG VI',
            'SA' => 'AR BO BR CL CO EC FK GF GY PE PY SR UY VE',
            'OC' => 'AS AU CK FJ FM GU KI MH MP NC NF NR NU NZ PF PG PW SB TK TO TV UM VU WF WS',
            'AN' => 'AQ BV GS HM TF',
        ];
        $map = [];
        foreach ($groups as $cont => $list) {
            foreach (explode(' ', $list) as $c) $map[$c] = $cont;
        }
    }
    $cc = strtoupper(trim($cc));
    return $map[$cc] ?? null;
}

/** Great-circle distance in metres (equirectangular is fine at these radii, but haversine is cheap and exact enough). */
function sec_geo_haversine_m(float $lat1, float $lon1, float $lat2, float $lon2): float
{
    $R = 6371000.0;
    $dLat = deg2rad($lat2 - $lat1);
    $dLon = deg2rad($lon2 - $lon1);
    $a = sin($dLat / 2) ** 2 + cos(deg2rad($lat1)) * cos(deg2rad($lat2)) * sin($dLon / 2) ** 2;
    return $R * 2 * atan2(sqrt($a), sqrt(1 - $a));
}

/**
 * Enabled rules, cached on disk 60 s so an ordinary request costs no query
 * (same shape as sec_trusted_nets / sec_settings). Returns [] on any failure.
 */
function sec_geo_rules_all(bool $fresh = false): array
{
    static $mem = null;
    if ($mem !== null && !$fresh) return $mem;
    $dir  = sec_cache_dir('pw-sentinel-geo-rules');
    $file = $dir !== '' ? $dir . DIRECTORY_SEPARATOR . 'rules.json' : '';
    if (!$fresh && $file !== '' && is_file($file) && (time() - (int) @filemtime($file)) < 60) {
        $j = json_decode((string) @file_get_contents($file), true);
        if (is_array($j)) return $mem = $j;
    }
    $rows = [];
    $db = sec_db();
    if ($db) {
        try {
            $rows = $db->query(
                'SELECT id, scope, code, lat, lon, radius_m, action, label
                   FROM sec_geo_rules WHERE enabled = 1'
            )->fetchAll(PDO::FETCH_ASSOC) ?: [];
        } catch (\Throwable $e) { $rows = []; }
    }
    if ($file !== '') @file_put_contents($file, json_encode($rows), LOCK_EX);
    return $mem = $rows;
}

/** Bust the cache (called after any admin write). */
function sec_geo_refresh(): void { sec_geo_rules_all(true); }

/** Does one rule match this request's geo? */
function sec_geo_rule_matches(array $r, string $cc, ?string $cont, string $region, string $city, ?float $lat, ?float $lon): bool
{
    switch ($r['scope'] ?? '') {
        case 'global':
            return true;
        case 'continent':
            return $cont !== null && $cont === strtoupper(trim((string) ($r['code'] ?? '')));
        case 'country':
            return $cc !== '' && $cc === strtoupper(trim((string) ($r['code'] ?? '')));
        case 'region':
            return $region !== '' && $region === strtolower(trim((string) ($r['code'] ?? '')));
        case 'city':
            return $city !== '' && $city === strtolower(trim((string) ($r['code'] ?? '')));
        case 'area':
            if ($lat === null || $lon === null) return false;
            $rl = $r['lat']; $ro = $r['lon']; $rad = (int) ($r['radius_m'] ?? 0);
            if ($rl === null || $ro === null || $rad <= 0) return false;
            return sec_geo_haversine_m($lat, $lon, (float) $rl, (float) $ro) <= $rad;
    }
    return false;
}

/**
 * Decide the geo action for a request. $ctx is seclog's context
 * (country/region/city/lat/lon). Returns the winning rule as
 * ['id','action','scope','label'] for block/tarpit/watch, or null when nothing
 * applies. An 'allow' rule that matches EXEMPTS the request (returns null),
 * whatever else matched — the carve-out always wins. Among the rest the most
 * severe wins: block > tarpit > watch.
 */
function sec_geo_match(array $ctx, ?array $rules = null): ?array
{
    $rules = $rules ?? sec_geo_rules_all();
    if (!$rules) return null;

    $cc     = strtoupper(trim((string) ($ctx['country'] ?? '')));
    $cont   = $cc !== '' ? sec_geo_continent($cc) : null;
    $region = strtolower(trim((string) ($ctx['region'] ?? '')));
    $city   = strtolower(trim((string) ($ctx['city'] ?? '')));
    $lat    = isset($ctx['lat']) && $ctx['lat'] !== null && is_numeric($ctx['lat']) ? (float) $ctx['lat'] : null;
    $lon    = isset($ctx['lon']) && $ctx['lon'] !== null && is_numeric($ctx['lon']) ? (float) $ctx['lon'] : null;

    $best = null; $bestSev = 0; $exempt = false;
    foreach ($rules as $r) {
        if (!sec_geo_rule_matches($r, $cc, $cont, $region, $city, $lat, $lon)) continue;
        $act = (string) ($r['action'] ?? '');
        if ($act === 'allow') { $exempt = true; continue; }
        $sev = SEC_GEO_SEVERITY[$act] ?? 0;
        if ($sev > $bestSev) { $bestSev = $sev; $best = $r; }
    }
    if ($exempt) return null;               // a matching allow exempts the request
    if ($best === null) return null;
    return [
        'id'     => (int) $best['id'],
        'action' => (string) $best['action'],
        'scope'  => (string) $best['scope'],
        'label'  => (string) ($best['label'] ?? ''),
    ];
}

/**
 * Count one match against a rule. Always on a block/tarpit refusal; for the
 * high-volume 'watch' case the caller passes $throttle so we touch the row at
 * most once every ~10 s per rule (a flood of watched traffic never hammers the
 * DB). Best-effort; a failure is ignored.
 */
function sec_geo_bump_hit(int $id, bool $throttle = false): void
{
    if ($id <= 0) return;
    if ($throttle) {
        $dir = sec_cache_dir('pw-sentinel-geo-rules');
        if ($dir !== '') {
            $f = $dir . DIRECTORY_SEPARATOR . 'hit-' . $id;
            if (is_file($f) && (time() - (int) @filemtime($f)) < 10) return;
            @touch($f);
        }
    }
    try {
        $db = sec_db();
        if ($db) $db->prepare('UPDATE sec_geo_rules SET hits = hits + 1, last_hit = NOW(3) WHERE id = ?')->execute([$id]);
    } catch (\Throwable $e) {}
}

/* ============================ admin CRUD ============================ *
 * Used by admin/security/geo.php only. All validate and fail soft.          */

/** Every rule (enabled or not) for the admin list, newest first. */
function sec_geo_list(PDO $db): array
{
    try {
        return $db->query(
            'SELECT id, scope, code, lat, lon, radius_m, action, label, note, enabled, hits, last_hit, created, created_by
               FROM sec_geo_rules ORDER BY enabled DESC, created DESC'
        )->fetchAll(PDO::FETCH_ASSOC) ?: [];
    } catch (\Throwable $e) { return []; }
}

/**
 * Add a rule. $in: scope, action, and per-scope fields (code, or lat/lon/radius_m
 * for 'area'), plus optional label/note. Returns ['ok'=>bool,'err'=>?string,'id'=>?int].
 */
function sec_geo_add(PDO $db, array $in, string $by): array
{
    $scope  = (string) ($in['scope'] ?? '');
    $action = (string) ($in['action'] ?? '');
    if (!in_array($scope, SEC_GEO_SCOPES, true))   return ['ok' => false, 'err' => 'bad scope'];
    if (!in_array($action, SEC_GEO_ACTIONS, true)) return ['ok' => false, 'err' => 'bad action'];

    $code = null; $lat = null; $lon = null; $rad = null;
    switch ($scope) {
        case 'global':
            break;                                   // no target
        case 'continent':
            $code = strtoupper(trim((string) ($in['code'] ?? '')));
            if (!preg_match('/^(AF|AN|AS|EU|NA|OC|SA)$/', $code)) return ['ok' => false, 'err' => 'continent must be AF/AN/AS/EU/NA/OC/SA'];
            break;
        case 'country':
            $code = strtoupper(trim((string) ($in['code'] ?? '')));
            if (!preg_match('/^[A-Z]{2}$/', $code)) return ['ok' => false, 'err' => 'country must be a 2-letter ISO code'];
            break;
        case 'region':
        case 'city':
            $code = trim((string) ($in['code'] ?? ''));
            if ($code === '' || mb_strlen($code) > 64) return ['ok' => false, 'err' => ucfirst($scope) . ' name required (max 64 chars, match Cloudflare spelling)'];
            break;
        case 'area':
            if (!isset($in['lat'], $in['lon'], $in['radius_m']) || !is_numeric($in['lat']) || !is_numeric($in['lon']) || !is_numeric($in['radius_m']))
                return ['ok' => false, 'err' => 'area needs lat, lon and radius_m'];
            $lat = round((float) $in['lat'], 5); $lon = round((float) $in['lon'], 5); $rad = (int) $in['radius_m'];
            if ($lat < -90 || $lat > 90 || $lon < -180 || $lon > 180) return ['ok' => false, 'err' => 'lat/lon out of range'];
            if ($rad < 1 || $rad > 5000000) return ['ok' => false, 'err' => 'radius_m must be 1..5000000'];
            break;
    }
    $label = mb_substr(trim((string) ($in['label'] ?? '')), 0, 120) ?: null;
    $note  = mb_substr(trim((string) ($in['note']  ?? '')), 0, 190) ?: null;
    $enabled = array_key_exists('enabled', $in) ? (int) !empty($in['enabled']) : 1;

    try {
        $st = $db->prepare(
            'INSERT INTO sec_geo_rules (scope, code, lat, lon, radius_m, action, label, note, enabled, created_by)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
        );
        $st->execute([$scope, $code, $lat, $lon, $rad, $action, $label, $note, $enabled, mb_substr($by, 0, 40)]);
        $id = (int) $db->lastInsertId();
    } catch (\Throwable $e) {
        return ['ok' => false, 'err' => 'db write failed'];
    }
    sec_geo_refresh();
    return ['ok' => true, 'id' => $id];
}

function sec_geo_set_enabled(PDO $db, int $id, bool $on): bool
{
    try { $db->prepare('UPDATE sec_geo_rules SET enabled = ? WHERE id = ?')->execute([$on ? 1 : 0, $id]); }
    catch (\Throwable $e) { return false; }
    sec_geo_refresh();
    return true;
}

function sec_geo_delete(PDO $db, int $id): bool
{
    try { $db->prepare('DELETE FROM sec_geo_rules WHERE id = ?')->execute([$id]); }
    catch (\Throwable $e) { return false; }
    sec_geo_refresh();
    return true;
}

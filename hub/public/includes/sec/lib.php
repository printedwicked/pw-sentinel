<?php
/**
 * PW Sentinel — library (no output, no side effects on include).
 *
 * Everything here is written to FAIL SAFE: if the DB is down or anything
 * throws, the caller (seclog.php) swallows it and the page renders as if
 * Sentinel were not installed. The only place Sentinel is allowed to stop a
 * request is an explicit enforce-mode block, and even that is wrapped.
 *
 * Sentinel runs as an auto_prepend_file across the WHOLE document root
 * (every app on the site), so it carries its own tiny config and its own PDO and
 * depends on nothing an individual app bootstraps.
 */

if (defined('SEC_LIB')) { return; }
define('SEC_LIB', 1);

/** Load config once. Returns [] if the config file is absent/broken. */
function sec_cfg(): array {
    static $cfg = null;
    if ($cfg !== null) return $cfg;
    $cfg = [];
    $f = __DIR__ . '/config.php';
    if (is_file($f)) {
        try { $cfg = (require $f) ?: []; } catch (\Throwable $e) { $cfg = []; }
    }
    // Defaults so a missing key never fatals.
    $cfg += [
        'db_dsn'   => '', 'db_user' => '', 'db_pass' => '',
        'mode'     => 'observe',          // 'observe' logs only; 'enforce' reads the blocklist
        'behind_cloudflare' => false,
        'retain_days' => 30,
        'dash_token'  => '', 'sweep_token' => '',
        'trusted_ips' => [],              // never blocked; still logged, tagged 'trusted'
        'probe_allow' => [],              // path prefixes of your own that look like probes (e.g. a /vendor/ you serve)
        'skip_prefix' => '/admin/security/',
        'autoblock'   => false, 'autoblock_score' => 999,
        // The sweep's autoblock expiry, and the dashboards' "hostile" line
        // (read via sec_hostile_min()).
        'autoblock_ttl_days'  => 2,
        'hostile_min_score'   => 20,
        // the header your CDN stamps with edge_key (seclog.php)
        'edge_key_header'     => 'X-Sentinel-Origin',
        // v3 — tarpit / decoys / Cloudflare edge push (all off unless set)
        'tarpit'              => false,
        'tarpit_seconds'      => 15,
        'tarpit_drip_ms'      => 500,
        'tarpit_max_concurrent' => 2,
        'decoys'              => false,
        'decoy_autoblock'     => false,
        'decoy_block_days'    => 3,
        'decoy_delay_s'       => 2,
        'cf_push'             => false,
        'cf_zone_id'          => '',
        'cf_api_token'        => '',
        'cf_mode'             => 'block',
        'ai_block_ttl_days'   => 3,
        // showcase_origin: where the Views globe's arcs land (your origin server).
        // The other showcase_* keys belong to a page that is not part of this release.
        'showcase_public'     => false,
        'showcase_cache_s'    => 10,
        'showcase_origin'     => ['lat' => 51.5074, 'lng' => -0.1278, 'label' => 'origin'],
        // Hub / multi-site (sec/hub.php, admin/security/sites.php,
        // admin/security/hub/*). Off until BOTH are set; see config.sample.php.
        'multisite'           => false,
        'hub_sign_seed'       => '',
        'hub_policy_ttl_s'    => 60,
        'hub_policy_max_age_s'=> 3600,
        'hub_tarpit_s'        => 0,
        'hub_retain_days'     => 0,       // 0 = same as retain_days
        // Threat feeds (sec/feeds.php). Inbound lists
        // are pulled by the sweep; feeds_score tags matching requests; the
        // outbound feed at /projects/blocklist/ is on by default (it is only
        // the blocklist).
        'feeds'               => ['drop', 'tor', 'abuseipdb'],
        'feeds_custom'        => [],
        'feeds_score'         => true,
        'feed_block'          => [],      // feeds whose members are refused outright in enforce mode, e.g. ['drop']
        'feed_public'         => true,
        'feed_pub_cache_s'    => 300,
        'feed_pub_ttl_s'      => 3600,
        'abuseipdb_key'       => '',
        'abuseipdb_report'    => false,
        // Sentinel Challenge (sec/challenge.php). Off
        // until set; 'shadow' tags would_challenge without serving the page.
        'challenge'            => 'off',
        'challenge_min_score'  => 25,
        'challenge_difficulty' => 18,
        'challenge_ttl_h'      => 12,
        'challenge_bind'       => 'net',
        'challenge_feeds'      => ['drop', 'abuseipdb', 'tor', 'custom'],
        'challenge_datacenter' => false,
        'challenge_skip'       => [],
        'challenge_bots'       => true,
        'challenge_secret'     => '',
        // The gate's tuning (example values); the lists (fetch dests, preview
        // and crawler agents, crawler domains) default to SEC_CH_* constants in
        // sec/challenge.php.
        'challenge_cookie'           => 'sentinel_pass',
        'challenge_token_ttl_s'      => 300,
        'challenge_difficulty_max'   => 22,
        'challenge_difficulty_step'  => 25,
        'challenge_history_days'     => 14,
        'challenge_recent_days'      => 2,
        'challenge_datacenter_bonus' => 15,
        'challenge_bot_cache_days'   => 3,
        'challenge_skip_params'      => [],
        'challenge_skip_param_paths' => [],
        'challenge_skip_dest'        => false,
        'challenge_skip_xhr'         => false,
        'challenge_skip_accept'      => false,
        // Honey domains (sec/honey.php): days a
        // visitor to a honeypot site is blocked fleet-wide.
        'honey_block_days'    => 14,
        // Payload layers (payloads.php, not in this release):
        // canary / nonce tracing of validated
        // attackers. On by default; the 'pw_payloads_enabled' setting wins, so
        // it can be switched off from the Intel page without a deploy.
        'pw_payloads_enabled'  => true,
        'payload_secret'       => '',     // '' = derived from db_pass / dash_token (never in git)
        'payload_window_min'   => 60,
        'payload_toggle_n'     => 3,
        'payload_harvest_path' => '/api/auth/forgot-password',
        'payload_fp_needs_ip'  => true,
        // Retaliation budget + suspect level (retaliation.php, not in this
        // release): a validated attacker
        // (the same tier 2 as the payload layers) gets a per-minute request
        // budget that shrinks with severity, and at the top band the site gate
        // challenges it on every request. A sec_settings row of the same name
        // wins over each of these, so they can be tuned without a deploy.
        'pw_retaliation_enabled'     => true,
        'retaliation_budgets'        => [0 => 10, 40 => 5, 70 => 2],   // severity floor => requests per minute
        'retaliation_suspect_min'    => null,  // null = the top band's floor (70)
        'retaliation_ttl_min'        => 30,
        'retaliation_tick_s'         => 60,
        'retaliation_suspect_pass_s' => 60,
    ];
    return $cfg;
}

/**
 * A writable directory for Sentinel's file caches, $name being the
 * sub-folder (e.g. pw-sentinel-tarpit). the web host's PHP temp dir is
 * not writable for the site (found in practice: every cache write failed
 * silently), so try, in order: config 'cache_dir'; <site root>/cache, which
 * sits beside public/ and outside the web root; the system temp dir; and
 * last cache/ beside lib.php, inside the web tree, denied to the web by
 * .htaccess. The first one that accepts a test write wins, memoised per
 * request. Returns '' only if nothing is writable.
 */
function sec_cache_dir(string $name): string {
    static $base = null, $made = [];
    if ($base === null) {
        $base = '';
        $doc = rtrim((string)($_SERVER['DOCUMENT_ROOT'] ?? ''), '/\\');
        $cands = [];
        $cfgDir = trim((string)(sec_cfg()['cache_dir'] ?? ''));
        if ($cfgDir !== '') $cands[] = $cfgDir;
        if ($doc !== '') $cands[] = dirname($doc) . DIRECTORY_SEPARATOR . 'cache';
        $cands[] = dirname(__DIR__, 3) . DIRECTORY_SEPARATOR . 'cache';      // repo root/cache when DOCUMENT_ROOT is unset (CLI)
        $cands[] = rtrim(sys_get_temp_dir(), '/\\');
        $cands[] = __DIR__ . DIRECTORY_SEPARATOR . 'cache';
        foreach (array_unique($cands) as $c) {
            if (!is_dir($c)) @mkdir($c, 0700, true);
            if (!is_dir($c)) continue;
            $probe = $c . DIRECTORY_SEPARATOR . '.pw-write-probe-' . getmypid();
            if (@file_put_contents($probe, '1') !== false) { @unlink($probe); $base = $c; break; }
        }
        if ($base !== '' && $base === __DIR__ . DIRECTORY_SEPARATOR . 'cache' && !is_file($base . '/.htaccess')) {
            @file_put_contents($base . '/.htaccess', "Require all denied\nDeny from all\n");
        }
    }
    if ($base === '') return '';
    $dir = $base . DIRECTORY_SEPARATOR . $name;
    if (!isset($made[$dir])) { if (!is_dir($dir)) @mkdir($dir, 0700, true); $made[$dir] = true; }
    return $dir;
}

/** Cached PDO, or null. Short timeout so a dead DB cannot hang the page. */
function sec_db(): ?PDO {
    static $pdo = false;              // false = not tried, null = tried & failed
    if ($pdo !== false) return $pdo;
    $c = sec_cfg();
    if ($c['db_dsn'] === '') { return $pdo = null; }
    try {
        $pdo = new PDO($c['db_dsn'], $c['db_user'], $c['db_pass'], [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_TIMEOUT            => 2,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,
        ]);
    } catch (\Throwable $e) {
        $pdo = null;
    }
    return $pdo;
}

/**
 * Resolve the client IP, honouring Cloudflare only when we've opted in.
 *
 * client-IP header is believed only when the socket peer (REMOTE_ADDR) is one
 * of the CDN's own edge addresses (sec_cdn_ranges()). A request that reaches
 * the origin directly, header and all, used to be able to name any address it
 * liked: it then logged, scored, blocked and passed challenges as that address.
 * Now such a request is simply its socket address. Behind the CDN nothing
 * changes: the peer is an edge, so the header is trusted exactly as before.
 * No CDN ranges at all (the public build with 'cdn_ranges' left empty) = no
 * edge is recognised, so the header is never trusted; see sec_never_block().
 */
function sec_client_ip(array $srv): string {
    $c = sec_cfg();
    $peer = trim((string)($srv['REMOTE_ADDR'] ?? ''));
    if (!filter_var($peer, FILTER_VALIDATE_IP)) $peer = '';
    if (!empty($c['behind_cloudflare']) && !empty($srv[(string)($c['edge_ip_header'] ?? '')]) && $peer !== '' && sec_ip_is_cdn($peer)) {
        $ip = trim((string)$srv[(string)($c['edge_ip_header'] ?? '')]);
        if (filter_var($ip, FILTER_VALIDATE_IP)) return $ip;
    }
    return $peer;
}

/**
 * Request fingerprint — a short, stable hash of the headers a client keeps
 * constant even while it rotates IPs (UA + the three Accept headers). It is
 * NOT a tracking cookie and holds nothing personal: just the shape of the
 * client's HTTP stack. Grouping hostile hits by fp collapses an IP-rotating
 * campaign into one, and the group's hits ÷ timespan is its velocity.
 * Returns a 12-char hex, or null when there is nothing to fingerprint.
 */
function sec_fingerprint(array $srv): ?string {
    $parts = [
        $srv['HTTP_USER_AGENT']      ?? '',
        $srv['HTTP_ACCEPT']          ?? '',
        $srv['HTTP_ACCEPT_LANGUAGE'] ?? '',
        $srv['HTTP_ACCEPT_ENCODING'] ?? '',
    ];
    if (trim(implode('', $parts)) === '') return null;   // no headers = nothing to hash
    return substr(sha1(implode("\x1f", $parts)), 0, 12);
}

/**
 * Signature scan — DEFENSIVE pattern tagging only. We flag requests that
 * carry the shapes of common web attacks so they surface on the dashboard.
 * This never rewrites or executes anything; it reads the request and labels
 * it. Keep the patterns broad but cheap (one preg per group).
 */
function sec_flags(array $ctx): array {
    $flags = [];
    $hay = strtolower(
        ($ctx['uri'] ?? '') . ' ' . ($ctx['qs'] ?? '') . ' ' .
        ($ctx['referer'] ?? '') . ' ' . rawurldecode($ctx['qs'] ?? '')
    );
    $ua = strtolower($ctx['ua'] ?? '');

    // Each of the four injection patterns below is an example that config.php
    // can replace ('sqli_re', 'xss_re', 'traversal_re', 'cmdi_re'); the literal
    // here is the default and the fallback when a configured one is broken
    // (see sec_re_hit()). Tune them to your own traffic.
    // SQL injection shapes
    if (sec_re_hit('sqli_re', '/(\bunion\b[\s\/*+]{1,20}(?:all[\s\/*+]{1,20})?select\b|\bwaitfor\s+delay\b|\bpg_sleep\s*\(|\bextractvalue\s*\(|\bupdatexml\s*\(|\bselect\b.{1,40}\bfrom\s+(?:mysql|pg_catalog|sys)\b)/i', $hay))
        $flags[] = 'sqli';
    // XSS / HTML injection shapes
    if (sec_re_hit('xss_re', '/(<\s*script\b|<\s*svg[^>]{0,80}\bon[a-z]{3,12}\s*=|<\s*iframe\b|\bon(?:mouseover|focus|error)\s*=|javascript\s*:|vbscript\s*:)/i', $hay))
        $flags[] = 'xss';
    // Path traversal / local file
    if (sec_re_hit('traversal_re', '/((?:\.\.[\/\\\\]){2,}|%2e%2e%2f|\/etc\/(?:shadow|hosts|passwd)|\bwin\.ini\b|expect:\/\/|zip:\/\/)/i', $hay))
        $flags[] = 'traversal';
    // Command injection shapes
    if (sec_re_hit('cmdi_re', '/(\|\|?\s*(?:id|whoami|uname)\b|&&\s*(?:id|whoami|uname)\b|\$\{IFS\}|;\s*(?:ping|nslookup|python3?|perl)\s)/i', $hay))
        $flags[] = 'cmdi';
    // Scanner / tooling user-agents (known offensive-scan signatures)
    if ($ua === '' )
        $flags[] = 'noua';
    elseif (preg_match((string)(sec_cfg()['scanner_ua_re'] ?? '') ?: '/(sqlmap|nikto|nmap)/i', $ua))   // example list; set scanner_ua_re
        $flags[] = 'scanner';
    // Probing for things we don't run (WordPress/env/git are classic sweeps).
    // Paths under probe_allow are ours (e.g. a /vendor/ folder served on
    // purpose) and must never count as a probe, or real visitors get flagged.
    $allowed = false;
    foreach ((array)(sec_cfg()['probe_allow'] ?? []) as $pre) {
        if ($pre !== '' && str_starts_with((string)($ctx['uri'] ?? ''), $pre)) { $allowed = true; break; }
    }
    if (!$allowed && preg_match((string)(sec_cfg()['probe_re'] ?? '') ?: '#(wp-login|/\.env|/\.git)#i', $hay))   // example list; set probe_re
        $flags[] = 'probe';

    return $flags;
}

/**
 * Match $hay against the pattern configured under $key, or $default when none is set. A configured
 * pattern that does not compile, or fails on this input (backtrack limit,
 * bad UTF-8), quietly falls back to $default: a typo in config.php must never
 * switch detection off, and never print a warning onto someone's page.
 */
function sec_re_hit(string $key, string $default, string $hay): bool {
    $re = sec_cfg()[$key] ?? null;
    if (is_string($re) && $re !== '' && $re !== $default) {
        try {
            $r = @preg_match($re, $hay);
            if ($r !== false && preg_last_error() === PREG_NO_ERROR) return $r === 1;
        } catch (\Throwable $e) {}
        error_clear_last();
    }
    return preg_match($default, $hay) === 1;
}

/**
 * The score at or over which a request counts as "hostile" on the dashboards
 * (devices, intel, sites, views, the day view): config 'hostile_min_score'
 * (example default 20). Clamped 5..100
 * like the dashboards' own ?thr= filter, and always an int, so it is safe to
 * bind or concatenate into SQL.
 */
function sec_hostile_min(): int {
    return max(5, min(100, (int)(sec_cfg()['hostile_min_score'] ?? 20)));
}

/**
 * "Validated attacker" (tier 2), shared by the payload layers
 * (payloads.php, not in this release) and the retaliation budget
 * (retaliation.php, not in this release). Factored out
 * of sec_pl_validate() so both read ONE definition instead of two copies.
 * An identity (fingerprint, or IP when there is none) is validated when
 * sec_events holds, for it:
 *   - at least SEC_ATTACKER_HOSTILE_N rows scoring >= sec_hostile_min() in
 *     the last payload_window_min minutes, OR
 *   - any row in the last 24 h flagged decoy or honey (and scored, so a
 *     trusted client's own decoy test never counts);
 *   - AND, for a fingerprint with payload_fp_needs_ip on, one of those rows
 *     came from the IP in question (a stock browser's fp is shared by many).
 * The SQL that counts the rows lives with each caller (one identity per
 * request there, every identity at once here); these are the parts they share.
 */
const SEC_ATTACKER_HOSTILE_N = 3;

/** ['window_min' => 5..1440, 'min' => hostile score line, 'fp_needs_ip' => bool]. */
function sec_attacker_cfg(): array {
    $c = sec_cfg();
    return [
        'window_min'  => max(5, min(1440, (int)($c['payload_window_min'] ?? 60))),
        'min'         => sec_hostile_min(),
        'fp_needs_ip' => !empty($c['payload_fp_needs_ip'] ?? true),
    ];
}

/** SQL truth value for a sec_events row that tripped a decoy or honey site. No placeholders. */
function sec_attacker_bait_sql(): string {
    return "(score > 0 AND (FIND_IN_SET('decoy', COALESCE(flags,'')) > 0 OR FIND_IN_SET('honey', COALESCE(flags,'')) > 0))";
}

/**
 * The verdict from the counts. $fromIp: how many of the hostile/bait rows came
 * from the request's own IP, or null when that is not asked (an IP identity,
 * or payload_fp_needs_ip off).
 */
function sec_attacker_verdict(int $hostile, int $bait, ?int $fromIp = null): bool {
    $hit = $hostile >= SEC_ATTACKER_HOSTILE_N || $bait > 0;
    if ($hit && $fromIp !== null && $fromIp <= 0) $hit = false;
    return $hit;
}

/** Turn flags + response status into a 0..100 hostility score. */
function sec_score(array $flags, ?int $status): int {
    // 'decoy' = asked for a bait file nobody legitimate requests: near-certain.
    // 'blocked' / 'tarpit' are bookkeeping flags on refused requests: no score.
    $w = (array)(sec_cfg()['score_weights'] ?? []) + ['sqli'=>50,'cmdi'=>50,'traversal'=>40,'xss'=>30,'scanner'=>30,'probe'=>20,'noua'=>5,
          'decoy'=>80,'honey'=>80,'blocked'=>0,'tarpit'=>0,'challenged'=>0,'would_challenge'=>0,
          // Payload layers (payloads.php, not in this release): bookkeeping
          // only, so the row shows what happened; the client was already tier 2.
          'payload_harvest'=>0,'payload_slow'=>0,'payload_leak'=>0,
          // Retaliation (retaliation.php, not in this release): bookkeeping
          // only. 'budget' = refused over its per-minute budget, 'budget_would'
          // = would have been (observe mode), 'suspect' = challenged as suspect.
          'budget'=>0,'budget_would'=>0,'suspect'=>0,
          // Gate sites: bookkeeping only. A block scoped
          // to a site that is still in monitor mode would have refused this.
          'site_would_block'=>0];
    // 'feed:*' = the IP is on a public reputation list (sec/feeds.php):
    // a prior, so a first contact from a listed address is not scored clean.
    if (function_exists('sec_feed_weights')) $w += sec_feed_weights();
    else $w += ['feed:drop'=>25,'feed:abuseipdb'=>25,'feed:tor'=>5,'feed:custom'=>15];
    $s = 0;
    foreach ($flags as $f) $s += $w[$f] ?? 0;
    if ($status !== null) {
        if ($status === 404) $s += 1;      // one 404 is nothing; many add up in rollup
        elseif ($status >= 500) $s += 3;   // we made them error
        elseif ($status === 403) $s += 1;
    }
    return max(0, min(100, $s));
}

/** Enforce-mode only: is this IP on an active blocklist row? */
function sec_blocked(PDO $db, string $ip): ?array {
    // Gate sites: the gate needs the row's scope and site so a block scoped
    // to a gate site that is still in monitor mode is recorded, not enforced
    // (seclog.php). On a database without the scope and site_id columns this
    // falls back to the old query and every row behaves as it always did.
    static $scoped = true;
    if ($scoped) {
        try {
            $q = $db->prepare(
                'SELECT ip_str, mode, scope, site_id FROM sec_blocklist
                  WHERE ip_str = ? AND (expires IS NULL OR expires > NOW(3)) LIMIT 1');
            $q->execute([$ip]);
            $row = $q->fetch();
            return $row ?: null;
        } catch (\PDOException $e) {
            if (($e->getCode() ?? '') !== '42S22') throw $e;   // only "unknown column"
            $scoped = false;
        }
    }
    $q = $db->prepare(
        'SELECT ip_str, mode FROM sec_blocklist
          WHERE ip_str = ? AND (expires IS NULL OR expires > NOW(3)) LIMIT 1');
    $q->execute([$ip]);
    $row = $q->fetch();
    return $row ?: null;
}

/** Insert one event. Fully prepared; silently no-ops if the DB is unavailable. */
function sec_record(array $ctx): void {
    $db = sec_db();
    if (!$db) return;
    $cut = static fn(?string $v, int $n) => $v === null ? null : mb_substr($v, 0, $n);
    $ipPacked = ($ctx['ip'] ?? '') !== '' ? @inet_pton($ctx['ip']) : null;

    // Two optional column sets, each added by a later schema change and each
    // able to be absent on a partly-loaded database: fp and the geo columns
    // city/region/lat/lon. Build the insert from the
    // ones that are on, and on an "unknown column" error (SQLSTATE 42S22) drop
    // one set and retry — fp first, then geo — so a request is never lost to a
    // column gap. Loading hub/schema/schema.sql creates both, so in
    // a normal install both columns exist and this never degrades; the fallback only
    // covers a partial-migration database, and $wide/$hasFp are per-process so
    // a fresh worker re-probes.
    static $wide = true, $hasFp = true;
    $geo = $wide && (($ctx['lat'] ?? null) !== null || ($ctx['city'] ?? null) !== null || ($ctx['region'] ?? null) !== null);
    // Gate sites: a third optional column, site_id, set only when the request
    // belongs to a gate site. NULL = this hub's own traffic, exactly like
    // every row before it. It is dropped first on "unknown column", so the
    // request is still logged on a database without that column.
    static $hasSite = true;
    $site = $hasSite && isset($ctx['site_id']) && (int)$ctx['site_id'] > 1;

    $bind = function (PDOStatement $st, bool $geo, bool $fp, bool $site = false) use ($ctx, $cut, $ipPacked) {
        $st->bindValue(':ip',      $ipPacked !== false ? $ipPacked : null, PDO::PARAM_LOB);
        $st->bindValue(':ip_str',  $cut($ctx['ip'] ?: null, 45));
        $st->bindValue(':country', $cut($ctx['country'] ?: null, 2));
        $st->bindValue(':cf_ray',  $cut($ctx['cf_ray'] ?: null, 32));
        $st->bindValue(':method',  $cut($ctx['method'] ?: null, 8));
        $st->bindValue(':host',    $cut($ctx['host'] ?: null, 128));
        $st->bindValue(':uri',     $cut($ctx['uri'] ?: null, 512));
        $st->bindValue(':qs',      $cut($ctx['qs'] ?: null, 768));
        $st->bindValue(':referer', $cut($ctx['referer'] ?: null, 512));
        $st->bindValue(':ua',      $cut($ctx['ua'] ?: null, 512));
        $st->bindValue(':status',  $ctx['status'] ?? null, $ctx['status'] === null ? PDO::PARAM_NULL : PDO::PARAM_INT);
        $st->bindValue(':dur_ms',  $ctx['dur_ms'] ?? null, $ctx['dur_ms'] === null ? PDO::PARAM_NULL : PDO::PARAM_INT);
        $st->bindValue(':score',   (int)($ctx['score'] ?? 0), PDO::PARAM_INT);
        $st->bindValue(':flags',   $cut($ctx['flags'] ?: null, 255));
        $st->bindValue(':sid',     $cut($ctx['sid'] ?: null, 64));
        if ($geo) {
            $st->bindValue(':city',   $cut($ctx['city'] ?: null, 64));
            $st->bindValue(':region', $cut($ctx['region'] ?: null, 64));
            $st->bindValue(':lat',    $ctx['lat'] === null ? null : (string)round((float)$ctx['lat'], 4));
            $st->bindValue(':lon',    $ctx['lon'] === null ? null : (string)round((float)$ctx['lon'], 4));
        }
        if ($fp) $st->bindValue(':fp', $cut($ctx['fp'] ?? null, 12));
        if ($site) $st->bindValue(':site_id', (int)$ctx['site_id'], PDO::PARAM_INT);
    };

    $baseCols = 'ts, ip, ip_str, country, cf_ray, method, host, uri, qs, referer, ua, status, dur_ms, score, flags, sid';
    $baseVals = 'NOW(3), :ip, :ip_str, :country, :cf_ray, :method, :host, :uri, :qs, :referer, :ua, :status, :dur_ms, :score, :flags, :sid';
    for (;;) {
        $cols = $baseCols; $vals = $baseVals;
        if ($geo)   { $cols .= ', city, region, lat, lon'; $vals .= ', :city, :region, :lat, :lon'; }
        if ($hasFp) { $cols .= ', fp';                     $vals .= ', :fp'; }
        if ($site)  { $cols .= ', site_id';                $vals .= ', :site_id'; }
        try {
            $st = $db->prepare("INSERT INTO sec_events ($cols) VALUES ($vals)");
            $bind($st, $geo, $hasFp, $site);
            $st->execute();
            return;
        } catch (\PDOException $e) {
            if (($e->getCode() ?? '') !== '42S22') throw $e;   // only "unknown column"
            if ($site)      { $site = false; $hasSite = false; } // drop site_id (an older schema), retry
            elseif ($hasFp) { $hasFp = false; }                // drop fp, retry
            elseif ($geo)   { $wide = false; $geo = false; }   // then drop geo, retry
            else            throw $e;                           // base is already minimal
        }
    }
}

/* =====================================================================
 * v3 — blocking helpers, tarpit, decoy hook, Cloudflare edge push.
 * Everything below fails soft: a Cloudflare outage or a full tarpit never
 * breaks a block, and a block never breaks a page.
 * ===================================================================== */

/** Is $ip inside $cidr ("203.0.113.7", "203.0.113.0/24", "2001:db8:1:2::/64")? */
function sec_ip_in_cidr(string $ip, string $cidr): bool {
    $cidr = trim($cidr);
    if ($cidr === '') return false;
    if (strpos($cidr, '/') === false) return $ip === $cidr;
    [$net, $bits] = explode('/', $cidr, 2);
    $a = @inet_pton($ip); $b = @inet_pton($net);
    if ($a === false || $b === false || strlen($a) !== strlen($b)) return false;
    $bits = (int)$bits; $max = strlen($a) * 8;
    if ($bits < 0 || $bits > $max) return false;
    $full = intdiv($bits, 8); $rem = $bits % 8;
    if ($full && substr($a, 0, $full) !== substr($b, 0, $full)) return false;
    if ($rem === 0) return true;
    $mask = (0xFF << (8 - $rem)) & 0xFF;
    return ((ord($a[$full]) ^ ord($b[$full])) & $mask) === 0;
}

/**
 * Is this one of our own IPs (never blocked, never tarpitted)? Entries in
 * trusted_ips may be single addresses or CIDR ranges — use a /64 for a home
 * IPv6 connection, whose last 64 bits rotate (privacy extensions).
 */
/**
 * The VPN's own address space (the VPN control server hands out 100.64.0.0/10 and the Tailscale
 * ULA range). A request from one of these is one of the owner's or crew's devices over the
 * VPN — once Sentinel runs on the server those reach it directly — so it is never scored
 * into a block, tarpitted, pushed to Cloudflare or reported to AbuseIPDB.
 */
const SEC_VPN_RANGES = ['100.64.0.0/10', 'fd7a:115c:a1e0::/48'];

function sec_is_trusted(string $ip): bool {
    if ($ip === '') return false;
    foreach (SEC_VPN_RANGES as $t) {
        if (sec_ip_in_cidr($ip, $t)) return true;
    }
    foreach ((array)(sec_cfg()['trusted_ips'] ?? []) as $t) {
        if (sec_ip_in_cidr($ip, (string)$t)) return true;
    }
    foreach (sec_trusted_nets() as $t) {
        if (sec_ip_in_cidr($ip, (string)($t['cidr'] ?? ''))) return true;
    }
    return false;
}

/**
 * Cloudflare's own address space (published at cloudflare.com/ips, 2026-10).
 * With behind_cloudflare on, a request only shows one of these as its client
 * when it comes FROM Cloudflare infrastructure: a Cloudflare Worker's outbound
 * fetch (2a06:98c0:3600::/48 and friends) or a WARP VPN user (104.28.x).
 * Those addresses are shared by thousands of Workers and WARP users, so a
 * block on one shuts out every one of them — including your own Workers —
 * while the scanner just moves on. They are logged as
 * usual but never blocked, at the origin or at the edge. Extra ranges can be
 * added with 'never_block' in config.php.
 */
const SEC_CLOUDFLARE_RANGES = [];   // the CDN's published ranges go in config 'cdn_ranges'

/**
 * believes, and addresses in them are never blocked.
 */
function sec_cdn_ranges(): array {
    static $list = null;
    if ($list === null) {
        $list = [];
        foreach (array_merge(SEC_CLOUDFLARE_RANGES, (array)(sec_cfg()['cdn_ranges'] ?? [])) as $r) {
            $r = trim((string)$r);
            if ($r !== '') $list[] = $r;
        }
    }
    return $list;
}
/** Is this address one of the CDN's own (an edge, a Worker, a WARP user)? */
function sec_ip_is_cdn(string $ip): bool {
    if ($ip === '') return false;
    foreach (sec_cdn_ranges() as $r) {
        if (sec_ip_in_cidr($ip, $r)) return true;
    }
    return false;
}

/**
 * Shared infrastructure we must never block (the CDN's ranges + config 'never_block').
 * on, no bundled list, 'cdn_ranges' empty) every peer may be an edge shared by
 * thousands of visitors, so nothing is blocked at all rather than guess.
 */
function sec_never_block(string $ip): bool {
    if ($ip === '') return false;
    $cdn = sec_cdn_ranges();
    if (!$cdn && !empty(sec_cfg()['behind_cloudflare'])) return true;
    foreach (array_merge($cdn, (array)(sec_cfg()['never_block'] ?? [])) as $r) {
        if (sec_ip_in_cidr($ip, (string)$r)) return true;
    }
    return false;
}

/**
 * Runtime settings changed from the admin pages (table sec_settings):
 * small JSON values keyed by name, e.g. the challenge mode. config.php stays the hand-edited layer;
 * these are the switches flipped in a browser. Kept in a 60 s file cache so a
 * public-page request costs no query; sec_setting_set() refreshes it. Any
 * failure (no table yet, no DB) is just "no overrides".
 */
function sec_settings(bool $fresh = false): array {
    static $mem = null;
    if ($mem !== null && !$fresh) return $mem;
    $dir  = sec_cache_dir('pw-sentinel-settings');
    $file = $dir !== '' ? $dir . DIRECTORY_SEPARATOR . 'settings.json' : '';
    if (!$fresh && $file !== '' && is_file($file) && (time() - (int)@filemtime($file)) < 60) {
        $j = json_decode((string)@file_get_contents($file), true);
        if (is_array($j)) return $mem = $j;
    }
    $out = [];
    $db = sec_db();
    if ($db) {
        try {
            foreach ($db->query('SELECT k, v FROM sec_settings')->fetchAll(PDO::FETCH_ASSOC) ?: [] as $r) {
                $v = json_decode((string)$r['v'], true);
                if (json_last_error() === JSON_ERROR_NONE) $out[(string)$r['k']] = $v;
            }
        } catch (\Throwable $e) { $out = []; }
    }
    if ($file !== '') @file_put_contents($file, json_encode($out), LOCK_EX);
    return $mem = $out;
}

/** One setting, or $default when it has never been set. */
function sec_setting(string $k, $default = null) {
    $all = sec_settings();
    return array_key_exists($k, $all) ? $all[$k] : $default;
}

/** Store one setting (any JSON-encodable value; null deletes it). */
function sec_setting_set(string $k, $v, string $by = ''): bool {
    $db = sec_db();
    if (!$db || !preg_match('/^[a-z][a-z0-9_]{0,63}$/', $k)) return false;
    try {
        if ($v === null) $db->prepare('DELETE FROM sec_settings WHERE k = ?')->execute([$k]);
        else $db->prepare('INSERT INTO sec_settings (k, v, updated_by) VALUES (?, ?, ?)
                           ON DUPLICATE KEY UPDATE v = VALUES(v), updated_by = VALUES(updated_by), updated = CURRENT_TIMESTAMP(3)')
                ->execute([$k, json_encode($v, JSON_UNESCAPED_SLASHES), mb_substr($by, 0, 40)]);
    } catch (\Throwable $e) { return false; }
    sec_settings(true);
    return true;
}

/**
 * Networks trusted with the dashboard's "trust this network" button
 * (table sec_trusted). Kept in a 60 s file cache so the
 * per-request trust check costs no query; sec_trust_net()/sec_untrust_net()
 * refresh it. Any failure (no table yet, no DB) is just "none".
 */
function sec_trusted_nets(bool $fresh = false): array {
    static $mem = null;
    if ($mem !== null && !$fresh) return $mem;
    $dir  = sec_cache_dir('pw-sentinel-trust');
    $file = $dir !== '' ? $dir . DIRECTORY_SEPARATOR . 'trusted.json' : '';
    if (!$fresh && $file !== '' && is_file($file) && (time() - (int)@filemtime($file)) < 60) {
        $j = json_decode((string)@file_get_contents($file), true);
        if (is_array($j)) return $mem = $j;
    }
    $rows = [];
    $db = sec_db();
    if ($db) {
        try { $rows = $db->query('SELECT cidr, label, added, added_by FROM sec_trusted ORDER BY added')->fetchAll(PDO::FETCH_ASSOC) ?: []; }
        catch (\Throwable $e) { $rows = []; }
    }
    if ($file !== '') @file_put_contents($file, json_encode($rows), LOCK_EX);
    return $mem = $rows;
}

/** The network one trust click covers: the /64 for IPv6, the address itself for IPv4. */
function sec_trust_cidr(string $ip): ?string {
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) return $ip . '/32';
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) return null;
    $bin = inet_pton($ip);
    if ($bin === false || strlen($bin) !== 16) return null;
    return inet_ntop(substr($bin, 0, 8) . str_repeat("\0", 8)) . '/64';
}

function sec_trust_net(PDO $db, string $cidr, string $label, string $by): bool {
    try {
        $db->prepare('INSERT INTO sec_trusted (cidr, label, added_by) VALUES (?, ?, ?)
                      ON DUPLICATE KEY UPDATE label = VALUES(label), added_by = VALUES(added_by)')
           ->execute([$cidr, mb_substr($label, 0, 120), mb_substr($by, 0, 40)]);
    } catch (\Throwable $e) { return false; }
    sec_trusted_nets(true);
    return true;
}

function sec_untrust_net(PDO $db, string $cidr): bool {
    try { $db->prepare('DELETE FROM sec_trusted WHERE cidr = ?')->execute([$cidr]); }
    catch (\Throwable $e) { return false; }
    sec_trusted_nets(true);
    return true;
}

/*
 * Never block the
 * network one of their enrolled phones checks in from. The Sentinel Android app
 * fetches the blocklist feed from a mobile carrier's addresses whose /64 changes every
 * few days, so the analyst kept recommending blocks on their own phones. A
 * carrier range or a user agent can be borrowed by anyone; a check-in signed
 * with an active device key (hub/device.php -> sec_dev_net_note) can't. So a
 * network is shielded only while an active, non-quarantined device has
 * checked in from it recently: IPv6 /64 for 7 days, an IPv4 address for 24 h
 * (IPv4 is shared and reassigned faster). Only the owner's own devices count
 * (SEC_DEV_SHIELD_OWN: enrolled with the dashboard token, not an invite or a
 * crew key, and not member/guest/quarantine), so a guest can't make its
 * network unblockable. Returns the device's name, or null.
 * Never throws; with no database, or on an older schema, it falls back to
 * sec_fleet_devices.last_ip.
 */
const SEC_DEV_SHIELD_OWN = 'd.status = "active" AND d.invite_id IS NULL AND d.hs_user IS NULL AND (d.trust IS NULL OR d.trust = "trusted")';

function sec_dev_shield(?PDO $db, string $ip): ?string {
    static $memo = [];
    if (!$db || !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) return null;
    $net = sec_trust_cidr($ip);
    if ($net === null) return null;
    if (array_key_exists($net, $memo)) return $memo[$net];
    $hours = str_ends_with($net, '/64') ? 168 : 24;
    $name = null;
    try {
        $st = $db->prepare('SELECT d.name FROM sec_dev_net n JOIN sec_fleet_devices d ON d.id = n.device_id
                             WHERE n.net = ? AND n.last_seen > DATE_SUB(NOW(3), INTERVAL ? HOUR)
                               AND ' . SEC_DEV_SHIELD_OWN . '
                             ORDER BY n.last_seen DESC LIMIT 1');
        $st->execute([$net, $hours]);
        $name = $st->fetchColumn() ?: null;
    } catch (\Throwable $e) {
        // sec_dev_net (090) not there yet: the latest check-in address is all we have.
        try {
            $st = $db->prepare('SELECT d.name, d.last_ip FROM sec_fleet_devices d
                                 WHERE ' . SEC_DEV_SHIELD_OWN . ' AND d.last_ip IS NOT NULL
                                   AND d.last_seen > DATE_SUB(NOW(3), INTERVAL ? HOUR)');
            $st->execute([$hours]);
            foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $d) {
                if (sec_trust_cidr((string)$d['last_ip']) === $net) { $name = (string)$d['name']; break; }
            }
        } catch (\Throwable $e2) { $name = null; }
    }
    return $memo[$net] = $name;
}

/**
 * Put an IP on sec_blocklist (the one place every block goes through:
 * dashboard button, AI apply, auto-apply, decoy trip, sweep autoblock) and
 * mirror it to Cloudflare when cf_push is on. $ttlDays 0 = permanent.
 * Returns false only if the DB write failed.
 */
function sec_block_ip(PDO $db, string $ip, string $reason, int $ttlDays, string $mode = 'block'): bool {
    if (!filter_var($ip, FILTER_VALIDATE_IP) || sec_is_trusted($ip) || sec_never_block($ip)) return false;
    if (sec_dev_shield($db, $ip) !== null) return false;   // an enrolled phone's network
    $reason = mb_substr($reason, 0, 190);
    // 'tarpit' = per-IP tarpit (held + dripped even when the global switch is
    // off); 'challenge' = served the Sentinel Challenge puzzle instead of the
    // page (sec/challenge.php), never refused; anything else is a
    // plain block. On an older schema MySQL rejects the enum value, so we
    // retry as block.
    $mode = in_array($mode, ['tarpit', 'challenge'], true) ? $mode : 'block';
    $sql = $ttlDays > 0
        ? 'INSERT INTO sec_blocklist (ip_str, mode, reason, expires)
           VALUES (?, ?, ?, DATE_ADD(NOW(3), INTERVAL ? DAY))
           ON DUPLICATE KEY UPDATE mode = VALUES(mode), reason = VALUES(reason), expires = VALUES(expires)'
        : 'INSERT INTO sec_blocklist (ip_str, mode, reason, expires)
           VALUES (?, ?, ?, NULL)
           ON DUPLICATE KEY UPDATE mode = VALUES(mode), reason = VALUES(reason), expires = NULL';
    $args = $ttlDays > 0 ? [$ip, $mode, $reason, $ttlDays] : [$ip, $mode, $reason];
    try {
        $db->prepare($sql)->execute($args);
    } catch (\Throwable $e) {
        if ($mode === 'block') return false;
        try { $args[1] = 'block'; $db->prepare($sql)->execute($args); } catch (\Throwable $e2) { return false; }
    }
    // A tarpit or a challenge only works if the request reaches the origin,
    // so those rows stay origin-only; 'block' rows are mirrored to the edge.
    if ($mode !== 'block') sec_cf_push_unblock($db, $ip);   // was it at the edge before? pull it back
    else sec_cf_push_block($db, $ip, $reason);               // best-effort, never throws
    return true;
}

/** Remove an IP from sec_blocklist and from the Cloudflare edge. */
function sec_unblock_ip(PDO $db, string $ip): bool {
    if (!filter_var($ip, FILTER_VALIDATE_IP)) return false;
    try { $db->prepare('DELETE FROM sec_blocklist WHERE ip_str = ?')->execute([$ip]); }
    catch (\Throwable $e) { return false; }
    sec_cf_push_unblock($db, $ip);
    return true;
}

/** Lazy-load the Cloudflare client only when a push is actually wanted. */
function sec_cf_push_block(PDO $db, string $ip, string $note): void {
    if (empty(sec_cfg()['cf_push'])) return;
    try { require_once __DIR__ . '/cloudflare.php'; sec_cf_block($db, $ip, $note); } catch (\Throwable $e) {}
}
function sec_cf_push_unblock(PDO $db, string $ip): void {
    if (empty(sec_cfg()['cf_push'])) return;
    try { require_once __DIR__ . '/cloudflare.php'; sec_cf_unblock($db, $ip); } catch (\Throwable $e) {}
}

/**
 * Decoy hook. A bait page calls this so the request is logged by seclog's
 * shutdown logger with the extra flag(s) merged in (and scored), instead of
 * writing a second row itself. Safe to call when seclog is not installed.
 */
function sec_add_flags(string ...$flags): void {
    $GLOBALS['SEC_EXTRA_FLAGS'] = array_values(array_unique(array_merge(
        (array)($GLOBALS['SEC_EXTRA_FLAGS'] ?? []), $flags)));
}

/**
 * Refuse a blocklisted request. Called by seclog.php in enforce mode.
 *
 * tarpit = false : immediate 429, as before — unless the blocklist row's
 *                  mode is 'tarpit' (per-IP tarpit set by the analyst or the
 *                  dashboard), which tarpits that IP alone.
 * tarpit = true  : hold the connection and drip one byte per tarpit_drip_ms
 *                  for up to tarpit_seconds, so each scanner thread burns its
 *                  timeout on us. Capped at tarpit_max_concurrent slots (file
 *                  locks in the temp dir) so a flood can never pin all of the
 *                  host's PHP workers — when the slots are full we fall back to
 *                  the instant 429. Stops early if the client hangs up.
 * Either way the stop is counted on the blocklist row and the request is
 * logged with flag 'blocked' (+ 'tarpit'). Never returns.
 */
function sec_refuse(PDO $db, string $ip, array &$ctx, ?array $hit = null): void {
    $c = sec_cfg();
    try { $db->prepare('UPDATE sec_blocklist SET hits = hits + 1 WHERE ip_str = ?')->execute([$ip]); }
    catch (\Throwable $e) {}

    $flags = ['blocked'];
    $slot  = null;
    // Global switch, or this row was put on the list in 'tarpit' mode.
    $tar   = !empty($c['tarpit']) || (($hit['mode'] ?? '') === 'tarpit');
    if ($tar) {
        $max = max(1, min(10, (int)($c['tarpit_max_concurrent'] ?? 2)));
        $dir = sec_cache_dir('pw-sentinel-tarpit');
        for ($i = 0; $i < $max; $i++) {
            $fh = @fopen($dir . DIRECTORY_SEPARATOR . "slot$i", 'c');
            if ($fh && @flock($fh, LOCK_EX | LOCK_NB)) { $slot = $fh; break; }
            if ($fh) @fclose($fh);
        }
        if ($slot) $flags[] = 'tarpit';
    }

    if (!headers_sent()) {
        http_response_code(429);
        header('Retry-After: 3600');
        header('Content-Type: text/plain; charset=utf-8');
        header('Cache-Control: no-store');
        header('X-Accel-Buffering: no');
    }
    $ctx['status'] = 429;
    sec_add_flags(...$flags);

    if ($slot) {
        ignore_user_abort(false);
        @ini_set('zlib.output_compression', '0');
        while (ob_get_level()) { @ob_end_flush(); }
        $secs = max(1, min(90, (int)($c['tarpit_seconds'] ?? 15)));   // < Cloudflare's 100 s origin limit
        $step = max(100, min(5000, (int)($c['tarpit_drip_ms'] ?? 500)));
        @set_time_limit($secs + 10);
        $end = microtime(true) + $secs;
        echo "Too many requests";
        @flush();
        while (microtime(true) < $end) {
            usleep($step * 1000);
            echo ".";
            @flush();
            if (connection_aborted()) break;
        }
        echo "\n";
        @flock($slot, LOCK_UN); @fclose($slot);
    } else {
        echo "Too many requests.\n";
    }
    exit;
}

/* =====================================================================
 * Gate sites.
 *
 * Other domains can be served from THIS web root with no code of their own:
 * a front-door proxy forwards e.g. shop.example.com (and any shop domains it
 * hosts for others) to this site, and store.example.net can be an Apache
 * vhost on the same root. This gate already sees and judges every one of
 * those requests, so a second agent would judge them twice. Instead a
 * sec_sites row with gate = 1 says
 * "this site is fed by this server's own gate": each request is attributed
 * to at most one such site by its host, stored once in sec_events with that
 * site_id, and judged once. Fail-soft throughout: no table, no column, no
 * rows = no attribution = exactly what the gate did before.
 * ===================================================================== */

/** Did this request come through one of our own front doors? Apache sets env pw_front (REDIRECT_pw_front
 *  after an internal rewrite) when a request carries the front door's secret header. */
function sec_front_trusted(array $srv): bool {
    foreach (['pw_front', 'REDIRECT_pw_front', 'REDIRECT_REDIRECT_pw_front'] as $k) {
        if (!empty($srv[$k])) return true;
    }
    return false;
}

/** A host as the gate compares it: lower case, no port, no trailing dot. '' when it is not a hostname. */
function sec_gate_norm_host(?string $h): string {
    $h = (string)preg_replace('/:\d+$/', '', strtolower(trim((string)$h)));
    return preg_match('/^[a-z0-9.-]{1,190}$/', $h) ? rtrim($h, '.') : '';
}

/**
 * The hosts of one sec_sites.hosts value ("a.com, www.a.com"), normalised.
 * The token '@maker-domains' is kept as is: it marks the site that owns the
 * shop domains a front door forwards without listing them here (they come
 * and go without anyone editing Sentinel).
 */
function sec_gate_hosts(?string $hosts): array {
    $out = [];
    foreach (preg_split('/[\s,;]+/', strtolower((string)$hosts), -1, PREG_SPLIT_NO_EMPTY) ?: [] as $h) {
        if ($h === '@maker-domains') { $out[] = $h; continue; }
        $h = sec_gate_norm_host($h);
        if ($h !== '') $out[] = $h;
    }
    return array_values(array_unique($out));
}

/**
 * The gate sites, plus row 1 (this hub) so its own hosts are never handed to
 * a gate site. [] on any failure, which means "attribute nothing". 60 s file
 * cache like sec_settings(); sites.php passes $fresh after every change.
 */
function sec_gate_sites(bool $fresh = false): array {
    static $mem = null;
    if ($mem !== null && !$fresh) return $mem;
    $dir  = sec_cache_dir('pw-sentinel-gate-sites');
    $file = $dir !== '' ? $dir . DIRECTORY_SEPARATOR . 'gate-sites.json' : '';
    if (!$fresh && $file !== '' && is_file($file) && (time() - (int)@filemtime($file)) < 60) {
        $j = json_decode((string)@file_get_contents($file), true);
        if (is_array($j)) return $mem = $j;
    }
    $out = [];
    $db = sec_db();
    if ($db) {
        try {
            $rows = $db->query("SELECT id, slug, hosts, enforce, gate FROM sec_sites
                                 WHERE id = 1 OR (gate = 1 AND status = 'active' AND kind = 'site')
                                 ORDER BY id")->fetchAll(PDO::FETCH_ASSOC) ?: [];
            foreach ($rows as $r) {
                $out[] = ['id' => (int)$r['id'], 'slug' => (string)$r['slug'],
                          'gate' => (int)$r['gate'] === 1 && (int)$r['id'] !== 1,
                          'enforce' => (int)$r['enforce'] === 1, 'hosts' => sec_gate_hosts($r['hosts'])];
            }
        } catch (\Throwable $e) { $out = []; }   // an older schema (no gate column) or no table: nothing is attributed
    }
    if ($file !== '') @file_put_contents($file, json_encode($out), LOCK_EX);
    return $mem = $out;
}

/**
 * Which gate site does a request belong to? Pure, so it can be tested.
 *   $rawHost   the Host header Apache answered (a vhost such as
 *              store.example.net comes in this way)
 *   $frontHost X-PW-Front-Host, ONLY when the request carried the front-door
 *              secret ('' otherwise); a front door sends this hub's own Host
 *              and the visitor's host (e.g. shop.example.com) in this header
 * Returns ['site' => gate row or null, 'host' => the host to log, or null to
 * keep the raw Host header as before]. Rules, in order:
 *   1. the raw Host names a gate site: that site (a header cannot move a
 *      request away from the vhost it really reached);
 *   2. a trusted front host named by a gate site: that site; named by row 1
 *      (this hub itself): no gate site;
 *   3. any other trusted front host: the gate site holding '@maker-domains'
 *      (only the shop-domains front door forwards hosts nobody listed);
 *   4. otherwise none: this hub's own traffic, as before.
 */
function sec_gate_match(string $rawHost, string $frontHost, array $sites): array {
    $find = static function (string $h) use ($sites): ?array {
        if ($h === '') return null;
        foreach ($sites as $s) if (in_array($h, (array)($s['hosts'] ?? []), true)) return $s;
        return null;
    };
    $s = $find(sec_gate_norm_host($rawHost));
    if ($s && !empty($s['gate'])) return ['site' => $s, 'host' => null];
    $front = sec_gate_norm_host($frontHost);
    if ($front === '') return ['site' => null, 'host' => null];
    $s = $find($front);
    if ($s) return !empty($s['gate']) ? ['site' => $s, 'host' => $front] : ['site' => null, 'host' => null];
    foreach ($sites as $s) {
        if (!empty($s['gate']) && in_array('@maker-domains', (array)($s['hosts'] ?? []), true)) return ['site' => $s, 'host' => $front];
    }
    return ['site' => null, 'host' => null];
}

/** sec_gate_match() for this request, memoised. ['site' => row|null, 'host' => string|null]. */
function sec_gate_site(array $srv): array {
    static $memo = null;
    if ($memo !== null) return $memo;
    $sites = sec_gate_sites();
    $front = sec_front_trusted($srv) ? (string)($srv['HTTP_X_PW_FRONT_HOST'] ?? '') : '';
    return $memo = $sites ? sec_gate_match((string)($srv['HTTP_HOST'] ?? ''), $front, $sites) : ['site' => null, 'host' => null];
}

/**
 * Should a blocklist hit be enforced on this request? Only a block scoped to
 * a GATE site is decided here; every other row (fleet-wide, scoped to this
 * hub, scoped to an agent site) returns 'enforce', which is what the gate did
 * with it before 088. For a gate-site row:
 *   the request belongs to another site -> 'skip'    (that site's business)
 *   that site, still in monitor         -> 'monitor' (flag 'site_would_block')
 *   that site, in enforce               -> 'enforce'
 * Pure: $site is sec_gate_site()['site'], $sites is sec_gate_sites().
 */
function sec_gate_block_verdict(array $hit, ?array $site, array $sites): string {
    if (($hit['scope'] ?? 'all') !== 'site') return 'enforce';
    $owner = null;
    foreach ($sites as $s) {
        if (!empty($s['gate']) && (int)$s['id'] === (int)($hit['site_id'] ?? 0)) { $owner = $s; break; }
    }
    if ($owner === null) return 'enforce';
    if ($site === null || (int)$site['id'] !== (int)$owner['id']) return 'skip';
    return !empty($owner['enforce']) ? 'enforce' : 'monitor';
}

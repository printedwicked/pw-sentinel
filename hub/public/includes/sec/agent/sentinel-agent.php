<?php
/**
 * PW Sentinel agent — a thin sensor for servers that report to a Sentinel hub.
 *
 * WHAT IT DOES
 *   - sees every PHP request on this server (loaded as auto_prepend_file)
 *   - at the end of the request, writes one line of request facts to a local
 *     spool: time, ip, method, host, path, query, referer, user-agent, status,
 *     duration, a header-shape fingerprint
 *   - every few seconds (whichever request happens to be running) ships the
 *     spool to the hub over HTTPS, and pulls a SIGNED block policy back
 *   - in enforce mode, refuses (429) IPs on that policy — and only then
 *
 * WHAT IT DOES NOT DO
 *   - no attack detection, no scoring, no tarpit logic, no analyst. The hub
 *     does all of that and keeps it. Read this file top to bottom: it is a
 *     log shipper with a deny list.
 *   - never listens, never accepts a connection, never runs anything the hub
 *     sends. The policy is a list of IP addresses and nothing else.
 *   - never breaks the site. Everything is wrapped; any failure means the
 *     request proceeds as if the agent were not installed (FAIL OPEN).
 *     No hub = the site is simply not watched.
 *
 * SAFETY CAPS (applied on this side, whatever the hub says)
 *   - the policy must verify (Ed25519 with hub_pubkey; HMAC fallback) or it
 *     is ignored
 *   - a policy older than its max_age is not enforced (hub down = no blocks)
 *   - private / loopback / link-local addresses and trusted_ips are never
 *     refused
 *   - at most max_blocks entries are honoured
 *   - enforce needs BOTH this config ('mode' => 'enforce') AND the hub's
 *     per-site enforce switch; either side alone is observe
 *
 * INSTALL
 *   1. copy this folder somewhere the PHP user can read, ideally outside the
 *      web root; copy sentinel-agent.config.sample.php to
 *      sentinel-agent.config.php and fill in hub_url / site_key / hub_pubkey
 *      (the Sites page on the hub prints the whole file for you)
 *   2. php.ini / .user.ini / php-fpm pool / .htaccess php_value:
 *        auto_prepend_file = /path/to/sentinel-agent/sentinel-agent.php
 *   3. watch the site appear on the hub's Sites page on the first request
 *
 * Needs PHP 7.2+, allow_url_fopen (or curl), and a writable spool dir
 * (config 'spool_dir', else the system temp dir). sodium is optional.
 */

if (PHP_SAPI === 'cli' || defined('PWS_AGENT')) return;
define('PWS_AGENT', 1);
define('PWS_AGENT_VER', '1.0.0');

(function () {
    try {
        /* ---- config -------------------------------------------------------- */
        // Per-site config lives next to the STUB that included us (PWS_BASE),
        // not next to this shared file. Falls back to __DIR__ for a classic
        // single-folder install.
        $base = defined('PWS_BASE') ? PWS_BASE : __DIR__;
        $cf = $base . '/sentinel-agent.config.php';
        if (!is_file($cf)) return;
        $c = (include $cf);
        if (!is_array($c)) return;
        $c += [
            'hub_url' => '', 'site_key' => '', 'hub_pubkey' => '', 'mode' => 'observe',
            'trusted_ips' => [], 'skip_prefix' => [], 'strip_query' => false, 'anon_ip' => false,
            'spool_dir' => '', 'behind_proxy' => false, 'proxy_header' => 'HTTP_X_FORWARDED_FOR',
            'flush_s' => 10, 'flush_n' => 50, 'policy_s' => 60, 'max_blocks' => 1000,
            'timeout' => 2, 'max_spool_files' => 50,
        ];
        if ($c['hub_url'] === '' || $c['site_key'] === '') return;
        // hub must be https (plain http only to localhost, for a test rig)
        if (!preg_match('#^https://[^/\s]+/.*#', $c['hub_url']) && !preg_match('#^http://(127\.0\.0\.1|localhost)(:\d+)?/#', $c['hub_url'])) return;
        $c['hub_url'] = rtrim($c['hub_url'], '/') . '/';

        $srv = $_SERVER;
        $uriFull = isset($srv['REQUEST_URI']) ? $srv['REQUEST_URI'] : '';
        $path = parse_url($uriFull, PHP_URL_PATH);
        if (!is_string($path)) $path = $uriFull;
        foreach ((array)$c['skip_prefix'] as $pre) {
            if ($pre !== '' && strpos($path, $pre) === 0) return;
        }

        /* ---- spool dir ----------------------------------------------------- */
        $dir = pws_dir($c);
        if ($dir === '') return;

        /* ---- who is this ---------------------------------------------------- */
        $ip = pws_client_ip($c, $srv);
        $trusted = pws_trusted($ip, (array)$c['trusted_ips']);

        /* ---- enforce (before the page runs) --------------------------------- */
        if ($c['mode'] === 'enforce' && !$trusted && $ip !== '' && !pws_is_private($ip)) {
            $pol = pws_policy_load($dir, $c);
            if ($pol !== null && !empty($pol['enforce'])) {
                $hit = pws_policy_hit($pol, $ip, (int)$c['max_blocks']);
                if ($hit !== null) {
                    pws_refuse($dir, $c, $srv, $ip, $hit, isset($pol['tarpit_s']) ? (int)$pol['tarpit_s'] : 0);   // never returns
                }
            }
        }

        /* ---- record at shutdown --------------------------------------------- */
        $t0 = microtime(true);
        register_shutdown_function(function () use ($c, $dir, $srv, $ip, $path, $t0) {
            try {
                if (function_exists('fastcgi_finish_request')) fastcgi_finish_request();
                $ev = pws_event($c, $srv, $ip, $path, $t0, http_response_code());
                pws_spool_append($dir, $ev);
                pws_maybe_flush($dir, $c);
                pws_maybe_policy($dir, $c);
            } catch (\Throwable $e) {}
        });
    } catch (\Throwable $e) {
        // behave as if not installed
    }
})();

/* ===================================================================== helpers */

function pws_dir(array $c): string {
    static $d = null;
    if ($d !== null) return $d;
    $d = '';
    $cands = [];
    if ($c['spool_dir'] !== '') $cands[] = rtrim($c['spool_dir'], '/\\');
    $cands[] = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'pw-sentinel-agent';
    foreach ($cands as $x) {
        if (!is_dir($x)) @mkdir($x, 0700, true);
        if (!is_dir($x)) continue;
        $p = $x . DIRECTORY_SEPARATOR . '.probe-' . getmypid();
        if (@file_put_contents($p, '1') !== false) { @unlink($p); $d = $x; break; }
    }
    return $d;
}

function pws_client_ip(array $c, array $srv): string {
    if (!empty($c['behind_proxy'])) {
        $h = (string)$c['proxy_header'];
        if (!empty($srv[$h])) {
            // X-Forwarded-For: first address is the client (only trust this behind YOUR proxy)
            $first = trim(explode(',', (string)$srv[$h])[0]);
            if (filter_var($first, FILTER_VALIDATE_IP)) return $first;
        }
    }
    $ip = isset($srv['REMOTE_ADDR']) ? (string)$srv['REMOTE_ADDR'] : '';
    return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '';
}

function pws_is_private(string $ip): bool {
    return $ip === '' || filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false;
}

function pws_in_cidr(string $ip, string $cidr): bool {
    $cidr = trim($cidr);
    if ($cidr === '') return false;
    if (strpos($cidr, '/') === false) return $ip === $cidr;
    list($net, $bits) = explode('/', $cidr, 2);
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
function pws_trusted(string $ip, array $list): bool {
    if ($ip === '') return false;
    foreach ($list as $t) if (pws_in_cidr($ip, (string)$t)) return true;
    return false;
}

/** Same header-shape hash the hub uses (UA + three Accept headers), 12 hex. */
function pws_fp(array $srv): ?string {
    $parts = [
        isset($srv['HTTP_USER_AGENT']) ? $srv['HTTP_USER_AGENT'] : '',
        isset($srv['HTTP_ACCEPT']) ? $srv['HTTP_ACCEPT'] : '',
        isset($srv['HTTP_ACCEPT_LANGUAGE']) ? $srv['HTTP_ACCEPT_LANGUAGE'] : '',
        isset($srv['HTTP_ACCEPT_ENCODING']) ? $srv['HTTP_ACCEPT_ENCODING'] : '',
    ];
    if (trim(implode('', $parts)) === '') return null;
    return substr(sha1(implode("\x1f", $parts)), 0, 12);
}

function pws_event(array $c, array $srv, string $ip, string $path, float $t0, $status): array {
    $cut = function ($v, $n) { return ($v === null || $v === '') ? null : mb_substr((string)$v, 0, $n); };
    if ($ip !== '' && !empty($c['anon_ip'])) {
        // salted per-site hash: stable for grouping, useless for blocking
        $ip = 'h:' . substr(hash('sha256', $ip . '|' . $c['site_key']), 0, 12);
    }
    $ev = [
        't'  => round(microtime(true), 3),
        'ip' => $ip,
        'm'  => $cut(isset($srv['REQUEST_METHOD']) ? $srv['REQUEST_METHOD'] : null, 8),
        'h'  => $cut(isset($srv['HTTP_HOST']) ? $srv['HTTP_HOST'] : null, 128),
        'u'  => $cut($path, 512),
        'q'  => empty($c['strip_query']) ? $cut(isset($srv['QUERY_STRING']) ? $srv['QUERY_STRING'] : null, 768) : null,
        'r'  => $cut(isset($srv['HTTP_REFERER']) ? $srv['HTTP_REFERER'] : null, 512),
        'ua' => $cut(isset($srv['HTTP_USER_AGENT']) ? $srv['HTTP_USER_AGENT'] : null, 512),
        's'  => is_int($status) ? $status : null,
        'd'  => (int)round((microtime(true) - $t0) * 1000),
        'fp' => pws_fp($srv),
    ];
    $x = isset($GLOBALS['PWS_EXTRA']) ? (array)$GLOBALS['PWS_EXTRA'] : [];
    return $ev + $x;
}

/* ---- spool ------------------------------------------------------------------ */
function pws_spool_append(string $dir, array $ev): void {
    $line = json_encode($ev, JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);
    if ($line === false) return;
    @file_put_contents($dir . '/spool.jsonl', $line . "\n", FILE_APPEND | LOCK_EX);
}

/** Ship when the spool is old enough or big enough; at most one shipper at a time. */
function pws_maybe_flush(string $dir, array $c): void {
    $sp = $dir . '/spool.jsonl';
    clearstatcache(true, $sp);
    if (!is_file($sp)) { pws_retry_pending($dir, $c); return; }
    $age  = time() - (int)@filemtime($sp);
    $size = (int)@filesize($sp);
    $lastFlush = (int)@filemtime($dir . '/.last-flush');
    if ($size < max(1, (int)$c['flush_n']) * 280 && (time() - $lastFlush) < max(2, (int)$c['flush_s'])) return;
    $lock = @fopen($dir . '/.flush.lock', 'c');
    if (!$lock || !@flock($lock, LOCK_EX | LOCK_NB)) { if ($lock) @fclose($lock); return; }
    try {
        $batch = $dir . '/batch-' . bin2hex(random_bytes(4)) . '.jsonl';
        if (@rename($sp, $batch)) {
            @touch($dir . '/.last-flush');
            if (!pws_ship_file($batch, $c, $dir)) {
                // keep it for a retry; never let the spool dir grow without bound
                pws_trim_pending($dir, (int)$c['max_spool_files']);
            }
        }
        pws_retry_pending($dir, $c, 2);
    } finally { @flock($lock, LOCK_UN); @fclose($lock); }
}
function pws_retry_pending(string $dir, array $c, int $max = 1): void {
    foreach (array_slice(glob($dir . '/batch-*.jsonl') ?: [], 0, $max) as $f) {
        if (time() - (int)@filemtime($f) < 15) continue;
        if (!pws_ship_file($f, $c, $dir)) break;
    }
}
function pws_trim_pending(string $dir, int $keep): void {
    $f = glob($dir . '/batch-*.jsonl') ?: [];
    if (count($f) <= $keep) return;
    usort($f, function ($a, $b) { return filemtime($a) - filemtime($b); });
    foreach (array_slice($f, 0, count($f) - $keep) as $x) @unlink($x);
}
function pws_ship_file(string $file, array $c, string $dir): bool {
    $lines = @file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if ($lines === false) return false;
    $events = [];
    foreach ($lines as $l) { $e = json_decode($l, true); if (is_array($e)) $events[] = $e; }
    $ok = true;
    foreach (array_chunk($events, 500) as $chunk) {
        $body = json_encode([
            'v' => 1,
            'agent' => ['ver' => PWS_AGENT_VER, 'mode' => $c['mode'], 'php' => PHP_VERSION,
                        'host' => isset($_SERVER['SERVER_NAME']) ? $_SERVER['SERVER_NAME'] : php_uname('n'),
                        'policy_rev' => pws_policy_rev($dir)],
            'events' => $chunk,
        ], JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);
        $r = pws_http('POST', $c['hub_url'] . 'ingest.php', $c, $body);
        if ($r['code'] !== 200) { $ok = false; break; }
        $j = json_decode($r['body'], true);
        // hub says the policy moved: pull it on the next pass
        if (is_array($j) && isset($j['policy_rev']) && $j['policy_rev'] !== pws_policy_rev($dir)) @unlink($dir . '/.policy-fresh');
    }
    if ($ok) @unlink($file);
    return $ok;
}

/* ---- policy ----------------------------------------------------------------- */
function pws_policy_rev(string $dir): string {
    $p = @json_decode((string)@file_get_contents($dir . '/policy.json'), true);
    return is_array($p) && isset($p['rev']) ? (string)$p['rev'] : '';
}
function pws_policy_load(string $dir, array $c): ?array {
    static $pol = false;
    if ($pol !== false) return $pol;
    $pol = null;
    $raw = @file_get_contents($dir . '/policy.json');
    if ($raw === false) return null;
    $p = json_decode($raw, true);
    if (!is_array($p) || !isset($p['issued'], $p['block'])) return null;
    $maxAge = isset($p['max_age']) ? max(300, (int)$p['max_age']) : 3600;
    if (time() - (int)$p['issued'] > $maxAge) return null;        // stale = do not enforce
    return $pol = $p;
}
function pws_policy_hit(array $pol, string $ip, int $maxBlocks): ?array {
    $n = 0;
    foreach ((array)$pol['block'] as $b) {
        if (++$n > max(1, $maxBlocks)) break;
        if (!isset($b['ip']) || $b['ip'] !== $ip) continue;
        if (!empty($b['until']) && (int)$b['until'] < time()) continue;
        if (pws_is_private($b['ip'])) continue;
        return $b;
    }
    return null;
}
function pws_maybe_policy(string $dir, array $c): void {
    $fresh = $dir . '/.policy-fresh';
    if (is_file($fresh) && (time() - (int)@filemtime($fresh)) < max(15, (int)$c['policy_s'])) return;
    $lock = @fopen($dir . '/.policy.lock', 'c');
    if (!$lock || !@flock($lock, LOCK_EX | LOCK_NB)) { if ($lock) @fclose($lock); return; }
    try {
        @touch($fresh);                                           // even on failure, back off policy_s
        $rev = pws_policy_rev($dir);
        $r = pws_http('GET', $c['hub_url'] . 'policy.php', $c, null, $rev !== '' ? ['If-None-Match: "' . $rev . '"'] : []);
        if ($r['code'] === 304) { pws_policy_touch_issued($dir); return; }
        if ($r['code'] !== 200) return;
        $env = json_decode($r['body'], true);
        if (!is_array($env) || !isset($env['p'])) return;
        $canon = base64_decode((string)$env['p'], true);
        if ($canon === false) return;
        if (!pws_verify($canon, $env, $c)) return;
        $pol = json_decode($canon, true);
        if (!is_array($pol) || !isset($pol['rev'], $pol['block'])) return;
        $pol['received'] = time();
        $tmp = $dir . '/policy.json.tmp';
        if (@file_put_contents($tmp, json_encode($pol), LOCK_EX) !== false) @rename($tmp, $dir . '/policy.json');
    } finally { @flock($lock, LOCK_UN); @fclose($lock); }
}
/** A 304 means the hub re-affirmed the policy: refresh 'issued' so max_age counts from now. */
function pws_policy_touch_issued(string $dir): void {
    $p = @json_decode((string)@file_get_contents($dir . '/policy.json'), true);
    if (!is_array($p)) return;
    $p['issued'] = time();
    $tmp = $dir . '/policy.json.tmp';
    if (@file_put_contents($tmp, json_encode($p), LOCK_EX) !== false) @rename($tmp, $dir . '/policy.json');
}
/** Ed25519 with the hub's public key when we have both; otherwise HMAC with sha256(site key). */
function pws_verify(string $canon, array $env, array $c): bool {
    $pub = (string)$c['hub_pubkey'];
    if ($pub !== '' && function_exists('sodium_crypto_sign_verify_detached') && preg_match('/^[0-9a-f]{64}$/i', $pub)) {
        $sig = isset($env['s']) ? (string)$env['s'] : '';
        if (!preg_match('/^[0-9a-f]{128}$/i', $sig)) return false;
        try { return sodium_crypto_sign_verify_detached(hex2bin($sig), $canon, hex2bin($pub)); }
        catch (\Throwable $e) { return false; }
    }
    $h = isset($env['h']) ? (string)$env['h'] : '';
    if ($h === '') return false;
    return hash_equals(hash_hmac('sha256', $canon, hash('sha256', $c['site_key'])), $h);
}

/* ---- refuse ---------------------------------------------------------------- */
function pws_refuse(string $dir, array $c, array $srv, string $ip, array $hit, int $tarpitS): void {
    $GLOBALS['PWS_EXTRA'] = ['x' => 'refused'];
    if (!headers_sent()) {
        http_response_code(429);
        header('Retry-After: 3600');
        header('Content-Type: text/plain; charset=utf-8');
        header('Cache-Control: no-store');
    }
    // log it too, then hold (optionally) and leave
    try {
        $ev = pws_event($c, $srv, $ip, (string)parse_url(isset($srv['REQUEST_URI']) ? $srv['REQUEST_URI'] : '', PHP_URL_PATH), microtime(true), 429);
        pws_spool_append($dir, $ev);
    } catch (\Throwable $e) {}
    echo "Too many requests";
    $hold = ($hit['mode'] ?? '') === 'tarpit' ? max(0, min(60, $tarpitS)) : 0;
    if ($hold > 0) {
        ignore_user_abort(false);
        @set_time_limit($hold + 10);
        $end = microtime(true) + $hold;
        while (microtime(true) < $end) { usleep(1000000); echo '.'; @flush(); if (connection_aborted()) break; }
    }
    echo "\n";
    exit;
}

/* ---- http (streams first, curl fallback; short timeout; never throws) -------- */
function pws_http(string $method, string $url, array $c, ?string $body, array $extra = []): array {
    $hdr = array_merge(['X-Sentinel-Key: ' . $c['site_key'], 'User-Agent: pw-sentinel-agent/' . PWS_AGENT_VER, 'Accept: application/json'], $extra);
    if ($body !== null) $hdr[] = 'Content-Type: application/json';
    $to = max(1, min(10, (int)$c['timeout']));
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => $to, CURLOPT_CONNECTTIMEOUT => $to,
            CURLOPT_HTTPHEADER => $hdr, CURLOPT_CUSTOMREQUEST => $method, CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
        ]);
        if ($body !== null) curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        $out  = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return ['code' => $out === false ? 0 : $code, 'body' => (string)$out];
    }
    $ctx = stream_context_create(['http' => [
        'method' => $method, 'header' => implode("\r\n", $hdr), 'content' => $body ?? '', 'timeout' => $to,
        'ignore_errors' => true, 'follow_location' => 0,
    ], 'ssl' => ['verify_peer' => true, 'verify_peer_name' => true]]);
    $out = @file_get_contents($url, false, $ctx);
    $code = 0;
    if (isset($http_response_header[0]) && preg_match('/\s(\d{3})\s/', $http_response_header[0], $m)) $code = (int)$m[1];
    return ['code' => $out === false ? 0 : $code, 'body' => (string)$out];
}

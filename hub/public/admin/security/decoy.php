<?php
/**
 * PW Sentinel — decoy handler (bait files for scanners).
 *
 * Reached ONLY by internal rewrite from the root .htaccess (see
 * docs/decoy.htaccess.example): a request for e.g. /bait-example.env lands here
 * with REQUEST_URI still set to the bait path. Nobody legitimate asks for any
 * of these paths, so a hit is as close to proof of hostile intent as HTTP
 * gives you.
 *
 * What a hit does:
 *   1. sleeps decoy_delay_s (default 2 s) — a small tarpit, so the scanner's
 *      thread waits for it,
 *   2. serves a plausible 200 with FAKE secrets and your canarytokens, so the
 *      moment anyone *uses* what they found you get the canary email,
 *   3. tags the request 'decoy' (weighted in sec_score) through seclog's logger, and
 *   4. if decoy_autoblock is on, puts the IP on sec_blocklist for
 *      decoy_block_days (mirrored to Cloudflare when cf_push is on). The block
 *      only bites in enforce mode, as always. Trusted IPs are never blocked.
 *
 * Direct hits to /admin/security/decoy.php (not via rewrite) just 404.
 */

if (!function_exists('sec_cfg')) {
    require_once __DIR__ . '/../../includes/sec/lib.php';
}
$cfg = sec_cfg();

$uri  = (string)($_SERVER['REQUEST_URI'] ?? '');
$path = parse_url($uri, PHP_URL_PATH) ?: $uri;

$catalogue = null;
if (!empty($cfg['decoys'])) {
    try { $catalogue = require __DIR__ . '/../../includes/sec/decoys.php'; } catch (\Throwable $e) {}
}
$hit = ($catalogue instanceof Closure && strpos($path, '/admin/security/') !== 0) ? $catalogue($path) : null;

if (!$hit) {
    http_response_code(404);
    header('Content-Type: text/plain; charset=utf-8');
    echo "Not found\n";
    exit;
}

/* ---- tag + block ---------------------------------------------------- */
sec_add_flags('decoy');
$ip = sec_client_ip($_SERVER);
if (!empty($cfg['decoy_autoblock']) && $ip !== '' && !sec_is_trusted($ip)) {
    $db = sec_db();
    if ($db) {
        sec_block_ip($db, $ip, 'decoy: ' . mb_substr($path, 0, 120), max(0, (int)($cfg['decoy_block_days'] ?? 3)));
        // A decoy trip is as certain as it gets: tell AbuseIPDB now (when
        // abuseipdb_report is on) instead of waiting for the nightly sweep.
        if (!empty($cfg['abuseipdb_report'])) {
            try { require_once __DIR__ . '/../../includes/sec/feeds.php'; sec_abuse_report($db, $ip, 'decoy: ' . $path, 'decoy'); } catch (\Throwable $e) {}
        }
    }
}

/* ---- small tarpit, then the bait ----------------------------------- */
$delay = max(0, min(15, (int)($cfg['decoy_delay_s'] ?? 2)));
if ($delay > 0) { @set_time_limit($delay + 10); sleep($delay); }

http_response_code(200);
header('Content-Type: ' . $hit['type'] . (strpos($hit['type'], 'text/') === 0 || strpos($hit['type'], 'json') !== false ? '; charset=utf-8' : ''));
header('Cache-Control: no-store');
header('X-Robots-Tag: noindex, nofollow');
if ($hit['type'] === 'application/zip') {
    header('Content-Disposition: attachment; filename="' . basename($path) . '"');
}
header('Content-Length: ' . strlen($hit['body']));
echo $hit['body'];

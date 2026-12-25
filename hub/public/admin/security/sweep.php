<?php
/**
 * PW Sentinel — maintenance sweep. Run daily by a web cron.
 *
 *   https://sentinel.example.com/admin/security/sweep.php?key=SEC_SWEEP_TOKEN
 *
 * It (1) folds yesterday + today's raw events into the per-IP daily baseline
 * (sec_ip_daily), (2) prunes raw events past the retention window, (3) clears
 * expired blocklist rows, and (4) — only if you opt in — auto-blocks IPs whose
 * day crossed the autoblock score, with an autoblock_ttl_days expiry (example
 * default 2 days) so it self-heals.
 *
 * CLI-safe (php sweep.php) and WebCron-safe: the only $_SERVER reads are
 * null-guarded. Fails closed over HTTP — wrong/blank key gets a plain 404.
 * (5) v3: mirrors the blocklist to Cloudflare IP Access Rules when cf_push is on.
 * Prints one line:  ok rolled=.. pruned=.. expired=.. blocked=.. cf_pushed=.. cf_removed=.. cf_failed=..
 */

// seclog.php is
// auto-prepended and has already loaded lib.php, so a second plain `require`
// died with "Cannot redeclare sec_cfg()" and printed the server path instead
// of the 404 below. Load it only when it is not there yet, like the other pages.
if (!function_exists('sec_cfg')) { require_once __DIR__ . '/../../includes/sec/lib.php'; }
$cfg = sec_cfg();

$isCli = (PHP_SAPI === 'cli');
if (!$isCli) {
    header('Content-Type: text/plain; charset=utf-8');
    $token = (string)($cfg['sweep_token'] ?? '');
    $given = (string)($_GET['key'] ?? '');
    if ($token === '' || !hash_equals($token, $given)) {
        http_response_code(404);
        echo "Not found\n";
        exit;
    }
}

// A sweep that cannot reach the database used to print one line and exit 0, so
// cron and the web cron both logged it as a good run. Now the CLI exits 1 (the
// message on stderr) and HTTP answers 503, so either one shows up as a failure.
// Only a caller that already passed the key check above ever gets here.
$db = sec_db();
if (!$db) {
    if ($isCli) { fwrite(STDERR, "error no-db\n"); exit(1); }
    http_response_code(503);
    echo "error no-db\n";
    exit;
}

// Sentinel Challenge autopilot: one forced evaluation per sweep, on top of the
// request-driven ticks (sec/autopilot.php).
try { require_once __DIR__ . '/../../includes/sec/autopilot.php'; sec_autopilot_tick(true); } catch (\Throwable $e) {}

$rolled = $pruned = $expired = $blocked = 0;
$retain = max(1, (int)($cfg['retain_days'] ?? 30));

try {
    // (1) Roll up today and yesterday (recomputed wholesale => idempotent).
    $roll = $db->prepare(
      'INSERT INTO sec_ip_daily
         (day, ip_str, hits, errs, flagged, max_score, country, first_seen, last_seen)
       SELECT DATE(ts), ip_str, COUNT(*),
              SUM(status >= 400),
              SUM(flags IS NOT NULL AND flags <> ""),
              MAX(score), MIN(country), MIN(ts), MAX(ts)
         FROM sec_events
        WHERE ts >= (CURRENT_DATE() - INTERVAL 1 DAY) AND ip_str IS NOT NULL
        GROUP BY DATE(ts), ip_str
       ON DUPLICATE KEY UPDATE
          hits=VALUES(hits), errs=VALUES(errs), flagged=VALUES(flagged),
          max_score=GREATEST(max_score, VALUES(max_score)),
          country=VALUES(country),
          first_seen=LEAST(first_seen, VALUES(first_seen)),
          last_seen=VALUES(last_seen)');
    $roll->execute();
    $rolled = $roll->rowCount();

    // (2) Prune raw events past the retention window.
    $prune = $db->prepare('DELETE FROM sec_events WHERE ts < (NOW() - INTERVAL ? DAY)');
    $prune->execute([$retain]);
    $pruned = $prune->rowCount();

    // (3) Expire blocklist rows whose time is up (and their Cloudflare rules).
    $due = $db->query('SELECT ip_str FROM sec_blocklist WHERE expires IS NOT NULL AND expires <= NOW(3)')->fetchAll();
    foreach ($due as $r) { if (sec_unblock_ip($db, $r['ip_str'])) $expired++; }

    // (4) Optional auto-block from today's baseline (off unless configured).
    if (!empty($cfg['autoblock'])) {
        $min = (int)($cfg['autoblock_score'] ?? 999);
        // The expiry is 'autoblock_ttl_days'. Never 0
        // (permanent): an autoblock must still heal itself.
        $abTtl = max(1, min(365, (int)($cfg['autoblock_ttl_days'] ?? 2)));
        $trusted = (array)($cfg['trusted_ips'] ?? []);
        $sel = $db->prepare(
          'SELECT ip_str FROM sec_ip_daily
            WHERE day = CURRENT_DATE() AND max_score >= ?');
        $sel->execute([$min]);
        foreach ($sel->fetchAll() as $r) {
            $ip = $r['ip_str'];
            if ($ip === '' || sec_is_trusted($ip)) continue;
            if (sec_block_ip($db, $ip, "autoblock score>=$min", $abTtl)) $blocked++;   // autoblock_ttl_days, mirrored to Cloudflare if cf_push
        }
    }

    // (5) v3: reconcile the blocklist with Cloudflare IP Access Rules.
    $cf = ['pushed' => 0, 'removed' => 0, 'failed' => 0];
    if (!empty($cfg['cf_push'])) {
        require_once __DIR__ . '/../../includes/sec/cloudflare.php';
        $cf = sec_cf_sync($db) + $cf;
    }
} catch (\Throwable $e) {
    echo "error sweep\n";
    exit;
}

// (6) Hub: prune remote-site telemetry (sec_site_events). Its
// own try so a missing table on an un-migrated DB cannot fail the sweep.
$hubPruned = 0;
try {
    $hubRetain = (int)($cfg['hub_retain_days'] ?? 0) ?: $retain;
    $hp = $db->prepare('DELETE FROM sec_site_events WHERE ts < (NOW() - INTERVAL ? DAY)');
    $hp->execute([max(1, $hubRetain)]);
    $hubPruned = $hp->rowCount();
} catch (\Throwable $e) {}
// Challenge rows age out with the raw events; a token never
// solved is 'expired' after its 10-minute life.
// that life is config now
// ('challenge_token_ttl_s', 600, same clamp as sec/challenge.php),
// so the cut-off follows it: token life in whole minutes + 5 (15 by default).
$chExpireMin = (int)ceil(max(60, min(3600, (int)($cfg['challenge_token_ttl_s'] ?? 300))) / 60) + 5;
try {
    $db->prepare('UPDATE sec_challenge SET result = "expired" WHERE result = "issued" AND ts < (NOW() - INTERVAL ? MINUTE)')->execute([$chExpireMin]);
    $db->prepare('DELETE FROM sec_challenge WHERE ts < (NOW() - INTERVAL ? DAY)')->execute([$retain]);
} catch (\Throwable $e) {}

// (7) Threat feeds: pull the public reputation lists (each
// source's own minimum interval is respected), then report the blocks that
// AbuseIPDB has not heard about yet. Own try: a dead source never fails the
// sweep, and a pre-046 database just reports 0.
$feedsOk = 0; $feedsErr = 0; $reported = 0; $reportFail = 0;
try {
    require_once __DIR__ . '/../../includes/sec/feeds.php';
    foreach (sec_feeds_refresh($db) as $r) { if ($r['status'] === 'ok') $feedsOk++; elseif ($r['status'] === 'error') $feedsErr++; }
    [$reported, $reportFail] = sec_abuse_report_due($db, 100);
    // warm the published feed so the first consumer after the sweep gets a fresh file
    sec_feed_publish(true);
} catch (\Throwable $e) {}

// (8) Payload layers (payloads.php, not part of this release):
// sec_payload rows are kept 90 days, and the
// per-client verdict / counter files in the payloads cache dir 3 days. Own
// try: a database without 071 just reports 0.
$plPruned = 0;
try {
    if (is_file(__DIR__ . '/../../includes/sec/payloads.php')) {     // a build without it: nothing to prune
        require_once __DIR__ . '/../../includes/sec/payloads.php';
        $plPruned = sec_pl_gc($db);
    }
} catch (\Throwable $e) {}

echo "ok rolled=$rolled pruned=$pruned expired=$expired blocked=$blocked cf_pushed={$cf['pushed']} cf_removed={$cf['removed']} cf_failed={$cf['failed']} hub_pruned=$hubPruned feeds_ok=$feedsOk feeds_err=$feedsErr reported=$reported report_failed=$reportFail payload_pruned=$plPruned\n";
